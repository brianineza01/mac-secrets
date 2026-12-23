package cli

import (
	"bytes"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/brianineza/mac-secrets/internal/audit"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
)

const (
	EnvSession  = "MAC_SECRETS_SESSION"
	EnvInjected = "MAC_SECRETS_INJECTED"
)

type outputPair struct{ name, val, source string }

// mapSecrets applies the same naming rules to every secret-consuming command.
func (a *App) mapSecrets(vals map[string][]byte, prefix string, lower, tf bool, valid func(string) bool, kind string) ([]outputPair, error) {
	var pairs []outputPair
	seen := map[string]string{}
	for _, name := range vault.SortedNames(vals) {
		names := []string{applyOutputName(name, prefix, lower)}
		if tf {
			names = append(names, "TF_VAR_"+strings.ToLower(name))
		}
		for _, out := range names {
			if prev, ok := seen[out]; ok {
				return nil, fmt.Errorf("keys %q and %q both map to %q", prev, name, out)
			}
			seen[out] = name
			if !valid(out) {
				a.note("skipping %q: not a valid %s name", out, kind)
				continue
			}
			pairs = append(pairs, outputPair{out, string(vals[name]), name})
		}
	}
	return pairs, nil
}

func environmentHas(env []string, name string) bool {
	for _, kv := range env {
		k, _, ok := strings.Cut(kv, "=")
		if ok && k == name {
			return true
		}
	}
	return false
}

func mergeEnvironment(inherited []string, pairs []outputPair) []string {
	replaced := make(map[string]bool, len(pairs))
	for _, p := range pairs {
		replaced[p.name] = true
	}
	var result []string
	for _, kv := range inherited {
		name, _, _ := strings.Cut(kv, "=")
		if !replaced[name] {
			result = append(result, kv)
		}
	}
	for _, p := range pairs {
		result = append(result, p.name+"="+p.val)
	}
	return result
}

type sessionFlags struct {
	keys      []string
	prefix    string
	lower, tf bool
}

func (f *sessionFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringSliceVarP(&f.keys, "key", "k", nil, "only load these keys (default: all)")
	cmd.Flags().StringVar(&f.prefix, "prefix", "", "prepend this to each name (after --lowercase)")
	cmd.Flags().BoolVar(&f.lower, "lowercase", false, "lowercase names before applying --prefix")
	cmd.Flags().BoolVar(&f.tf, "tf", false, "also add TF_VAR_ copies of lowercase secret names")
}

// revealLayered decrypts the selected environments with one prompt and layers
// them in order, so a later environment's value wins. It returns the merged
// values and the environment paths joined with commas.
func (a *App) revealLayered(keys []string, purpose string) (map[string][]byte, string, error) {
	v, envs, err := a.targets()
	if err != nil {
		return nil, "", err
	}
	sets, err := v.RevealMany(envs, keys, purpose)
	if err != nil {
		return nil, "", err
	}
	merged := map[string][]byte{}
	for _, set := range sets {
		var overridden []string
		for _, name := range vault.SortedNames(set.Values) {
			if _, ok := merged[name]; ok {
				overridden = append(overridden, name)
			}
			merged[name] = set.Values[name]
		}
		if len(overridden) > 0 {
			a.note("%s overrides %s", set.Env.Path(), strings.Join(overridden, ", "))
		}
	}
	return merged, envPaths(envs), nil
}

func (a *App) sessionSecrets(f sessionFlags, purpose string) ([]outputPair, string, error) {
	vals, target, err := a.revealLayered(f.keys, purpose)
	if err != nil {
		return nil, "", err
	}
	pairs, err := a.mapSecrets(vals, f.prefix, f.lower, f.tf, shellIdent.MatchString, "shell variable")
	if err != nil {
		return nil, "", err
	}
	kept := make([]outputPair, 0, len(pairs))
	for _, p := range pairs {
		if deniedShellName(p.name) {
			a.note("skipping %q: refusing to override a protected shell variable", p.name)
			continue
		}
		kept = append(kept, p)
	}
	pairs = kept
	for _, p := range pairs {
		if p.name == EnvSession || p.name == EnvInjected || (purpose == "inject" && (p.name == "_mac_secrets_name" || p.name == "_mac_secrets_script" || p.name == "_mac_secrets_count")) {
			return nil, "", fmt.Errorf("secret maps to reserved session variable %q", p.name)
		}
	}
	return pairs, target, nil
}

// deniedShellName is the shell and inject deny-list. run and export do not use it.
func deniedShellName(name string) bool {
	switch name {
	case "PATH", "HOME", "SHELL", "USER", "LOGNAME", "TMPDIR", "PWD", "OLDPWD",
		"IFS", "PS1", "PS2", "PS3", "PS4", "PROMPT", "PROMPT_COMMAND", "RPROMPT",
		"ENV", "BASH_ENV", "ZDOTDIR", "CDPATH", "FPATH", "TERM":
		return true
	}
	return strings.HasPrefix(name, "LD_") || strings.HasPrefix(name, "DYLD_") ||
		strings.HasPrefix(name, "MAC_SECRETS_") || strings.HasPrefix(name, "_MAC_SECRETS_")
}

func secretCount(pairs []outputPair) int {
	seen := map[string]bool{}
	for _, p := range pairs {
		seen[p.source] = true
	}
	return len(seen)
}

func (a *App) shellCmd() *cobra.Command {
	var f sessionFlags
	var allowAgent bool
	cmd := &cobra.Command{Use: "shell", Short: "Open a shell with the environment's secrets", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			shell := a.Getenv("SHELL")
			if shell == "" {
				shell = "/bin/zsh"
			}
			path := shell
			if !filepath.IsAbs(shell) {
				var err error
				path, err = a.LookPath(shell)
				if err != nil {
					return err
				}
			}
			a.updateAudit(func(au *store.Audit) {
				au.ExecPath = audit.Clean(path)
				au.ExecArgv = []string{audit.Clean(filepath.Base(shell)), "-i"}
				au.Output = "environment of a new shell"
			})
			if err := a.guardAgentExpose("shell", allowAgent); err != nil {
				return err
			}
			pairs, target, err := a.sessionSecrets(f, "shell")
			if err != nil {
				return err
			}
			if a.Getenv(EnvSession) != "" {
				a.note("Warning: the new shell also keeps the outer session's variables.")
			}
			a.note("Loaded %d secrets from %s into a new shell. Type exit (or close the terminal) to unload them.", secretCount(pairs), target)
			pairs = append(pairs, outputPair{EnvSession, target, ""})
			environ := mergeEnvironment(a.Environ(), pairs)
			if err := a.Close(); err != nil {
				return err
			}
			return a.Exec(path, []string{filepath.Base(shell), "-i"}, environ)
		}}
	f.register(cmd)
	cmd.Flags().BoolVar(&allowAgent, "allow-agent", false, "allow opening a secret shell inside an agent session (audit-logged)")
	return cmd
}

// shellRestoreFn puts a name back the way the first inject found it.
// The saved value is copied with a quoted expansion, never re-parsed.
const shellRestoreFn = `_mac_secrets_restore() {
  local _mac_secrets_ref _mac_secrets_had _mac_secrets_val
  _mac_secrets_ref="_MAC_SECRETS_HAD_$1"
  if [ -n "${ZSH_VERSION-}" ]; then
    eval '_mac_secrets_had="${(P)_mac_secrets_ref}"'
  else
    eval '_mac_secrets_had="${!_mac_secrets_ref}"'
  fi
  if [ "${_mac_secrets_had-}" = 1 ]; then
    _mac_secrets_ref="_MAC_SECRETS_PREV_$1"
    if [ -n "${ZSH_VERSION-}" ]; then
      eval '_mac_secrets_val="${(P)_mac_secrets_ref}"'
    else
      eval '_mac_secrets_val="${!_mac_secrets_ref}"'
    fi
    export "$1=$_mac_secrets_val"
  else
    unset "$1"
  fi
  unset "_MAC_SECRETS_PREV_$1" "_MAC_SECRETS_HAD_$1"
}
`

func writeInjectScript(b *bytes.Buffer, pairs []outputPair, target string) {
	names := make([]string, len(pairs))
	for i, p := range pairs {
		names[i] = p.name
	}
	b.WriteString(shellRestoreFn)
	// Names injected before but absent from this set go back to the user's value.
	b.WriteString("for _mac_secrets_name in ${MAC_SECRETS_INJECTED-}; do\n")
	b.WriteString("  case \"$_mac_secrets_name\" in ''|*[!A-Za-z0-9_]*|[0-9]*) continue ;; esac\n")
	if len(names) > 0 {
		fmt.Fprintf(b, "  case \" %s \" in *\" $_mac_secrets_name \"*) continue ;; esac\n", strings.Join(names, " "))
	}
	b.WriteString("  _mac_secrets_restore \"$_mac_secrets_name\"\ndone\nunset -f _mac_secrets_restore\n")
	for _, p := range pairs {
		// The first inject saves the original. A later inject of the same name keeps it.
		fmt.Fprintf(b, "case \" ${MAC_SECRETS_INJECTED-} \" in\n*\" %s \"*) ;;\n*)\n", p.name)
		fmt.Fprintf(b, "  if [ -n \"${%s+x}\" ]; then\n", p.name)
		fmt.Fprintf(b, "    _MAC_SECRETS_PREV_%s=\"${%s}\"\n", p.name, p.name)
		fmt.Fprintf(b, "    _MAC_SECRETS_HAD_%s=1\n", p.name)
		b.WriteString("  else\n")
		fmt.Fprintf(b, "    _MAC_SECRETS_HAD_%s=0\n", p.name)
		b.WriteString("  fi\n;;\nesac\n")
		fmt.Fprintf(b, "export %s=%s\n", p.name, shellQuote(p.val))
	}
	fmt.Fprintf(b, "export %s=%s\nexport %s=%s\n", EnvInjected, shellQuote(strings.Join(names, " ")), EnvSession, shellQuote(target))
}

func (a *App) injectScriptCmd() *cobra.Command {
	var f sessionFlags
	var allowAgent bool
	cmd := &cobra.Command{Use: "__inject-script", Hidden: true, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			a.updateAudit(func(au *store.Audit) {
				au.Command = "inject"
				au.Output = "the calling shell (via the mac-secrets hook)"
			})
			if err := a.guardAgentExpose("__inject-script", allowAgent); err != nil {
				return err
			}
			pairs, target, err := a.sessionSecrets(f, "inject")
			if err != nil {
				return err
			}
			var b bytes.Buffer
			writeInjectScript(&b, pairs, target)
			n, err := a.Stdout.Write(b.Bytes())
			if err != nil {
				return err
			}
			if n != b.Len() {
				return io.ErrShortWrite
			}
			a.note("Injected %d secrets from %s into this shell; run \"mac-secrets eject\" to remove them.", secretCount(pairs), target)
			return nil
		}}
	f.register(cmd)
	cmd.Flags().BoolVar(&allowAgent, "allow-agent", false, "allow injecting secrets inside an agent session (audit-logged)")
	return cmd
}

// hookBody is shell text. @SHELL_OPTION@ is ":" or zsh's shwordsplit option.
// Global flags may precede inject/eject; everything else is forwarded unchanged.
const hookBody = `mac-secrets() {
  @SHELL_OPTION@
  local _mac_secrets_script _mac_secrets_name _mac_secrets_count
  local _mac_secrets_arg _mac_secrets_skip=0 _mac_secrets_cmd= _mac_secrets_scanning=1
  local -a _mac_secrets_kept
  for _mac_secrets_arg in "$@"; do
    if [ "$_mac_secrets_scanning" -eq 1 ]; then
      if [ "$_mac_secrets_skip" -eq 1 ]; then
        _mac_secrets_skip=0
        _mac_secrets_kept+=("$_mac_secrets_arg")
        continue
      fi
      case "$_mac_secrets_arg" in
        inject|eject)
          _mac_secrets_cmd=$_mac_secrets_arg
          _mac_secrets_scanning=0
          continue
          ;;
        -p|-e|--project|--env|--db)
          _mac_secrets_skip=1
          _mac_secrets_kept+=("$_mac_secrets_arg")
          continue
          ;;
        --project=*|--env=*|--db=*)
          _mac_secrets_kept+=("$_mac_secrets_arg")
          continue
          ;;
        -p?*|-e?*)
          _mac_secrets_kept+=("$_mac_secrets_arg")
          continue
          ;;
      esac
      _mac_secrets_scanning=0
      _mac_secrets_cmd=
    fi
    _mac_secrets_kept+=("$_mac_secrets_arg")
  done
  case "$_mac_secrets_cmd" in
    inject)
      if _mac_secrets_script=$(command mac-secrets __inject-script "${_mac_secrets_kept[@]}"); then
        eval "$_mac_secrets_script"
      else
        return $?
      fi
      ;;
    eject)
` + shellRestoreFn + `      _mac_secrets_count=0
      for _mac_secrets_name in ${MAC_SECRETS_INJECTED-}; do
        case "$_mac_secrets_name" in ''|*[!A-Za-z0-9_]*|[0-9]*) continue ;; esac
        _mac_secrets_restore "$_mac_secrets_name"
        _mac_secrets_count=$((_mac_secrets_count + 1))
      done
      unset -f _mac_secrets_restore
      unset MAC_SECRETS_INJECTED MAC_SECRETS_SESSION
      if [ "$_mac_secrets_count" -eq 0 ]; then
        printf 'Nothing injected\n' >&2
      else
        printf 'Ejected %s secrets\n' "$_mac_secrets_count" >&2
      fi
      ;;
    *) command mac-secrets "$@" ;;
  esac
}
`

func (a *App) hookCmd() *cobra.Command {
	return &cobra.Command{Use: "hook zsh|bash", Short: "Print shell integration for inject and eject", Args: cobra.ExactValidArgs(1), ValidArgs: []string{"zsh", "bash"},
		RunE: func(cmd *cobra.Command, args []string) error {
			option := ":"
			if args[0] == "zsh" {
				option = "setopt localoptions shwordsplit"
			}
			_, err := io.WriteString(a.Stdout, strings.ReplaceAll(hookBody, "@SHELL_OPTION@", option))
			return err
		}}
}

func noHookError() error {
	return fmt.Errorf("a program cannot change its parent shell; add eval \"$(mac-secrets hook zsh)\" to ~/.zshrc, or use mac-secrets shell for a subshell")
}
func (a *App) injectCmd() *cobra.Command {
	return &cobra.Command{Use: "inject", Short: "Inject secrets using the shell hook", DisableFlagParsing: true, RunE: func(*cobra.Command, []string) error { return noHookError() }}
}
func (a *App) ejectCmd() *cobra.Command {
	return &cobra.Command{Use: "eject", Short: "Remove secrets using the shell hook", DisableFlagParsing: true, RunE: func(*cobra.Command, []string) error { return noHookError() }}
}
