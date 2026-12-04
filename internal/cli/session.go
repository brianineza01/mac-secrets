package cli

import (
	"bytes"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/brianineza/mac-secrets/internal/transfer"
	"github.com/brianineza/mac-secrets/internal/vault"
)

const (
	EnvSession  = "MAC_SECRETS_SESSION"
	EnvInjected = "MAC_SECRETS_INJECTED"
)

// mapSecrets applies the same naming rules to every secret-consuming command.
func (a *App) mapSecrets(n transfer.Naming, vals map[string][]byte, valid func(string) bool, kind string) ([]transfer.Pair, error) {
	return n.Map(vals, valid, func(out string) { a.note("skipping %q: not a valid %s name", out, kind) })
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

func mergeEnvironment(inherited []string, pairs []transfer.Pair) []string {
	replaced := make(map[string]bool, len(pairs))
	for _, p := range pairs {
		replaced[p.Name] = true
	}
	var result []string
	for _, kv := range inherited {
		name, _, _ := strings.Cut(kv, "=")
		if !replaced[name] {
			result = append(result, kv)
		}
	}
	for _, p := range pairs {
		result = append(result, p.Name+"="+p.Value)
	}
	return result
}

// sessionFlags are shared by shell, inject and run.
type sessionFlags struct {
	keys []string
	transfer.Naming
}

func (f *sessionFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringSliceVarP(&f.keys, "key", "k", nil, "only load these keys (default: all)")
	registerNaming(cmd, &f.Naming)
}

// registerNaming adds the flags that rename secrets on output.
func registerNaming(cmd *cobra.Command, n *transfer.Naming) {
	cmd.Flags().StringVar(&n.Prefix, "prefix", "", "prepend this to each name (after --lowercase)")
	cmd.Flags().BoolVar(&n.Lowercase, "lowercase", false, "lowercase names before applying --prefix")
	cmd.Flags().BoolVar(&n.TF, "tf", false, "also add TF_VAR_ copies of lowercase secret names")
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

func (a *App) sessionSecrets(f sessionFlags, purpose string) ([]transfer.Pair, string, error) {
	vals, target, err := a.revealLayered(f.keys, purpose)
	if err != nil {
		return nil, "", err
	}
	pairs, err := a.mapSecrets(f.Naming, vals, transfer.ShellIdent, "shell variable")
	if err != nil {
		return nil, "", err
	}
	kept := pairs[:0]
	for _, p := range pairs {
		if deniedShellName(p.Name) {
			a.note("skipping %q: refusing to override a protected shell variable", p.Name)
			continue
		}
		kept = append(kept, p)
	}
	return kept, target, nil
}

// deniedShellNames are variables a shell owns: its search paths and prompts,
// zsh's arrays tied to them (path, fpath, ...), and the special parameters
// (status, argv, UID, RANDOM, SECONDS, and the zsh and bash read-only ones) that
// change shell behaviour or make an assignment fail partway through a script.
var deniedShellNames = func() map[string]bool {
	names := map[string]bool{}
	for _, name := range strings.Fields(`
		PATH HOME SHELL USER LOGNAME TMPDIR PWD OLDPWD ENV BASH_ENV ZDOTDIR TERM PROMPT_COMMAND
		CDPATH FPATH IFS PS1 PS2 PS3 PS4 PROMPT RPROMPT
		path fpath cdpath manpath mailpath module_path status pipestatus argv ARGC
		UID EUID GID EGID PPID USERNAME SHLVL RANDOM SECONDS LINENO EPOCHSECONDS EPOCHREALTIME
		HISTCMD OPTIND OPTARG REPLY reply BASH_VERSION ZSH_VERSION ZSH_NAME SHELLOPTS BASHOPTS
		signals widgets functions parameters options aliases builtins commands
		dis_aliases dis_builtins dis_functions dis_galiases dis_patchars dis_reswords dis_saliases
		galiases history historywords jobdirs jobstates jobtexts keymaps nameddirs patchars
		reswords saliases userdirs usergroups`) {
		names[name] = true
	}
	return names
}()

// deniedShellName is the shell and inject deny-list. run and export do not use
// it. The _mac_secrets_ prefix belongs to the hook's own variables, which an
// injected value would overwrite while the script is still running.
func deniedShellName(name string) bool {
	if deniedShellNames[name] {
		return true
	}
	for _, prefix := range []string{"LD_", "DYLD_", "MAC_SECRETS_", "_MAC_SECRETS_", "_mac_secrets_"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func secretCount(pairs []transfer.Pair) int {
	seen := map[string]bool{}
	for _, p := range pairs {
		seen[p.Source] = true
	}
	return len(seen)
}

func (a *App) shellCmd() *cobra.Command {
	var f sessionFlags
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
			pairs, target, err := a.sessionSecrets(f, "shell")
			if err != nil {
				return err
			}
			if a.Getenv(EnvSession) != "" {
				a.note("Warning: the new shell also keeps the outer session's variables.")
			}
			a.note("Loaded %d secrets from %s into a new shell. Type exit (or close the terminal) to unload them.", secretCount(pairs), target)
			pairs = append(pairs, transfer.Pair{Name: EnvSession, Value: target})
			environ := mergeEnvironment(a.Environ(), pairs)
			if err := a.Close(); err != nil {
				return err
			}
			return a.Exec(path, []string{filepath.Base(shell), "-i"}, environ)
		}}
	f.register(cmd)
	return cmd
}

// shellRestoreFn puts a name back the way the first inject found it: its value
// (copied with a quoted expansion, never re-parsed), and whether it was exported.
// Names are checked by the callers, so they are safe to put in eval. A name
// with no saved state (such as one inherited from an outer shell) is unset.
const shellRestoreFn = `_mac_secrets_restore() {
  local _mac_secrets_had _mac_secrets_exp _mac_secrets_val
  eval "_mac_secrets_had=\"\${_MAC_SECRETS_HAD_$1-}\" _mac_secrets_exp=\"\${_MAC_SECRETS_EXP_$1-}\" _mac_secrets_val=\"\${_MAC_SECRETS_PREV_$1-}\""
  if [ "$_mac_secrets_had" = 1 ]; then
    export "$1=$_mac_secrets_val"
    if [ "$_mac_secrets_exp" = 0 ]; then
      if [ -n "${ZSH_VERSION-}" ]; then typeset -g +x "$1"; else export -n "$1"; fi
    fi
  else
    unset "$1"
  fi
  unset "_MAC_SECRETS_PREV_$1" "_MAC_SECRETS_HAD_$1" "_MAC_SECRETS_EXP_$1"
}
`

// shellSaveFn records a name's current state, once per inject session: whether
// it was set, its value, and whether it was exported.
const shellSaveFn = `_mac_secrets_save() {
  local _mac_secrets_exp=0
  case " ${MAC_SECRETS_INJECTED-} " in *" $1 "*) return 0 ;; esac
  if [ -n "${ZSH_VERSION-}" ]; then
    eval 'case "${(t)'"$1"'}" in *export*) _mac_secrets_exp=1 ;; esac'
  else
    case "
$(compgen -e)
" in *"
$1
"*) _mac_secrets_exp=1 ;; esac
  fi
  eval "_MAC_SECRETS_EXP_$1=$_mac_secrets_exp"
  if eval "[ -n \"\${$1+x}\" ]"; then
    eval "_MAC_SECRETS_PREV_$1=\"\${$1}\" _MAC_SECRETS_HAD_$1=1"
  else
    eval "_MAC_SECRETS_HAD_$1=0"
  fi
}
`

// writeInjectScript first undoes names this shell injected earlier that are not
// in the new set, then saves every new name, and publishes the full list in
// MAC_SECRETS_INJECTED before the first value is exported. A script that stops
// partway therefore leaves nothing that eject cannot restore.
func writeInjectScript(b *bytes.Buffer, pairs []transfer.Pair, target string) {
	names := make([]string, len(pairs))
	for i, p := range pairs {
		names[i] = p.Name
	}
	b.WriteString(shellRestoreFn + shellSaveFn)
	b.WriteString("for _mac_secrets_name in ${MAC_SECRETS_INJECTED-}; do\n")
	b.WriteString("  case \"$_mac_secrets_name\" in ''|*[!A-Za-z0-9_]*|[0-9]*) continue ;; esac\n")
	if len(names) > 0 {
		fmt.Fprintf(b, "  case \" %s \" in *\" $_mac_secrets_name \"*) continue ;; esac\n", strings.Join(names, " "))
	}
	b.WriteString("  _mac_secrets_restore \"$_mac_secrets_name\"\ndone\n")
	for _, name := range names {
		fmt.Fprintf(b, "_mac_secrets_save %s\n", name)
	}
	fmt.Fprintf(b, "export %s=%s\nexport %s=%s\nunset -f _mac_secrets_restore _mac_secrets_save\n", EnvInjected, transfer.ShellQuote(strings.Join(names, " ")), EnvSession, transfer.ShellQuote(target))
	for _, p := range pairs {
		fmt.Fprintf(b, "export %s=%s\n", p.Name, transfer.ShellQuote(p.Value))
	}
}

func (a *App) injectScriptCmd() *cobra.Command {
	var f sessionFlags
	cmd := &cobra.Command{Use: "__inject-script", Hidden: true, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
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
