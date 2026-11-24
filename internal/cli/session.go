package cli

import (
	"bytes"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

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

func (a *App) sessionSecrets(f sessionFlags, purpose string) ([]outputPair, string, error) {
	v, env, err := a.target()
	if err != nil {
		return nil, "", err
	}
	vals, err := v.Reveal(env, f.keys, purpose)
	if err != nil {
		return nil, "", err
	}
	pairs, err := a.mapSecrets(vals, f.prefix, f.lower, f.tf, shellIdent.MatchString, "shell variable")
	if err != nil {
		return nil, "", err
	}
	for _, p := range pairs {
		if p.name == EnvSession || p.name == EnvInjected || (purpose == "inject" && (p.name == "_mac_secrets_name" || p.name == "_mac_secrets_script" || p.name == "_mac_secrets_count")) {
			return nil, "", fmt.Errorf("secret maps to reserved session variable %q", p.name)
		}
	}
	return pairs, env.Path(), nil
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
			pairs = append(pairs, outputPair{EnvSession, target, ""})
			environ := mergeEnvironment(a.Environ(), pairs)
			if err := a.Close(); err != nil {
				return err
			}
			return a.Exec(path, []string{filepath.Base(shell), "-i"}, environ)
		}}
	f.register(cmd)
	return cmd
}

const cleanupScript = `for _mac_secrets_name in ${MAC_SECRETS_INJECTED-}; do
  case $_mac_secrets_name in ''|*[!A-Za-z0-9_]*|[0-9]*) continue ;; esac
  unset "$_mac_secrets_name"
done
`

func (a *App) injectScriptCmd() *cobra.Command {
	var f sessionFlags
	cmd := &cobra.Command{Use: "__inject-script", Hidden: true, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			pairs, target, err := a.sessionSecrets(f, "inject")
			if err != nil {
				return err
			}
			var b bytes.Buffer
			b.WriteString(cleanupScript)
			names := make([]string, 0, len(pairs))
			for _, p := range pairs {
				fmt.Fprintf(&b, "export %s=%s\n", p.name, shellQuote(p.val))
				names = append(names, p.name)
			}
			fmt.Fprintf(&b, "export %s=%s\nexport %s=%s\n", EnvInjected, shellQuote(strings.Join(names, " ")), EnvSession, shellQuote(target))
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

const hookBody = `mac-secrets() {
  %s
  case ${1-} in
    inject)
      shift
      local _mac_secrets_script _mac_secrets_name
      if _mac_secrets_script=$(command mac-secrets __inject-script "$@"); then
        eval "$_mac_secrets_script"
      else
        return $?
      fi
      ;;
    eject)
      local _mac_secrets_name _mac_secrets_count=0
      for _mac_secrets_name in ${MAC_SECRETS_INJECTED-}; do
        case $_mac_secrets_name in ''|*[!A-Za-z0-9_]*|[0-9]*) continue ;; esac
        unset "$_mac_secrets_name"
        _mac_secrets_count=$((_mac_secrets_count + 1))
      done
      unset MAC_SECRETS_INJECTED MAC_SECRETS_SESSION
      if [ "$_mac_secrets_count" -eq 0 ]; then
        printf 'Nothing injected\n' >&2
      else
        printf 'Ejected %%s secrets\n' "$_mac_secrets_count" >&2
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
			_, err := fmt.Fprintf(a.Stdout, hookBody, option)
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
