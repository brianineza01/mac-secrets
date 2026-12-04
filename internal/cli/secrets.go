package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/brianineza/mac-secrets/internal/crypto"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/transfer"
	"github.com/brianineza/mac-secrets/internal/vault"
)

// valueFlags are shared by add/update/set.
type valueFlags struct {
	generate bool
	length   int
	charset  string
	noHint   bool
}

func (f *valueFlags) register(cmd *cobra.Command) {
	cmd.Flags().BoolVarP(&f.generate, "generate", "g", false, "generate a random value instead of reading one")
	cmd.Flags().IntVarP(&f.length, "length", "l", 32, "generated length (characters; bytes for hex/base64)")
	cmd.Flags().StringVarP(&f.charset, "charset", "c", "alnum", "generated charset: "+strings.Join(crypto.Charsets(), ", "))
	cmd.Flags().BoolVar(&f.noHint, "no-hint", false, "don't keep the first 3 characters as a plaintext hint")
}

// readValue gets the secret value from the argument, the generator, a hidden
// terminal prompt, or stdin (byte for byte), in that order.
func (a *App) readValue(name string, args []string, f *valueFlags) ([]byte, bool, error) {
	if f.generate {
		if len(args) > 1 {
			return nil, false, fmt.Errorf("pass either a value or --generate, not both")
		}
		s, err := crypto.Random(f.charset, f.length)
		return []byte(s), true, err
	}
	if len(args) > 1 {
		return []byte(args[1]), false, nil
	}
	if a.StdinTTY {
		v, err := a.ReadPassword(fmt.Sprintf("Value for %q: ", name))
		return v, false, err
	}
	v, err := io.ReadAll(a.Stdin)
	return v, false, err
}

type storeFn func(v *vault.Vault, env store.Env, name string, value []byte, opt vault.Options) (string, error)

func (a *App) valueCmd(use, short string, aliases []string, fn storeFn) *cobra.Command {
	var f valueFlags
	cmd := &cobra.Command{
		Use:               use + " <key> [value]",
		Aliases:           aliases,
		Short:             short,
		Args:              cobra.RangeArgs(1, 2),
		ValidArgsFunction: a.completeFirstSecret,
		RunE: func(cmd *cobra.Command, args []string) error {
			v, env, err := a.target()
			if err != nil {
				return err
			}
			name := args[0]
			if !store.ValidName(name) {
				return invalidKeyError()
			}
			switch use {
			case "add":
				if _, err := v.Store.GetSecret(env, name); err == nil {
					return fmt.Errorf("secret %q in %s: %w", name, env.Path(), store.ErrExists)
				} else if !errors.Is(err, store.ErrNotFound) {
					return err
				}
			case "update":
				if _, err := v.Store.GetSecret(env, name); err != nil {
					return err
				}
			case "set":
				if _, err := v.Store.GetSecret(env, name); err != nil && !errors.Is(err, store.ErrNotFound) {
					return err
				}
			}
			value, generated, err := a.readValue(name, args, &f)
			if err != nil {
				return err
			}
			// Generated values never get a plaintext hint: the owner never typed
			// them, so the hint would only leak entropy.
			verb, err := fn(v, env, name, value, vault.Options{NoHint: f.noHint || generated})
			if err != nil {
				return err
			}
			extra := ""
			if generated {
				extra = fmt.Sprintf(" (generated %d characters)", len(value))
			}
			a.note("%s %q in %s%s", verb, name, env.Path(), extra)
			return nil
		},
	}
	f.register(cmd)
	return cmd
}

func invalidKeyError() error {
	return errors.New("specify a key of letters, digits, dots, dashes and underscores.")
}

func (a *App) addCmd() *cobra.Command {
	return a.valueCmd("add", "Add a new secret (fails if it exists)", nil,
		func(v *vault.Vault, env store.Env, name string, value []byte, opt vault.Options) (string, error) {
			return "Added", v.Add(env, name, value, opt)
		})
}

func (a *App) updateCmd() *cobra.Command {
	return a.valueCmd("update", "Change an existing secret (fails if missing)", nil,
		func(v *vault.Vault, env store.Env, name string, value []byte, opt vault.Options) (string, error) {
			return "Updated", v.Update(env, name, value, opt)
		})
}

func (a *App) setCmd() *cobra.Command {
	return a.valueCmd("set", "Add or update a secret", nil,
		func(v *vault.Vault, env store.Env, name string, value []byte, opt vault.Options) (string, error) {
			created, err := v.Set(env, name, value, opt)
			if created {
				return "Added", err
			}
			return "Updated", err
		})
}

func (a *App) completeFirstSecret(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) > 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return a.completeSecrets(cmd, args, toComplete)
}

func (a *App) reveal(name, purpose string) ([]byte, error) {
	v, env, err := a.target()
	if err != nil {
		return nil, err
	}
	if !store.ValidName(name) {
		return nil, invalidKeyError()
	}
	vals, err := v.Reveal(env, []string{name}, purpose)
	if err != nil {
		return nil, err
	}
	return vals[name], nil
}

func (a *App) showCmd() *cobra.Command {
	return &cobra.Command{
		Use:               "show <key>",
		Aliases:           []string{"get"},
		Short:             "Decrypt and print a secret (asks for Touch ID / password)",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeFirstSecret,
		RunE: func(cmd *cobra.Command, args []string) error {
			val, err := a.reveal(args[0], "show")
			if err != nil {
				return err
			}
			if a.StdoutTTY {
				val = append(val, '\n')
			}
			_, err = a.Stdout.Write(val)
			return err
		},
	}
}

func (a *App) cpCmd() *cobra.Command {
	var clearAfter time.Duration
	cmd := &cobra.Command{
		Use: "cp <key>", Aliases: []string{"copy"}, Short: "Copy a secret to the clipboard (asks for Touch ID / password)", Args: cobra.ExactArgs(1), ValidArgsFunction: a.completeFirstSecret,
		RunE: func(cmd *cobra.Command, args []string) error {
			duration := clearAfter
			if !cmd.Flags().Changed("clear-after") {
				if value := a.Getenv(EnvClipTime); value != "" {
					var err error
					duration, err = time.ParseDuration(value)
					if err != nil {
						return fmt.Errorf("invalid %s: %w", EnvClipTime, err)
					}
				}
			}
			if duration < 0 {
				return fmt.Errorf("clear-after must not be negative")
			}
			val, err := a.reveal(args[0], "copy")
			if err != nil {
				return err
			}
			count, err := a.Clipboard(val)
			if err != nil {
				return fmt.Errorf("copy to clipboard: %w", err)
			}
			if duration > 0 {
				if err := a.LaunchClipboardClear(count, duration); err != nil {
					if _, cerr := a.ClearClipboard(count); cerr != nil {
						return fmt.Errorf("schedule clipboard clearing: %w; clear clipboard: %v", err, cerr)
					}
					return fmt.Errorf("schedule clipboard clearing: %w", err)
				}
				a.note("Copied %q to the clipboard; clearing in %s", args[0], duration)
			} else {
				a.note("Copied %q to the clipboard", args[0])
			}
			return nil
		},
	}
	cmd.Flags().DurationVar(&clearAfter, "clear-after", 45*time.Second, "clear clipboard after duration (0 disables; env: "+EnvClipTime+")")
	return cmd
}

func (a *App) rmCmd() *cobra.Command {
	return &cobra.Command{
		Use:               "rm <key>...",
		Aliases:           []string{"remove", "delete"},
		Short:             "Remove secrets (the value is wiped; metadata and history are kept)",
		Args:              cobra.MinimumNArgs(1),
		ValidArgsFunction: a.completeSecrets,
		RunE: func(cmd *cobra.Command, args []string) error {
			v, env, err := a.target()
			if err != nil {
				return err
			}
			for _, name := range args {
				if !store.ValidName(name) {
					return invalidKeyError()
				}
			}
			if err := v.Remove(env, args...); err != nil {
				return err
			}
			for _, name := range args {
				a.note("Removed %q from %s", name, env.Path())
			}
			return nil
		},
	}
}

func (a *App) renameCmd() *cobra.Command {
	return &cobra.Command{Use: "rename <old> <new>", Aliases: []string{"mv"}, Short: "Rename a secret", Args: cobra.ExactArgs(2), ValidArgsFunction: a.completeFirstSecret,
		RunE: func(cmd *cobra.Command, args []string) error {
			v, env, err := a.target()
			if err != nil {
				return err
			}
			if err := v.Rename(env, args[0], args[1]); err != nil {
				return err
			}
			a.note("Renamed %q to %q in %s", args[0], args[1], env.Path())
			return nil
		},
	}
}

func (a *App) lsCmd() *cobra.Command {
	var all, long, short bool
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List secrets with hints and timestamps (no prompt)",
		Long: `List the secrets in the selected environment.

On a terminal this prints a table with each secret's 3-character hint and its
created/updated (and, with --all, removed) times. When piped it prints only
names, one per line, like ks. Use --long or --short to force either form.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			v, env, err := a.target()
			if err != nil {
				return err
			}
			secs, err := v.List(env, all)
			if err != nil {
				return err
			}
			if short || (!long && !a.StdoutTTY) {
				seen := map[string]bool{}
				var b strings.Builder
				for _, s := range secs {
					if !seen[s.Name] {
						seen[s.Name] = true
						b.WriteString(s.Name + "\n")
					}
				}
				_, err := io.WriteString(a.Stdout, b.String())
				return err
			}
			if len(secs) == 0 {
				a.note("No secrets in %s", env.Path())
				return nil
			}
			a.note("%s", env.Path())
			tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
			header := "NAME\tHINT\tCREATED\tUPDATED"
			if all {
				header += "\tREMOVED"
			}
			fmt.Fprintln(tw, header)
			for _, s := range secs {
				line := fmt.Sprintf("%s\t%s\t%s\t%s", s.Name, displayHint(s.Hint), fmtTime(s.CreatedAt), fmtTime(s.UpdatedAt))
				if all {
					removed := "-"
					if s.DeletedAt != nil {
						removed = fmtTime(*s.DeletedAt)
					}
					line += "\t" + removed
				}
				fmt.Fprintln(tw, line)
			}
			return tw.Flush()
		},
	}
	cmd.Flags().BoolVarP(&all, "all", "a", false, "include removed secrets")
	cmd.Flags().BoolVarP(&long, "long", "L", false, "always print the table")
	cmd.Flags().BoolVarP(&short, "short", "1", false, "always print names only")
	cmd.MarkFlagsMutuallyExclusive("long", "short")
	return cmd
}

func (a *App) historyCmd() *cobra.Command {
	var all bool
	var limit int
	var actions []string
	cmd := &cobra.Command{
		Use:   "history [key]",
		Short: "Show the audit log of adds, updates, removals and reveals (no prompt)",
		Long: `Show the append-only audit log for the selected environment, optionally
narrowed to one key. With --all, show events for every project.

Events are kept after secrets, environments or projects are removed.`,
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: a.completeFirstSecret,
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := a.Vault()
			if err != nil {
				return err
			}
			var f store.EventFilter
			if !all {
				p, e, err := a.selection()
				if err != nil {
					return err
				}
				if p != "" && e != "" {
					// explicit names work even for removed environments
					f.Project, f.Env = p, e
				} else {
					env, err := v.Resolve(p, e)
					if err != nil {
						return err
					}
					f.Project, f.Env = env.Project, env.Name
				}
			}
			if len(args) == 1 {
				f.Secret = args[0]
			}
			for _, act := range actions {
				if !strings.Contains(act, ".") {
					if act == "unlock" || act == "lock" || act == "policy" {
						act = "env." + act
					} else {
						act = "secret." + act
					}
				}
				f.Actions = append(f.Actions, act)
			}
			f.Limit = limit
			evs, err := v.Store.ListEvents(f)
			if err != nil {
				return err
			}
			if len(evs) == 0 {
				a.note("No history")
				return nil
			}
			tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "TIME\tACTION\tTARGET\tDETAIL")
			for _, e := range evs {
				target := e.Project
				if e.Env != "" {
					target += "/" + e.Env
				}
				if e.Secret != "" {
					target += "/" + e.Secret
				}
				detail := e.Detail
				if detail == "" {
					detail = "-"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", fmtTime(e.At), e.Action, target, detail)
			}
			return tw.Flush()
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "show events for all projects and environments")
	cmd.Flags().IntVarP(&limit, "limit", "n", 50, "show the N most recent events (0 = all)")
	cmd.Flags().StringSliceVar(&actions, "action", nil, "only these actions (add, update, remove, rename, reveal, unlock, lock, policy, or full names like env.create)")
	return cmd
}

func exportNameKind(format string) string {
	switch format {
	case "shell":
		return "shell variable"
	case "tfvars", "tfvars-json":
		return "Terraform variable"
	default:
		return "dotenv key"
	}
}

func (a *App) exportCmd() *cobra.Command {
	var format string
	var naming transfer.Naming
	cmd := &cobra.Command{
		Use:   "export [key]...",
		Short: "Print secrets as dotenv, shell, JSON or Terraform tfvars (one Touch ID / password prompt)",
		Example: `  mac-secrets export > .env
  eval "$(mac-secrets -e dev export --format shell)"
  mac-secrets -e shared,dev export > .env
  mac-secrets export --format json API_KEY DB_URL
  mac-secrets export -f tfvars > secrets.auto.tfvars
  mac-secrets export --prefix TF_VAR_ --lowercase`,
		ValidArgsFunction: a.completeSecrets,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !transfer.ValidFormat(format) {
				return fmt.Errorf("unknown format %q (dotenv, shell, json, tfvars, tfvars-json)", format)
			}
			if naming.TF && (format == "tfvars" || format == "tfvars-json") {
				return errors.New("--tf is for environment variables; use -f tfvars for Terraform variable files")
			}
			vals, _, err := a.revealLayered(args, "export")
			if err != nil {
				return err
			}
			pairs, err := a.mapSecrets(naming, vals, func(name string) bool { return transfer.NameOK(format, name) }, exportNameKind(format))
			if err != nil {
				return err
			}
			out, err := transfer.Render(format, pairs)
			if err != nil {
				return err
			}
			// One write, so a failed export (e.g. disk full) is an error.
			_, err = a.Stdout.Write(out)
			return err
		},
	}
	cmd.Flags().StringVarP(&format, "format", "f", "dotenv", "output format: dotenv, shell, json, tfvars, tfvars-json")
	registerNaming(cmd, &naming)
	return cmd
}

func (a *App) runCmd() *cobra.Command {
	var f sessionFlags
	cmd := &cobra.Command{
		Use:   "run [flags] -- <command> [args]...",
		Short: "Run a command with the environment's secrets as env vars (one prompt)",
		Example: `  mac-secrets -p myapp -e prod run -- ./deploy.sh
  mac-secrets -e shared -e dev run -- ./server
  mac-secrets run -k DATABASE_URL -- psql
  mac-secrets run --prefix TF_VAR_ --lowercase -- terraform plan`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := a.LookPath(args[0])
			if err != nil {
				return err
			}
			vals, _, err := a.revealLayered(f.keys, "run")
			if err != nil {
				return err
			}
			// Without renaming, any name is passed through untouched.
			pairs, err := a.mapSecrets(f.Naming, vals, func(name string) bool {
				return (f.Prefix == "" && !f.Lowercase) || transfer.ShellIdent(name)
			}, "environment variable")
			if err != nil {
				return err
			}
			environ := mergeEnvironment(a.Environ(), pairs)
			a.Close()
			return a.Exec(path, args, environ)
		},
	}
	f.register(cmd)
	return cmd
}

func (a *App) generateCmd() *cobra.Command {
	var length int
	var charset string
	cmd := &cobra.Command{
		Use:     "generate",
		Aliases: []string{"gen"},
		Short:   "Print a random value without storing it",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := crypto.Random(charset, length)
			if err != nil {
				return err
			}
			if a.StdoutTTY {
				s += "\n"
			}
			_, err = io.WriteString(a.Stdout, s)
			return err
		},
	}
	cmd.Flags().IntVarP(&length, "length", "l", 32, "length (characters; bytes for hex/base64)")
	cmd.Flags().StringVarP(&charset, "charset", "c", "alnum", "charset: "+strings.Join(crypto.Charsets(), ", "))
	return cmd
}
