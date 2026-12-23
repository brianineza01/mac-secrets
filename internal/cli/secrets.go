package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/brianineza/mac-secrets/internal/audit"
	"github.com/brianineza/mac-secrets/internal/crypto"
	"github.com/brianineza/mac-secrets/internal/dotenv"
	"github.com/brianineza/mac-secrets/internal/guard"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/tfvars"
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
	var allowAgent bool
	cmd := &cobra.Command{
		Use:               "show <key>",
		Aliases:           []string{"get"},
		Short:             "Decrypt and print a secret (asks for Touch ID / password)",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeFirstSecret,
		RunE: func(cmd *cobra.Command, args []string) error {
			a.updateAudit(func(au *store.Audit) { au.Output = a.stdoutTarget() })
			if err := a.guardAgentExpose("show", allowAgent); err != nil {
				return err
			}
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
	cmd.Flags().BoolVar(&allowAgent, "allow-agent", false, "allow printing a secret inside an agent session (audit-logged)")
	return cmd
}

func (a *App) cpCmd() *cobra.Command {
	var clearAfter time.Duration
	var allowAgent bool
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
			a.updateAudit(func(au *store.Audit) {
				au.Output = "clipboard"
				if duration > 0 {
					au.Output += " (cleared after " + duration.String() + ")"
				}
			})
			if err := a.guardAgentExpose("cp", allowAgent); err != nil {
				return err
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
	cmd.Flags().BoolVar(&allowAgent, "allow-agent", false, "allow copying a secret to clipboard inside an agent session (audit-logged)")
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
			secs, err := v.Store.ListSecrets(env, all)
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
	var all, verbose, asJSON bool
	var limit int
	var actions []string
	cmd := &cobra.Command{
		Use:   "history [key]",
		Short: "Show the audit log of adds, updates, removals and reveals (no prompt)",
		Long: `Show the append-only audit log for the selected environment, optionally
narrowed to one key. With --all, show events for every project.

Each event records who acted (macOS user), through what (cli or web, the
command, and for run the program and its redacted arguments), the working
directory, the calling processes, the terminal or SSH client, and where the
plaintext went. --verbose prints that context; --json prints everything.
Refused Touch ID / password prompts are recorded as auth.denied.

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
				f.Actions = append(f.Actions, store.NormalizeAction(act))
			}
			f.Limit = limit
			evs, err := v.Store.ListEvents(f)
			if err != nil {
				return err
			}
			if asJSON {
				if evs == nil {
					evs = []store.Event{}
				}
				enc := json.NewEncoder(a.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(evs)
			}
			if len(evs) == 0 {
				a.note("No history")
				return nil
			}
			if verbose {
				return a.printHistoryVerbose(evs)
			}
			tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "TIME\tACTION\tTARGET\tWHO\tVIA\tDETAIL")
			for _, e := range evs {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", fmtTime(e.At), e.Action, eventTarget(e), dash(eventWho(e.Invocation)), dash(eventVia(e.Invocation)), dash(e.Detail))
			}
			return tw.Flush()
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "show events for all projects and environments")
	cmd.Flags().IntVarP(&limit, "limit", "n", 50, "show the N most recent events (0 = all)")
	cmd.Flags().StringSliceVar(&actions, "action", nil, "only these actions (add, update, remove, rename, reveal, unlock, lock, policy, denied, or full names like env.create)")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "also print who ran what, from where, and where the plaintext went")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print events and their full context as JSON")
	cmd.MarkFlagsMutuallyExclusive("verbose", "json")
	return cmd
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func eventTarget(e store.Event) string {
	target := e.Project
	if e.Env != "" {
		target += "/" + e.Env
	}
	if e.Secret != "" {
		target += "/" + e.Secret
	}
	return dash(target)
}

// eventWho is the macOS account that acted.
func eventWho(inv *store.Invocation) string {
	if inv == nil {
		return ""
	}
	return inv.User
}

// eventVia is "cli run terraform" or "web POST /api/reveal".
func eventVia(inv *store.Invocation) string {
	if inv == nil {
		return ""
	}
	via := inv.Channel
	if inv.Channel == "web" {
		return strings.TrimSpace(via + " " + inv.Endpoint)
	}
	via = strings.TrimSpace(via + " " + inv.Command)
	if inv.ExecPath != "" {
		via += " " + filepath.Base(inv.ExecPath)
	}
	return via
}

// printHistoryVerbose prints each event with its invocation's context,
// abbreviated when the previous event came from the same invocation.
func (a *App) printHistoryVerbose(evs []store.Event) error {
	var b strings.Builder
	var last int64 = -1
	for i, e := range evs {
		if i > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "%s  %s  %s", fmtTime(e.At), e.Action, eventTarget(e))
		if e.Detail != "" {
			fmt.Fprintf(&b, "  (%s)", e.Detail)
		}
		b.WriteString("\n")
		line := func(label, value string) {
			if value != "" {
				fmt.Fprintf(&b, "  %-9s %s\n", label, value)
			}
		}
		line("auth", e.Auth)
		line("from", e.Device)
		inv := e.Invocation
		if inv == nil {
			line("context", "not recorded (event predates context recording)")
			continue
		}
		if inv.ID == last {
			line("context", "same invocation as above")
			continue
		}
		last = inv.ID
		who := inv.User
		if inv.UID != "" {
			who += " (uid " + inv.UID + ")"
		}
		if inv.Host != "" {
			who += " on " + inv.Host
		}
		line("who", strings.TrimSpace(who))
		via := strings.TrimSpace(inv.Channel + " " + inv.Command)
		if inv.Flags != "" {
			via += " " + inv.Flags
		}
		line("via", via)
		if inv.ExecPath != "" {
			line("exec", strings.TrimSpace(inv.ExecPath+"  argv: "+strings.Join(inv.ExecArgv, " ")))
		}
		line("endpoint", inv.Endpoint)
		line("browser", inv.UserAgent)
		line("session", inv.WebSession)
		line("input", inv.Input)
		line("output", inv.Output)
		line("cwd", inv.Cwd)
		if inv.PID != 0 {
			chain := []string{fmt.Sprintf("%d", inv.PID)}
			for _, p := range inv.Parents {
				chain = append(chain, fmt.Sprintf("%d %s", p.PID, p.Path))
			}
			line("process", strings.Join(chain, " <- "))
		}
		line("tty", inv.TTY)
		line("ssh", inv.SSHClient)
		if inv.Executable != "" || inv.Version != "" {
			line("binary", strings.TrimSpace(inv.Executable+" "+inv.Version))
		}
	}
	_, err := io.WriteString(a.Stdout, b.String())
	return err
}

var shellIdent = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// applyOutputName lowercases the secret name, then prepends prefix. The
// prefix itself is not lowercased, so DB_PASSWORD with prefix TF_VAR_ becomes
// TF_VAR_db_password.
func applyOutputName(name, prefix string, lower bool) string {
	if lower {
		name = strings.ToLower(name)
	}
	return prefix + name
}

func exportNameOK(format, name string) bool {
	switch format {
	case "shell":
		return shellIdent.MatchString(name)
	case "tfvars", "tfvars-json":
		return tfvars.ValidName(name)
	case "dotenv":
		return store.ValidName(name)
	case "json":
		return true
	default:
		return false
	}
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
	var format, prefix string
	var lower, tf, allowAgent bool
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
			switch format {
			case "dotenv", "shell", "json", "tfvars", "tfvars-json":
			default:
				return fmt.Errorf("unknown format %q (dotenv, shell, json, tfvars, tfvars-json)", format)
			}
			if tf && (format == "tfvars" || format == "tfvars-json") {
				return errors.New("--tf is for environment variables; use -f tfvars for Terraform variable files")
			}
			a.updateAudit(func(au *store.Audit) { au.Output = a.stdoutTarget() })
			if err := a.guardAgentExpose("export", allowAgent); err != nil {
				return err
			}
			vals, _, err := a.revealLayered(args, "export")
			if err != nil {
				return err
			}
			pairs, err := a.mapSecrets(vals, prefix, lower, tf, func(name string) bool { return exportNameOK(format, name) }, exportNameKind(format))
			if err != nil {
				return err
			}
			var out bytes.Buffer
			switch format {
			case "json", "tfvars-json":
				obj := make(map[string]string, len(pairs))
				for _, p := range pairs {
					obj[p.name] = p.val
				}
				enc := json.NewEncoder(&out)
				enc.SetIndent("", "  ")
				if err := enc.Encode(obj); err != nil {
					return err
				}
			case "shell":
				for _, p := range pairs {
					fmt.Fprintf(&out, "export %s=%s\n", p.name, shellQuote(p.val))
				}
			case "tfvars":
				entries := make([]tfvars.Entry, len(pairs))
				for i, p := range pairs {
					entries[i] = tfvars.Entry{Key: p.name, Value: p.val}
				}
				out.Write(tfvars.Format(entries))
			default:
				entries := make([]dotenv.Entry, len(pairs))
				for i, p := range pairs {
					entries[i] = dotenv.Entry{Key: p.name, Value: p.val}
				}
				out.Write(dotenv.Format(entries))
			}
			// One write, so a failed export (e.g. disk full) is an error.
			_, err = a.Stdout.Write(out.Bytes())
			return err
		},
	}
	cmd.Flags().StringVarP(&format, "format", "f", "dotenv", "output format: dotenv, shell, json, tfvars, tfvars-json")
	cmd.Flags().StringVar(&prefix, "prefix", "", "prepend this to each name (after --lowercase)")
	cmd.Flags().BoolVar(&lower, "lowercase", false, "lowercase names before applying --prefix")
	cmd.Flags().BoolVar(&tf, "tf", false, "also add TF_VAR_ copies of lowercase secret names")
	cmd.Flags().BoolVar(&allowAgent, "allow-agent", false, "allow exporting secrets inside an agent session (audit-logged)")
	return cmd
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// collectRunSecretNames returns the mapped environment variable names that
// `run` will inject, using only unencrypted metadata (never prompting).
func collectRunSecretNames(v *vault.Vault, envs []store.Env, keys []string, prefix string, lower, tf bool) map[string]bool {
	rawNames := map[string]bool{}
	if len(keys) > 0 {
		for _, k := range keys {
			rawNames[k] = true
		}
	} else {
		for _, env := range envs {
			if secs, err := v.Store.ListSecrets(env, false); err == nil {
				for _, s := range secs {
					rawNames[s.Name] = true
				}
			}
		}
	}
	names := make(map[string]bool, len(rawNames)*2)
	for name := range rawNames {
		names[applyOutputName(name, prefix, lower)] = true
		if tf {
			names["TF_VAR_"+strings.ToLower(name)] = true
		}
	}
	for _, env := range envs {
		if _, err := v.Store.GetAWSSSOBinding(env); err == nil {
			names["AWS_ACCESS_KEY_ID"] = true
			names["AWS_SECRET_ACCESS_KEY"] = true
			names["AWS_SESSION_TOKEN"] = true
			break
		}
	}
	return names
}

func (a *App) runCmd() *cobra.Command {
	var keys []string
	var prefix, redactModeStr string
	var lower, tf, noRedact, noGuard, allowEscalated bool
	cmd := &cobra.Command{
		Use:   "run [flags] -- <command> [args]...",
		Short: "Run a command with the environment's secrets as env vars (one prompt)",
		Example: `  mac-secrets -p myapp -e prod run -- ./deploy.sh
  mac-secrets -e shared -e dev run -- ./server
  mac-secrets run -k DATABASE_URL -- psql
  mac-secrets run --prefix TF_VAR_ --lowercase -- terraform plan`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mode := guard.RedactMode(redactModeStr)
			switch mode {
			case guard.RedactModeRedact, guard.RedactModeFail:
			default:
				return fmt.Errorf("unknown --redact-mode %q (redact, fail)", redactModeStr)
			}
			if noRedact && cmd.Flags().Changed("redact-mode") {
				return errors.New("cannot combine --no-redact with --redact-mode")
			}

			path, err := a.LookPath(args[0])
			if err != nil {
				return err
			}
			outputDesc := "environment of the command"
			if noRedact {
				outputDesc = "environment of the command (no-redact)"
			}
			a.updateAudit(func(au *store.Audit) {
				au.ExecPath = audit.Clean(absPath(path))
				au.ExecArgv = audit.Redact(args)
				au.Output = outputDesc
			})
			v, envs, err := a.targets()
			if err != nil {
				return err
			}

			// Layer 2: Pre-execution Shell AST & interpreter guard (runs before
			// Touch ID / decryption using metadata secret names).
			agentCtx := a.agentContext()
			if noGuard {
				if len(envs) > 0 {
					if err := v.Store.LogEvent(store.ActionGuardOverride, envs[0], "", "run --no-guard"); err != nil {
						return fmt.Errorf("record audit event for --no-guard: %w", err)
					}
				}
			} else {
				wd, _ := os.Getwd()
				if a.audit != nil && a.audit.Cwd != "" {
					wd = a.audit.Cwd
				}
				req := guard.Request{
					Argv:        args,
					SecretNames: collectRunSecretNames(v, envs, keys, prefix, lower, tf),
					WorkDir:     wd,
					StdinTTY:    a.StdinTTY,
					Agent:       agentCtx,
				}
				eval := a.Evaluator
				if eval == nil {
					eval = guard.ASTGuard{}
				}
				decision := eval.Evaluate(req)
				switch decision.Action {
				case guard.ActionBlock:
					blockErr := fmt.Errorf("blocked by secret guard [%s]: %s (pass --no-guard to override)", decision.RuleID, decision.Reason)
					if len(envs) > 0 {
						if err := v.Store.LogEvent(store.ActionGuardBlock, envs[0], "", fmt.Sprintf("run blocked [%s]: %s", decision.RuleID, decision.Reason)); err != nil {
							return fmt.Errorf("%w (audit write failed: %v)", blockErr, err)
						}
					}
					return blockErr
				case guard.ActionEscalate:
					esc := a.Escalator
					if esc == nil {
						esc = guard.DefaultEscalator{AllowEscalated: allowEscalated}
					}
					allowed, reason, err := esc.Approve(cmd.Context(), req, decision)
					if err != nil {
						return err
					}
					if !allowed {
						if reason == "" {
							reason = fmt.Sprintf("escalated command denied [%s]: %s", decision.RuleID, decision.Reason)
						}
						denyErr := errors.New(reason)
						if len(envs) > 0 {
							if err := v.Store.LogEvent(store.ActionGuardBlock, envs[0], "", fmt.Sprintf("run escalated/denied [%s]: %s", decision.RuleID, decision.Reason)); err != nil {
								return fmt.Errorf("%w (audit write failed: %v)", denyErr, err)
							}
						}
						return denyErr
					}
					if allowEscalated {
						if len(envs) > 0 {
							if err := v.Store.LogEvent(store.ActionGuardOverride, envs[0], "", fmt.Sprintf("run --allow-escalated [%s]: %s", decision.RuleID, decision.Reason)); err != nil {
								return fmt.Errorf("record audit event for --allow-escalated: %w", err)
							}
						}
					} else if !agentCtx.IsAgent {
						a.note("guard notice [%s]: %s (output redaction active)", decision.RuleID, decision.Reason)
					}
				}
			}
			if noRedact && len(envs) > 0 {
				if err := v.Store.LogEvent(store.ActionGuardOverride, envs[0], "", "run --no-redact"); err != nil {
					return fmt.Errorf("record audit event for --no-redact: %w", err)
				}
			}

			sets, err := v.RevealForRun(cmd.Context(), envs, keys)
			if err != nil {
				return err
			}
			merged := map[string][]byte{}
			var winningAWS *vault.RunAWSCreds
			var winningAWSEnv string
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
				if set.AWS != nil {
					if shadowed := stripShadowedAWSKeys(merged); len(shadowed) > 0 {
						a.note("%s aws-sso overrides stored secret(s): %s", set.Env.Path(), strings.Join(shadowed, ", "))
					}
					winningAWS = set.AWS
					winningAWSEnv = set.Env.Path()
				} else if winningAWS != nil && hasExplicitStaticAWSCreds(set.Values) {
					a.note("%s static AWS credentials override aws-sso from %s", set.Env.Path(), winningAWSEnv)
					winningAWS = nil
					winningAWSEnv = ""
				}
			}
			pairs, err := a.mapSecrets(merged, prefix, lower, tf, func(name string) bool {
				return (prefix == "" && !lower) || shellIdent.MatchString(name)
			}, "environment variable")
			if err != nil {
				return err
			}
			scrubberSecrets := make([]guard.Secret, 0, len(pairs)+3)
			for _, p := range pairs {
				scrubberSecrets = append(scrubberSecrets, guard.Secret{Name: p.name, Value: p.val})
			}
			inherited := a.Environ()
			if winningAWS != nil {
				inherited = stripEnvironmentVars(inherited, awsSSOShadowedKeys)
				awsPairs := []outputPair{
					{name: "AWS_ACCESS_KEY_ID", val: winningAWS.Creds.AccessKeyID},
					{name: "AWS_SECRET_ACCESS_KEY", val: winningAWS.Creds.SecretAccessKey},
					{name: "AWS_SESSION_TOKEN", val: winningAWS.Creds.SessionToken},
					{name: "AWS_REGION", val: winningAWS.Binding.Region},
					{name: "AWS_SDK_LOAD_CONFIG", val: "0"},
				}
				pairs = mergeOutputPairs(pairs, awsPairs)
				scrubberSecrets = append(scrubberSecrets,
					guard.Secret{Name: "AWS_ACCESS_KEY_ID", Value: winningAWS.Creds.AccessKeyID},
					guard.Secret{Name: "AWS_SECRET_ACCESS_KEY", Value: winningAWS.Creds.SecretAccessKey},
					guard.Secret{Name: "AWS_SESSION_TOKEN", Value: winningAWS.Creds.SessionToken},
				)
			}
			environ := mergeEnvironment(inherited, pairs)
			a.Close()

			opt := RunOptions{
				Secrets:    scrubberSecrets,
				NoRedact:   noRedact,
				RedactMode: mode,
				Agent:      agentCtx,
			}
			if a.Supervise != nil {
				return a.Supervise(cmd.Context(), path, args, environ, opt)
			}
			if a.Exec != nil {
				return a.Exec(path, args, environ)
			}
			return a.superviseChild(cmd.Context(), path, args, environ, opt)
		},
	}
	cmd.Flags().StringSliceVarP(&keys, "key", "k", nil, "only inject these keys (default: all)")
	cmd.Flags().StringVar(&prefix, "prefix", "", "prepend this to each variable name (after --lowercase)")
	cmd.Flags().BoolVar(&lower, "lowercase", false, "lowercase names before applying --prefix")
	cmd.Flags().BoolVar(&tf, "tf", false, "also add TF_VAR_ copies of lowercase secret names")
	cmd.Flags().BoolVar(&noRedact, "no-redact", false, "disable stdout/stderr secret redaction (audit-logged)")
	cmd.Flags().StringVar(&redactModeStr, "redact-mode", string(guard.RedactModeRedact), "output leak handling: redact or fail")
	cmd.Flags().BoolVar(&noGuard, "no-guard", false, "bypass the pre-execution shell AST command guard (audit-logged)")
	cmd.Flags().BoolVar(&allowEscalated, "allow-escalated", false, "allow commands flagged as escalated by the pre-execution guard (audit-logged)")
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
