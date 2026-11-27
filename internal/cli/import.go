package cli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/brianineza/mac-secrets/internal/importer"
	"github.com/brianineza/mac-secrets/internal/vault"
)

func (a *App) importCmd() *cobra.Command {
	var format, prefix, strip string
	var overwrite, skipExisting, expand, skipInvalid, dryRun, noHint, fromClipboard, uppercase bool
	cmd := &cobra.Command{
		Use:   "import [file|-]",
		Short: "Import secrets from env, dotenv, JSON or Terraform tfvars text",
		Long: `Import secrets into the selected environment.

The input defaults to stdin ("-" is stdin too); --clipboard reads the
clipboard instead. --format auto picks env, unless the name ends in .tfvars
(Terraform) or .json / .tfvars.json (JSON). The env format also understands
export, set, setx, $Env:NAME =, fish "set -x" and AWS credentials files;
"dotenv" is the strict dotenv dialect.

Every value is checked before anything is written. Lines that can't be
parsed are printed as "line N: ..." and fail the import; nothing is stored.

When keys already exist, --overwrite replaces them and --skip-existing leaves
them. With neither, an interactive terminal asks (update all, skip existing,
choose each, or abort); without a terminal, or with --dry-run, existing keys
abort the import and nothing is stored. The writes happen in one database
transaction and updating existing keys prompts for Touch ID once.`,
		Example: `  mac-secrets import .env
  mac-secrets import --clipboard --uppercase
  mac-secrets import --overwrite --expand --format dotenv - < .env.prod
  mac-secrets import --strip-prefix TF_VAR_ secrets.auto.tfvars
  mac-secrets import --dry-run .env`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if fromClipboard && len(args) > 0 {
				return fmt.Errorf("--clipboard can't be combined with a file argument")
			}
			var data []byte
			var filename string
			var err error
			if fromClipboard {
				data, err = a.readClipboard()
			} else {
				data, filename, err = a.readImport(args)
			}
			if err != nil {
				return err
			}
			if expand && (format == "json" || format == "tfvars" || format == "tfvars-json") {
				return fmt.Errorf("--expand is only valid for dotenv input")
			}
			plan, err := importer.Prepare(data, importer.Options{
				Format: format, Filename: filename, Expand: expand, Lookup: a.lookupEnv,
				SkipInvalid: skipInvalid, Prefix: prefix, StripPrefix: strip, Uppercase: uppercase,
			})
			if err != nil {
				if strings.Contains(err.Error(), "expand is only valid") {
					return fmt.Errorf("--expand is only valid for dotenv input")
				}
				return err
			}
			for _, w := range plan.Warnings {
				a.note("warning: %s", w)
			}
			if plan.Errors > 0 {
				for _, r := range plan.Rows {
					if r.Status == "error" {
						a.note("line %d: %s", r.Line, r.Error)
					}
				}
				return fmt.Errorf("%d line%s can't be imported; nothing was stored", plan.Errors, plural(plan.Errors))
			}
			v, env, err := a.target()
			if err != nil {
				return err
			}
			opt := vault.ImportOptions{
				Overwrite: overwrite, SkipExisting: skipExisting, NoHint: noHint, DryRun: dryRun, Via: "import",
			}
			if !overwrite && !skipExisting {
				// Find out which keys exist before deciding how to proceed.
				probe := opt
				probe.DryRun = true
				pre, err := v.Import(env, plan.Entries, probe)
				if err != nil {
					return err
				}
				if len(pre.Undecided) > 0 && dryRun {
					// Scripts use --dry-run to detect conflicts: keep failing on them.
					return fmt.Errorf("import aborted, existing keys would be overwritten: %s", strings.Join(pre.Undecided, ", "))
				}
				if len(pre.Undecided) > 0 && a.StdinTTY && a.StdoutTTY {
					plan.Apply(pre)
					update, skip, err := a.askImportDecisions(plan, pre)
					if err != nil {
						return err
					}
					opt.Update, opt.Skip = update, skip
				}
			}
			res, err := v.Import(env, plan.Entries, opt)
			if err != nil {
				return err
			}
			if dryRun {
				for _, n := range res.Added {
					a.note("would add %s", n)
				}
				for _, n := range res.Updated {
					a.note("would update %s", n)
				}
				for _, n := range res.Skipped {
					a.note("would skip %s", n)
				}
			}
			tail := ""
			if dryRun {
				tail = " (dry run)"
			}
			a.note("Imported %d new, updated %d, skipped %d into %s%s",
				len(res.Added), len(res.Updated), len(res.Skipped), env.Path(), tail)
			if !dryRun && len(res.Updated) > 0 {
				a.note("Updated: %s", strings.Join(res.Updated, ", "))
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&format, "format", "f", "auto", "input format: auto, env, dotenv, tfvars, tfvars-json, json")
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "replace secrets that already exist")
	cmd.Flags().BoolVar(&skipExisting, "skip-existing", false, "leave existing secrets unchanged")
	cmd.Flags().BoolVar(&expand, "expand", false, "expand ${VAR}, $VAR and ${VAR:-default} in dotenv values")
	cmd.Flags().BoolVar(&skipInvalid, "skip-invalid", false, "skip non-string tfvars values and invalid key names")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "print what would change and write nothing")
	cmd.Flags().StringVar(&prefix, "prefix", "", "prepend this to each key")
	cmd.Flags().StringVar(&strip, "strip-prefix", "", "remove this prefix from each key before --prefix is added")
	cmd.Flags().BoolVar(&noHint, "no-hint", false, "don't keep the first 3 characters as a plaintext hint")
	cmd.Flags().BoolVar(&fromClipboard, "clipboard", false, "read the input from the clipboard instead of a file or stdin")
	cmd.Flags().BoolVar(&uppercase, "uppercase", false, "convert every key to upper case")
	cmd.MarkFlagsMutuallyExclusive("overwrite", "skip-existing")
	return cmd
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func (a *App) readClipboard() ([]byte, error) {
	if a.ReadClipboard != nil {
		return a.ReadClipboard()
	}
	return exec.Command("pbpaste").Output()
}

// askImportDecisions prints the plan and asks what to do with existing keys.
// It returns the keys to update and to skip; abort and EOF are errors.
func (a *App) askImportDecisions(plan *importer.Plan, pre vault.ImportResult) (update, skip []string, err error) {
	if len(pre.Added) > 0 {
		a.note("New: %s", strings.Join(pre.Added, ", "))
	}
	a.note("Existing: %s", strings.Join(pre.Undecided, ", "))
	in := bufio.NewReader(a.Stdin)
	ask := func(prompt string, valid func(string) bool) (string, error) {
		for {
			fmt.Fprint(a.Stderr, prompt)
			line, rerr := in.ReadString('\n')
			ans := strings.ToLower(strings.TrimSpace(line))
			if valid(ans) {
				return ans, nil
			}
			if rerr != nil { // EOF (or a read failure) without a valid answer
				fmt.Fprintln(a.Stderr)
				return "", fmt.Errorf("import aborted")
			}
		}
	}
	n := len(pre.Undecided)
	ans, err := ask(fmt.Sprintf("%d existing key%s: [u]pdate all / [s]kip existing / [c]hoose each / [a]bort? ", n, plural(n)),
		func(s string) bool { return slices.Contains([]string{"u", "s", "c", "a"}, s) })
	if err != nil {
		return nil, nil, err
	}
	switch ans {
	case "u":
		return slices.Clone(pre.Undecided), nil, nil
	case "s":
		return nil, slices.Clone(pre.Undecided), nil
	case "a":
		return nil, nil, fmt.Errorf("import aborted")
	}
	for _, k := range pre.Undecided {
		yn, err := ask(fmt.Sprintf("Update %s? [y/n] ", k), func(s string) bool { return s == "y" || s == "n" })
		if err != nil {
			return nil, nil, err
		}
		if yn == "y" {
			update = append(update, k)
		} else {
			skip = append(skip, k)
		}
	}
	return update, skip, nil
}

func (a *App) readImport(args []string) ([]byte, string, error) {
	if len(args) == 0 || args[0] == "-" {
		data, err := io.ReadAll(a.Stdin)
		return data, "", err
	}
	data, err := os.ReadFile(args[0])
	return data, args[0], err
}

// lookupEnv resolves a dotenv reference from the process environment.
// Environ can see an empty value; Getenv covers tests that only set a map.
func (a *App) lookupEnv(key string) (string, bool) {
	if a.Environ != nil {
		for _, kv := range a.Environ() {
			name, val, ok := strings.Cut(kv, "=")
			if ok && name == key {
				return val, true
			}
		}
	}
	if a.Getenv != nil {
		if v := a.Getenv(key); v != "" {
			return v, true
		}
	}
	return "", false
}
