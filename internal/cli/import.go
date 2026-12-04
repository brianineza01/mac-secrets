package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/brianineza/mac-secrets/internal/transfer"
	"github.com/brianineza/mac-secrets/internal/vault"
)

func (a *App) importCmd() *cobra.Command {
	var format, prefix, strip string
	var overwrite, skipExisting, expand, skipInvalid, dryRun, noHint bool
	cmd := &cobra.Command{
		Use:   "import [file]",
		Short: "Import secrets from a dotenv, JSON or Terraform tfvars file",
		Long: `Import secrets into the selected environment.

The file defaults to stdin ("-" is stdin too). --format auto picks dotenv,
unless the name ends in .tfvars (Terraform) or .json / .tfvars.json (JSON).

Every value is checked before anything is written. Without --overwrite or
--skip-existing, an existing key aborts the import and nothing is stored.
The writes then happen in one database transaction.

Importing only new keys does not prompt. Overwriting existing values prompts
once, before the write. --dry-run prints the plan and does not prompt.`,
		Example: `  mac-secrets import .env
  mac-secrets import --overwrite --expand - < .env.prod
  mac-secrets import --strip-prefix TF_VAR_ secrets.auto.tfvars
  mac-secrets import --dry-run .env`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			data, filename, err := a.readImport(args)
			if err != nil {
				return err
			}
			resolved := transfer.ResolveFormat(format, filename, "")
			if resolved == "" {
				return fmt.Errorf("unknown format %q (auto, dotenv, tfvars, tfvars-json, json)", format)
			}
			if expand && resolved != "dotenv" {
				return fmt.Errorf("--expand is only valid for dotenv input")
			}
			imported, err := transfer.ParseImport(data, transfer.ImportOptions{
				Format: resolved, Filename: filename, Expand: expand, SkipInvalid: skipInvalid,
				Prefix: prefix, StripPrefix: strip, Lookup: a.lookupEnv, WarnPrefix: "warning: ", Detailed: true,
			})
			for _, w := range imported.Warnings {
				a.note("%s", w)
			}
			if err != nil {
				return err
			}
			v, env, err := a.target()
			if err != nil {
				return err
			}
			res, err := v.Import(env, imported.Entries, vault.ImportOptions{
				Overwrite:    overwrite,
				SkipExisting: skipExisting,
				NoHint:       noHint,
				DryRun:       dryRun,
			})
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
				len(res.Added), len(res.Updated), len(res.Skipped)+imported.Skipped, env.Path(), tail)
			return nil
		},
	}
	cmd.Flags().StringVarP(&format, "format", "f", "auto", "input format: auto, dotenv, tfvars, tfvars-json, json")
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "replace secrets that already exist")
	cmd.Flags().BoolVar(&skipExisting, "skip-existing", false, "leave existing secrets unchanged")
	cmd.Flags().BoolVar(&expand, "expand", false, "expand ${VAR}, $VAR and ${VAR:-default} in dotenv values")
	cmd.Flags().BoolVar(&skipInvalid, "skip-invalid", false, "skip non-string tfvars values and invalid key names")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "print what would change and write nothing")
	cmd.Flags().StringVar(&prefix, "prefix", "", "prepend this to each key")
	cmd.Flags().StringVar(&strip, "strip-prefix", "", "remove this prefix from each key before --prefix is added")
	cmd.Flags().BoolVar(&noHint, "no-hint", false, "don't keep the first 3 characters as a plaintext hint")
	cmd.MarkFlagsMutuallyExclusive("overwrite", "skip-existing")
	return cmd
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
