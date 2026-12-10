package cli

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/brianineza/mac-secrets/internal/audit"
	"github.com/brianineza/mac-secrets/internal/dotenv"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/tfvars"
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
			a.updateAudit(func(au *store.Audit) {
				au.Input = "stdin"
				if filename != "" {
					au.Input = audit.Clean(absPath(filename))
				}
			})
			format, err = resolveImportFormat(format, filename)
			if err != nil {
				return err
			}
			if expand && format != "dotenv" {
				return fmt.Errorf("--expand is only valid for dotenv input")
			}
			parsed, skipped, err := a.parseImport(format, filename, data, expand, skipInvalid)
			if err != nil {
				return err
			}
			entries, invalid, err := a.prepareImport(parsed, prefix, strip, skipInvalid)
			if err != nil {
				return err
			}
			skipped += invalid
			v, env, err := a.target()
			if err != nil {
				return err
			}
			res, err := v.Import(env, entries, vault.ImportOptions{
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
				len(res.Added), len(res.Updated), len(res.Skipped)+skipped, env.Path(), tail)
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

func resolveImportFormat(format, filename string) (string, error) {
	switch format {
	case "dotenv", "tfvars", "tfvars-json", "json":
		return format, nil
	case "auto":
		if filename == "" {
			return "dotenv", nil
		}
		base := strings.ToLower(filepath.Base(filename))
		switch {
		case strings.HasSuffix(base, ".json"):
			return "json", nil
		case strings.HasSuffix(base, ".tfvars"):
			return "tfvars", nil
		default:
			return "dotenv", nil
		}
	default:
		return "", fmt.Errorf("unknown format %q (auto, dotenv, tfvars, tfvars-json, json)", format)
	}
}

type parsedKV struct {
	key, value string
	line       int
}

func (a *App) parseImport(format, filename string, data []byte, expand, skipInvalid bool) ([]parsedKV, int, error) {
	switch format {
	case "dotenv":
		entries, skipped, err := dotenv.ParseWith(bytes.NewReader(data), dotenv.ParseOptions{
			Expand:      expand,
			Lookup:      a.lookupEnv,
			SkipInvalid: skipInvalid,
		})
		if err != nil {
			return nil, 0, err
		}
		for _, s := range skipped {
			a.note("warning: line %d: %s", s.Line, s.Msg)
		}
		out := make([]parsedKV, len(entries))
		for i, e := range entries {
			out[i] = parsedKV{e.Key, e.Value, e.Line}
		}
		return out, len(skipped), nil
	case "tfvars", "json", "tfvars-json":
		name := filename
		syntax := tfvars.SyntaxHCL
		if format != "tfvars" {
			syntax = tfvars.SyntaxJSON
			if name == "" {
				name = "stdin.json"
			}
		} else if name == "" {
			name = "stdin.tfvars"
		}
		entries, skipped, err := tfvars.ParseWith(data, name, tfvars.Options{Syntax: syntax, SkipNonString: skipInvalid})
		if err != nil {
			return nil, 0, err
		}
		for _, s := range skipped {
			a.note("warning: %s:%d: skipping %q: %s", name, s.Line, s.Key, s.Reason)
		}
		out := make([]parsedKV, len(entries))
		for i, e := range entries {
			out[i] = parsedKV{e.Key, e.Value, e.Line}
		}
		return out, len(skipped), nil
	default:
		return nil, 0, fmt.Errorf("unknown format %q", format)
	}
}

// prepareImport applies the prefix flags, rejects or skips bad names, and
// collapses duplicate keys so the last value wins.
func (a *App) prepareImport(parsed []parsedKV, prefix, strip string, skipInvalid bool) ([]vault.ImportEntry, int, error) {
	seen := map[string]int{}
	var out []vault.ImportEntry
	skipped := 0
	for _, e := range parsed {
		key := applyInputName(e.key, strip, prefix)
		if !store.ValidName(key) {
			shown := key
			if shown == "" {
				shown = e.key
			}
			if skipInvalid {
				a.note("warning: skipping %q: invalid secret name", shown)
				skipped++
				continue
			}
			return nil, 0, fmt.Errorf("invalid secret name %q: use letters, digits, dots, dashes and underscores", shown)
		}
		if i, ok := seen[key]; ok {
			a.note("warning: %q defined again on line %d; using the later value", key, e.line)
			out[i] = vault.ImportEntry{Name: key, Value: []byte(e.value)}
			continue
		}
		seen[key] = len(out)
		out = append(out, vault.ImportEntry{Name: key, Value: []byte(e.value)})
	}
	return out, skipped, nil
}

// applyInputName removes strip when the key has that prefix, then prepends prefix.
func applyInputName(key, strip, prefix string) string {
	if strip != "" && strings.HasPrefix(key, strip) {
		key = strings.TrimPrefix(key, strip)
	}
	return prefix + key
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
