package transfer

import (
	"bytes"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/brianineza/mac-secrets/internal/dotenv"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/tfvars"
	"github.com/brianineza/mac-secrets/internal/vault"
)

// ResolveFormat maps format to dotenv, tfvars, tfvars-json or json, or returns
// "" for one it does not know. "auto" goes by the file name: .json is JSON and
// .tfvars is HCL. Text that starts with "{" counts as JSON only when sniff is
// that text (pass "" to leave it as dotenv).
func ResolveFormat(format, filename, sniff string) string {
	switch format {
	case "dotenv", "tfvars", "tfvars-json", "json":
		return format
	case "auto":
		switch base := strings.ToLower(filepath.Base(filename)); {
		case strings.HasSuffix(base, ".json"):
			return "json"
		case strings.HasSuffix(base, ".tfvars"):
			return "tfvars"
		case strings.HasPrefix(strings.TrimSpace(sniff), "{"):
			return "json"
		}
		return "dotenv"
	}
	return ""
}

// ImportOptions describes one import. The two front ends differ only in
// wording: WarnPrefix starts every warning, and Detailed selects the CLI's
// longer messages (file:line locations, the duplicate's line, and the allowed
// characters of a bad name).
type ImportOptions struct {
	Format              string // a ResolveFormat result
	Filename            string // names the input in tfvars diagnostics; "" is standard input
	Expand, SkipInvalid bool
	Prefix, StripPrefix string
	Lookup              func(string) (string, bool) // resolves ${VAR} when Expand is set
	WarnPrefix          string
	Detailed            bool
}

// Imported is the vault entries parsed from an input, in file order with
// duplicate keys collapsed (the last value wins). Warnings are returned even
// with an error. Skipped counts what was left out because SkipInvalid is set.
type Imported struct {
	Entries  []vault.ImportEntry
	Warnings []string
	Skipped  int
}

// ParseImport reads dotenv, JSON or tfvars text, applies the prefixes, and
// rejects (or, with SkipInvalid, skips) names that are not secret names.
func ParseImport(data []byte, o ImportOptions) (Imported, error) {
	var res Imported
	warn := func(format string, args ...any) {
		res.Warnings = append(res.Warnings, o.WarnPrefix+fmt.Sprintf(format, args...))
	}
	var parsed []dotenv.Entry
	switch o.Format {
	case "dotenv":
		list, skipped, err := dotenv.ParseWith(bytes.NewReader(data), dotenv.ParseOptions{Expand: o.Expand, Lookup: o.Lookup, SkipInvalid: o.SkipInvalid})
		if err != nil {
			return res, err
		}
		parsed, res.Skipped = list, len(skipped)
		for _, s := range skipped {
			warn("line %d: %s", s.Line, s.Msg)
		}
	case "tfvars", "tfvars-json", "json":
		syntax, name := tfvars.SyntaxHCL, o.Filename
		switch {
		case o.Format != "tfvars":
			syntax = tfvars.SyntaxJSON
			if name == "" {
				name = "stdin.json"
			}
		case name == "":
			name = "stdin.tfvars"
		}
		list, skipped, err := tfvars.ParseWith(data, name, tfvars.Options{Syntax: syntax, SkipNonString: o.SkipInvalid})
		if err != nil {
			return res, err
		}
		for _, e := range list {
			parsed = append(parsed, dotenv.Entry{Key: e.Key, Value: e.Value, Line: e.Line})
		}
		res.Skipped = len(skipped)
		for _, s := range skipped {
			where := fmt.Sprintf("line %d", s.Line)
			if o.Detailed {
				where = fmt.Sprintf("%s:%d", name, s.Line)
			}
			warn("%s: skipping %q: %s", where, s.Key, s.Reason)
		}
	default:
		return res, fmt.Errorf("unknown format %q", o.Format)
	}

	seen := map[string]int{}
	for _, e := range parsed {
		name := o.Prefix + strings.TrimPrefix(e.Key, o.StripPrefix)
		if !store.ValidName(name) {
			shown := name
			if shown == "" {
				shown = e.Key
			}
			switch {
			case o.SkipInvalid:
				warn("skipping %q: invalid secret name", shown)
				res.Skipped++
				continue
			case o.Detailed:
				return res, fmt.Errorf("invalid secret name %q: use letters, digits, dots, dashes and underscores", shown)
			}
			return res, fmt.Errorf("invalid secret name %q", shown)
		}
		entry := vault.ImportEntry{Name: name, Value: []byte(e.Value)}
		if i, ok := seen[name]; ok {
			at := ""
			if o.Detailed {
				at = fmt.Sprintf(" on line %d", e.Line)
			}
			warn("%q defined again%s; using the later value", name, at)
			res.Entries[i] = entry
			continue
		}
		seen[name] = len(res.Entries)
		res.Entries = append(res.Entries, entry)
	}
	return res, nil
}
