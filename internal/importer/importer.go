// Package importer turns pasted or uploaded text (env, dotenv, JSON, tfvars)
// into a plan of secrets to import. The web UI and the CLI share it so both
// parse, rename and report identically.
package importer

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/brianineza/mac-secrets/internal/dotenv"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/tfvars"
	"github.com/brianineza/mac-secrets/internal/vault"
)

// Options controls Prepare.
type Options struct {
	Format, Filename string // "auto"|""|"env"|"dotenv"|"json"|"tfvars"|"tfvars-json"
	Expand           bool
	Lookup           func(string) (string, bool)
	SkipInvalid      bool
	Prefix           string
	StripPrefix      string
	Uppercase        bool
	// UppercaseKeys uppercases the rows whose Written name is listed.
	UppercaseKeys []string
}

// Row is one line of the preview. It never carries the value.
type Row struct {
	Line     int    `json:"line"`
	Key      string `json:"key"`     // final name
	Written  string `json:"written"` // name after strip/prefix, before uppercasing
	Status   string `json:"status"`  // "new"|"update"|"duplicate"|"error"
	Length   int    `json:"length"`  // rune count of the value
	Error    string `json:"error,omitempty"`
	Decision string `json:"decision"` // "update"|"skip"|"" (only for status update)
}

// Plan is what Prepare found.
type Plan struct {
	Format   string
	Entries  []vault.ImportEntry // excludes error and duplicate rows
	Rows     []Row
	Warnings []string
	Errors   int // number of error rows
}

// ResolveFormat maps "auto" or "" to a concrete format using the filename.
func ResolveFormat(format, filename string) (string, error) {
	if format == "" || format == "auto" {
		switch name := strings.ToLower(filepath.Base(filename)); {
		case filename != "" && strings.HasSuffix(name, ".json"):
			return "json", nil
		case filename != "" && strings.HasSuffix(name, ".tfvars"):
			return "tfvars", nil
		default:
			return "env", nil
		}
	}
	switch format {
	case "env", "dotenv", "json", "tfvars", "tfvars-json":
		return format, nil
	}
	return "", fmt.Errorf("unknown import format")
}

type parsedEntry struct {
	line       int
	key, value string
}

// Prepare parses data. Unknown formats, expand on a non-env format and (outside
// the env format) any parse error are returned as errors; unparsable lines in
// the env format become error rows.
func Prepare(data []byte, opt Options) (*Plan, error) {
	format, err := ResolveFormat(opt.Format, opt.Filename)
	if err != nil {
		return nil, err
	}
	if opt.Expand && format != "env" && format != "dotenv" {
		return nil, fmt.Errorf("expand is only valid for dotenv input")
	}
	plan := &Plan{Format: format, Entries: []vault.ImportEntry{}, Rows: []Row{}, Warnings: []string{}}
	var parsed []parsedEntry
	var errRows []Row
	switch format {
	case "env", "dotenv":
		res, err := dotenv.ParseAll(strings.NewReader(string(data)), dotenv.ParseOptions{
			Expand: opt.Expand, Lookup: opt.Lookup, SkipInvalid: opt.SkipInvalid,
			Lenient: format == "env", CollectErrors: format == "env",
		})
		if err != nil {
			return nil, err
		}
		for _, e := range res.Entries {
			parsed = append(parsed, parsedEntry{e.Line, e.Key, e.Value})
		}
		for _, skip := range res.Skipped {
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("line %d: %s", skip.Line, skip.Msg))
		}
		for _, le := range res.Errors {
			errRows = append(errRows, Row{Line: le.Line, Status: "error", Error: le.Msg})
		}
	default:
		syntax := tfvars.SyntaxHCL
		if format != "tfvars" {
			syntax = tfvars.SyntaxJSON
		}
		// Use a fixed diagnostic filename: never reflect an untrusted file path.
		list, skipped, err := tfvars.ParseWith(data, "import", tfvars.Options{Syntax: syntax, SkipNonString: opt.SkipInvalid})
		if err != nil {
			return nil, err
		}
		for _, e := range list {
			parsed = append(parsed, parsedEntry{e.Line, e.Key, e.Value})
		}
		for _, skip := range skipped {
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("line %d: skipping %q: %s", skip.Line, skip.Key, skip.Reason))
		}
	}
	upper := map[string]bool{}
	for _, k := range opt.UppercaseKeys {
		upper[k] = true
	}
	var rows []Row
	values := map[int][]byte{} // row index -> value
	for _, e := range parsed {
		written := opt.Prefix + strings.TrimPrefix(e.key, opt.StripPrefix)
		if !store.ValidName(written) {
			if opt.SkipInvalid {
				plan.Warnings = append(plan.Warnings, fmt.Sprintf("skipping %q: invalid secret name", written))
				continue
			}
			if format != "env" {
				return nil, fmt.Errorf("invalid secret name %q", written)
			}
			errRows = append(errRows, Row{Line: e.line, Status: "error", Error: "can't parse: invalid key"})
			continue
		}
		key := written
		if opt.Uppercase || upper[written] {
			key = strings.ToUpper(written)
		}
		values[len(rows)] = []byte(e.value)
		rows = append(rows, Row{Line: e.line, Key: key, Written: written, Status: "new", Length: utf8.RuneCountInString(e.value)})
	}
	// Later duplicates win; earlier rows are flagged. Entries keep the position
	// of the first occurrence with the last value.
	last := map[string]int{}
	for i, r := range rows {
		last[r.Key] = i
	}
	for i := range rows {
		r := &rows[i]
		if last[r.Key] != i {
			r.Status = "duplicate"
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("%q defined again; using the later value", r.Key))
			continue
		}
	}
	seen := map[string]int{}
	for i, r := range rows {
		if _, ok := seen[r.Key]; !ok {
			seen[r.Key] = len(plan.Entries)
			plan.Entries = append(plan.Entries, vault.ImportEntry{Name: r.Key})
		}
		if last[r.Key] == i {
			plan.Entries[seen[r.Key]].Value = values[i]
		}
	}
	plan.Rows = append([]Row{}, rows...)
	plan.Rows = append(plan.Rows, errRows...)
	sort.SliceStable(plan.Rows, func(i, j int) bool { return plan.Rows[i].Line < plan.Rows[j].Line })
	plan.Errors = len(errRows)
	return plan, nil
}

// Apply sets each row's status and decision from a vault result. Error and
// duplicate rows are left alone.
func (p *Plan) Apply(res vault.ImportResult) {
	state := map[string][2]string{}
	for _, n := range res.Added {
		state[n] = [2]string{"new", ""}
	}
	for _, n := range res.Updated {
		state[n] = [2]string{"update", "update"}
	}
	for _, n := range res.Skipped {
		state[n] = [2]string{"update", "skip"}
	}
	for _, n := range res.Undecided {
		state[n] = [2]string{"update", ""}
	}
	for i := range p.Rows {
		r := &p.Rows[i]
		if r.Status == "error" || r.Status == "duplicate" {
			continue
		}
		if s, ok := state[r.Key]; ok {
			r.Status, r.Decision = s[0], s[1]
		}
	}
}
