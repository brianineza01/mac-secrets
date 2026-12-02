package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/brianineza/mac-secrets/internal/dotenv"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/tfvars"
	"github.com/brianineza/mac-secrets/internal/vault"
)

type exportRequest struct {
	selection
	Names      []string `json:"names"`
	Format     string   `json:"format"`
	Prefix     string   `json:"prefix"`
	Lowercase  bool     `json:"lowercase"`
	TF         bool     `json:"tf"`
	Clipboard  bool     `json:"clipboard"`
	ClearAfter *string  `json:"clear_after"`
}

func validFormat(format string) bool {
	switch format {
	case "dotenv", "json", "shell", "tfvars", "tfvars-json":
		return true
	}
	return false
}

var shellIdent = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func formatExport(vals map[string][]byte, req exportRequest) (string, []string, error) {
	warnings := []string{}
	entries := []dotenv.Entry{}
	tfentries := []tfvars.Entry{}
	obj := map[string]string{}
	seen := map[string]string{}
	var shell strings.Builder
	for _, name := range vault.SortedNames(vals) {
		mapped := name
		if req.Lowercase {
			mapped = strings.ToLower(mapped)
		}
		names := []string{req.Prefix + mapped}
		if req.TF {
			names = append(names, "TF_VAR_"+strings.ToLower(name))
		}
		for _, out := range names {
			if prev, ok := seen[out]; ok {
				return "", nil, fmt.Errorf("keys %q and %q both map to %q", prev, name, out)
			}
			seen[out] = name
			valid := true
			switch req.Format {
			case "dotenv":
				valid = store.ValidName(out)
			case "shell":
				valid = shellIdent.MatchString(out)
			case "tfvars", "tfvars-json":
				valid = tfvars.ValidName(out)
			}
			if !valid {
				warnings = append(warnings, fmt.Sprintf("skipping %q: invalid %s name", out, req.Format))
				continue
			}
			value := string(vals[name])
			obj[out] = value
			entries = append(entries, dotenv.Entry{Key: out, Value: value})
			tfentries = append(tfentries, tfvars.Entry{Key: out, Value: value})
			fmt.Fprintf(&shell, "export %s='%s'\n", out, strings.ReplaceAll(value, "'", `'\''`))
		}
	}
	switch req.Format {
	case "json", "tfvars-json":
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetIndent("", "  ")
		if err := enc.Encode(obj); err != nil {
			return "", nil, err
		}
		return b.String(), warnings, nil
	case "tfvars":
		return string(tfvars.Format(tfentries)), warnings, nil
	case "shell":
		return shell.String(), warnings, nil
	default:
		return string(dotenv.Format(entries)), warnings, nil
	}
}

type importRequest struct {
	selection
	Text         string `json:"text"`
	Filename     string `json:"filename"`
	Format       string `json:"format"`
	Overwrite    bool   `json:"overwrite"`
	SkipExisting bool     `json:"skip_existing"`
	SkipKeys     []string `json:"skip_keys"`
	DryRun       bool     `json:"dry_run"`
	Expand       bool     `json:"expand"`
	Prefix       string   `json:"prefix"`
	StripPrefix  string   `json:"strip_prefix"`
	SkipInvalid  bool     `json:"skip_invalid"`
	NoHint       bool     `json:"no_hint"`
}

func detectFormat(filename, text string) string {
	switch name := strings.ToLower(filepath.Base(filename)); {
	case strings.HasSuffix(name, ".json"):
		return "json"
	case strings.HasSuffix(name, ".tfvars"):
		return "tfvars"
	case strings.HasPrefix(strings.TrimSpace(text), "{"):
		return "json"
	}
	return "dotenv"
}

func (s *Server) parseImport(req importRequest) ([]vault.ImportEntry, []string, string, error) {
	format := req.Format
	if format == "" || format == "auto" {
		format = detectFormat(req.Filename, req.Text)
	}
	entries, warnings, err := s.parseImportAs(format, req)
	return entries, warnings, format, err
}

func (s *Server) parseImportAs(format string, req importRequest) ([]vault.ImportEntry, []string, error) {
	if req.Expand && format != "dotenv" {
		return nil, nil, bad("expand is only valid for dotenv input")
	}
	warnings := []string{}
	var parsed []dotenv.Entry
	switch format {
	case "dotenv":
		list, skipped, err := dotenv.ParseWith(strings.NewReader(req.Text), dotenv.ParseOptions{Expand: req.Expand, Lookup: s.config.LookupEnv, SkipInvalid: req.SkipInvalid})
		if err != nil {
			return nil, nil, err
		}
		parsed = list
		for _, skip := range skipped {
			warnings = append(warnings, fmt.Sprintf("line %d: %s", skip.Line, skip.Msg))
		}
	case "tfvars", "tfvars-json", "json":
		syntax := tfvars.SyntaxHCL
		if format != "tfvars" {
			syntax = tfvars.SyntaxJSON
		}
		// Use a fixed diagnostic filename: never reflect an untrusted file path.
		list, skipped, err := tfvars.ParseWith([]byte(req.Text), "import", tfvars.Options{Syntax: syntax, SkipNonString: req.SkipInvalid})
		if err != nil {
			return nil, nil, err
		}
		for _, e := range list {
			parsed = append(parsed, dotenv.Entry{Key: e.Key, Value: e.Value, Line: e.Line})
		}
		for _, skip := range skipped {
			warnings = append(warnings, fmt.Sprintf("line %d: skipping %q: %s", skip.Line, skip.Key, skip.Reason))
		}
	default:
		return nil, nil, bad("unknown import format")
	}
	entries := []vault.ImportEntry{}
	seen := map[string]int{}
	for _, e := range parsed {
		name := req.Prefix + strings.TrimPrefix(e.Key, req.StripPrefix)
		if !store.ValidName(name) {
			if req.SkipInvalid {
				warnings = append(warnings, fmt.Sprintf("skipping %q: invalid secret name", name))
				continue
			}
			return nil, nil, fmt.Errorf("invalid secret name %q", name)
		}
		entry := vault.ImportEntry{Name: name, Value: []byte(e.Value)}
		if index, ok := seen[name]; ok {
			entries[index] = entry
			warnings = append(warnings, fmt.Sprintf("%q defined again; using the later value", name))
			continue
		}
		seen[name] = len(entries)
		entries = append(entries, entry)
	}
	return entries, warnings, nil
}
