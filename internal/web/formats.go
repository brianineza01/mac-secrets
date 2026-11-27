package web

import (
	"bytes"
	"encoding/json"
	"fmt"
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
	SkipExisting bool   `json:"skip_existing"`
	DryRun       bool   `json:"dry_run"`
	Expand       bool   `json:"expand"`
	Prefix       string `json:"prefix"`
	StripPrefix  string `json:"strip_prefix"`
	SkipInvalid  bool   `json:"skip_invalid"`
	NoHint       bool   `json:"no_hint"`
	// Update and Skip name existing keys (final names) to overwrite or leave.
	Update        []string `json:"update"`
	Skip          []string `json:"skip"`
	Uppercase     bool     `json:"uppercase"`
	UppercaseKeys []string `json:"uppercase_keys"`
	// Source is "", "import" or "paste"; it tags the recorded events.
	Source string `json:"source"`
}
