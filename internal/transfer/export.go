// Package transfer is the logic the CLI and the web UI share when secrets move
// through text (dotenv, JSON, shell, Terraform tfvars) or arrive through a
// receive link. Each front end keeps its own flags, wording and status codes;
// everything that decides what a secret is called or written as lives here.
package transfer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/brianineza/mac-secrets/internal/dotenv"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/tfvars"
	"github.com/brianineza/mac-secrets/internal/vault"
)

var shellIdent = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ShellIdent reports whether name can be a shell variable.
func ShellIdent(name string) bool { return shellIdent.MatchString(name) }

// ShellQuote single-quotes s so a POSIX shell reads it back byte for byte.
func ShellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// ValidFormat reports whether format is an export format.
func ValidFormat(format string) bool {
	switch format {
	case "dotenv", "json", "shell", "tfvars", "tfvars-json":
		return true
	}
	return false
}

// NameOK reports whether name can be written in an export format.
func NameOK(format, name string) bool {
	switch format {
	case "shell":
		return ShellIdent(name)
	case "tfvars", "tfvars-json":
		return tfvars.ValidName(name)
	case "dotenv":
		return store.ValidName(name)
	}
	return format == "json"
}

// Naming is how secret names become output names: lowercase first, then the
// prefix (which is never lowercased), plus an optional TF_VAR_ copy.
type Naming struct {
	Prefix    string `json:"prefix"`
	Lowercase bool   `json:"lowercase"`
	TF        bool   `json:"tf"`
}

// Pair is one output variable. Source is the secret it came from.
type Pair struct{ Name, Value, Source string }

// Map names every value in sorted order. A name valid rejects is passed to
// skipped and left out; two secrets that map to one name are an error.
func (n Naming) Map(vals map[string][]byte, valid func(string) bool, skipped func(string)) ([]Pair, error) {
	var pairs []Pair
	seen := map[string]string{}
	for _, name := range vault.SortedNames(vals) {
		mapped := name
		if n.Lowercase {
			mapped = strings.ToLower(mapped)
		}
		outs := []string{n.Prefix + mapped}
		if n.TF {
			outs = append(outs, "TF_VAR_"+strings.ToLower(name))
		}
		for _, out := range outs {
			if prev, ok := seen[out]; ok {
				return nil, fmt.Errorf("keys %q and %q both map to %q", prev, name, out)
			}
			seen[out] = name
			if !valid(out) {
				skipped(out)
				continue
			}
			pairs = append(pairs, Pair{out, string(vals[name]), name})
		}
	}
	return pairs, nil
}

// Render writes pairs in an export format. JSON cannot hold invalid UTF-8 and
// tfvars cannot hold it or non-NFC text; encoding them anyway would silently
// change the value, so those are errors naming the key (never the value).
func Render(format string, pairs []Pair) ([]byte, error) {
	var out bytes.Buffer
	switch format {
	case "json", "tfvars-json":
		obj := make(map[string]string, len(pairs))
		for _, p := range pairs {
			if !utf8.ValidString(p.Value) {
				return nil, fmt.Errorf("value of %q is not valid UTF-8; JSON would replace its bytes", p.Name)
			}
			obj[p.Name] = p.Value
		}
		enc := json.NewEncoder(&out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(obj); err != nil {
			return nil, err
		}
	case "shell":
		for _, p := range pairs {
			fmt.Fprintf(&out, "export %s=%s\n", p.Name, ShellQuote(p.Value))
		}
	case "tfvars":
		entries := make([]tfvars.Entry, len(pairs))
		for i, p := range pairs {
			entries[i] = tfvars.Entry{Key: p.Name, Value: p.Value}
		}
		return tfvars.Format(entries)
	default:
		entries := make([]dotenv.Entry, len(pairs))
		for i, p := range pairs {
			entries[i] = dotenv.Entry{Key: p.Name, Value: p.Value}
		}
		out.Write(dotenv.Format(entries))
	}
	return out.Bytes(), nil
}
