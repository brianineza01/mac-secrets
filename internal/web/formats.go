package web

import (
	"fmt"

	"github.com/brianineza/mac-secrets/internal/transfer"
	"github.com/brianineza/mac-secrets/internal/vault"
)

type exportRequest struct {
	selection
	transfer.Naming
	Names      []string `json:"names"`
	Format     string   `json:"format"`
	Clipboard  bool     `json:"clipboard"`
	ClearAfter *string  `json:"clear_after"`
}

func formatExport(vals map[string][]byte, req exportRequest) (string, []string, error) {
	warnings := []string{}
	pairs, err := req.Map(vals, func(name string) bool { return transfer.NameOK(req.Format, name) }, func(out string) {
		warnings = append(warnings, fmt.Sprintf("skipping %q: invalid %s name", out, req.Format))
	})
	if err != nil {
		return "", nil, err
	}
	text, err := transfer.Render(req.Format, pairs)
	return string(text), warnings, err
}

type importRequest struct {
	selection
	Text         string   `json:"text"`
	Filename     string   `json:"filename"`
	Format       string   `json:"format"`
	Overwrite    bool     `json:"overwrite"`
	SkipExisting bool     `json:"skip_existing"`
	SkipKeys     []string `json:"skip_keys"`
	DryRun       bool     `json:"dry_run"`
	Expand       bool     `json:"expand"`
	Prefix       string   `json:"prefix"`
	StripPrefix  string   `json:"strip_prefix"`
	SkipInvalid  bool     `json:"skip_invalid"`
	NoHint       bool     `json:"no_hint"`
}

// parseImport reads the request's text. Unlike the CLI, a web import of text
// that starts with "{" is JSON when the format is auto.
func (s *Server) parseImport(req importRequest) ([]vault.ImportEntry, []string, string, error) {
	if req.Format == "" {
		req.Format = "auto"
	}
	format := transfer.ResolveFormat(req.Format, req.Filename, req.Text)
	if format == "" {
		return nil, nil, "", bad("unknown import format")
	}
	if req.Expand && format != "dotenv" {
		return nil, nil, format, bad("expand is only valid for dotenv input")
	}
	// Use a fixed diagnostic filename: never reflect an untrusted file path.
	res, err := transfer.ParseImport([]byte(req.Text), transfer.ImportOptions{
		Format: format, Filename: "import", Expand: req.Expand, SkipInvalid: req.SkipInvalid,
		Prefix: req.Prefix, StripPrefix: req.StripPrefix, Lookup: s.config.LookupEnv,
	})
	return res.Entries, nonnull(res.Warnings), format, err
}
