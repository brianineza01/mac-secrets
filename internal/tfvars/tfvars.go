// Package tfvars reads and writes Terraform variable files.
//
// Format emits HCL through hclwrite, so string values follow cty's rules:
// they are NFC-normalized Unicode and invalid UTF-8 cannot round-trip. Format
// refuses a value cty would change instead of silently writing a different one.
// ${ and %{ are escaped as $${ and %%{ so the written file is a literal.
package tfvars

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/hclwrite"
	hcljson "github.com/hashicorp/hcl/v2/json"
	"github.com/zclconf/go-cty/cty"
	"golang.org/x/text/unicode/norm"
)

// NamePattern is the Terraform variable-name rule.
var NamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)

// ValidName reports whether s can be a Terraform variable name.
func ValidName(s string) bool { return NamePattern.MatchString(s) }

// Entry is one top-level string attribute. Line is 1-based.
type Entry struct {
	Key   string
	Value string
	Line  int
}

// Skipped is a top-level attribute that is not a plain string. Blocks are
// never skipped; they fail the parse.
type Skipped struct {
	Key    string
	Line   int
	Reason string
}

// Syntax selects how ParseWith reads src. SyntaxAuto treats a .json or
// .tfvars.json filename as JSON and anything else as HCL.
type Syntax int

const (
	SyntaxAuto Syntax = iota
	SyntaxHCL
	SyntaxJSON
)

// Options adjusts ParseWith. The zero value matches Parse: JSON is detected
// from the filename, and a non-string value is an error.
type Options struct {
	Syntax        Syntax
	SkipNonString bool
}

// Parse reads a .tfvars or .tfvars.json document. filename is used for
// syntax detection and for error locations. Only string literals and
// templates with no interpolation (including <<EOT and <<-EOT heredocs) are
// accepted. Numbers, bools, lists, maps, interpolations, function calls and
// blocks are errors.
func Parse(src []byte, filename string) ([]Entry, error) {
	entries, _, err := ParseWith(src, filename, Options{})
	return entries, err
}

// ParseWith is Parse with an explicit syntax and the option to return
// non-string attributes in skipped instead of failing.
func ParseWith(src []byte, filename string, opt Options) ([]Entry, []Skipped, error) {
	if filename == "" {
		filename = "stdin.tfvars"
	}
	syntax := opt.Syntax
	if syntax == SyntaxAuto && isJSONName(filename) {
		syntax = SyntaxJSON
	}
	if syntax == SyntaxJSON {
		return parseJSON(src, filename, opt)
	}
	return parseHCL(src, filename, opt)
}

func isJSONName(name string) bool {
	base := strings.ToLower(filepath.Base(name))
	return strings.HasSuffix(base, ".json")
}

// Format writes entries as `name = "value"` lines, in the given order, using
// hclwrite. Keys should be valid Terraform names; hclwrite quotes anything
// that is not an identifier. A value that is not valid UTF-8 or not in NFC form
// is an error naming its key (never the value), because cty would rewrite it.
func Format(entries []Entry) ([]byte, error) {
	f := hclwrite.NewEmptyFile()
	body := f.Body()
	for _, e := range entries {
		switch {
		case !utf8.ValidString(e.Value):
			return nil, fmt.Errorf("value of %q is not valid UTF-8; a tfvars file cannot hold it", e.Key)
		case !norm.NFC.IsNormalString(e.Value):
			return nil, fmt.Errorf("value of %q is not NFC-normalized Unicode; a tfvars file would silently change it", e.Key)
		}
		body.SetAttributeValue(e.Key, cty.StringVal(e.Value))
	}
	return f.Bytes(), nil
}

func parseHCL(src []byte, filename string, opt Options) ([]Entry, []Skipped, error) {
	file, diags := hclsyntax.ParseConfig(src, filename, hcl.InitialPos)
	if err := firstError(diags); err != nil {
		return nil, nil, err
	}
	body := file.Body.(*hclsyntax.Body)
	if len(body.Blocks) > 0 {
		b := body.Blocks[0]
		for _, blk := range body.Blocks[1:] {
			if blk.TypeRange.Start.Byte < b.TypeRange.Start.Byte {
				b = blk
			}
		}
		return nil, nil, fmt.Errorf("%s:%d: blocks are not allowed", filename, b.TypeRange.Start.Line)
	}
	attrs := make([]*hclsyntax.Attribute, 0, len(body.Attributes))
	for _, a := range body.Attributes {
		attrs = append(attrs, a)
	}
	slices.SortFunc(attrs, func(a, b *hclsyntax.Attribute) int {
		return a.NameRange.Start.Byte - b.NameRange.Start.Byte
	})
	var entries []Entry
	var skipped []Skipped
	for _, a := range attrs {
		val, line, err := evalHCL(a.Expr, a.NameRange.Start.Line)
		if err != nil {
			if opt.SkipNonString {
				skipped = append(skipped, Skipped{Key: a.Name, Line: line, Reason: err.Error()})
				continue
			}
			return nil, nil, fmt.Errorf("%s:%d: %s", filename, line, err.Error())
		}
		entries = append(entries, Entry{Key: a.Name, Value: val, Line: a.NameRange.Start.Line})
	}
	return entries, skipped, nil
}

func evalHCL(expr hclsyntax.Expression, line int) (string, int, error) {
	switch e := expr.(type) {
	case *hclsyntax.TemplateExpr:
		if e.IsStringLiteral() {
			return stringFromValue(e, line)
		}
		if _, diags := e.Value(nil); diags.HasErrors() {
			d := diags[0]
			return "", subjectLine(d, line), fmt.Errorf("%s", d.Summary)
		}
		return "", line, fmt.Errorf("template directives are not allowed")
	case *hclsyntax.TemplateWrapExpr:
		if _, diags := e.Value(nil); diags.HasErrors() {
			d := diags[0]
			return "", subjectLine(d, line), fmt.Errorf("%s", d.Summary)
		}
		return "", line, fmt.Errorf("interpolations are not allowed")
	default:
		return stringFromValue(expr, line)
	}
}

func stringFromValue(expr hclsyntax.Expression, line int) (string, int, error) {
	val, diags := expr.Value(nil)
	if diags.HasErrors() {
		d := diags[0]
		return "", subjectLine(d, line), fmt.Errorf("%s", d.Summary)
	}
	return requireString(val, line)
}

func parseJSON(src []byte, filename string, opt Options) ([]Entry, []Skipped, error) {
	file, diags := hcljson.Parse(src, filename)
	if err := firstError(diags); err != nil {
		return nil, nil, err
	}
	attrs, diags := file.Body.JustAttributes()
	if err := firstError(diags); err != nil {
		return nil, nil, err
	}
	list := make([]*hcl.Attribute, 0, len(attrs))
	for _, a := range attrs {
		list = append(list, a)
	}
	slices.SortFunc(list, func(a, b *hcl.Attribute) int {
		return a.NameRange.Start.Byte - b.NameRange.Start.Byte
	})
	var entries []Entry
	var skipped []Skipped
	for _, a := range list {
		val, vdiags := a.Expr.Value(nil)
		line := a.NameRange.Start.Line
		var reason error
		if vdiags.HasErrors() {
			d := vdiags[0]
			line = subjectLine(d, line)
			reason = fmt.Errorf("%s", d.Summary)
		} else {
			var s string
			s, line, reason = requireString(val, line)
			if reason == nil {
				entries = append(entries, Entry{Key: a.Name, Value: s, Line: a.NameRange.Start.Line})
				continue
			}
		}
		if opt.SkipNonString {
			skipped = append(skipped, Skipped{Key: a.Name, Line: line, Reason: reason.Error()})
			continue
		}
		return nil, nil, fmt.Errorf("%s:%d: %s", filename, line, reason.Error())
	}
	return entries, skipped, nil
}

func requireString(val cty.Value, line int) (string, int, error) {
	if val.IsNull() {
		return "", line, fmt.Errorf("value is null, want a string")
	}
	if !val.Type().Equals(cty.String) {
		return "", line, fmt.Errorf("value is %s, want a string", val.Type().FriendlyName())
	}
	return val.AsString(), line, nil
}

func subjectLine(d *hcl.Diagnostic, fallback int) int {
	if d != nil && d.Subject != nil && d.Subject.Start.Line > 0 {
		return d.Subject.Start.Line
	}
	return fallback
}

func firstError(diags hcl.Diagnostics) error {
	for _, d := range diags {
		if d.Severity != hcl.DiagError {
			continue
		}
		if d.Subject != nil && d.Subject.Filename != "" {
			return fmt.Errorf("%s:%d: %s", d.Subject.Filename, d.Subject.Start.Line, d.Summary)
		}
		return fmt.Errorf("%s", d.Summary)
	}
	return nil
}
