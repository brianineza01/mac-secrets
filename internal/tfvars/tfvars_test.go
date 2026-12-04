package tfvars

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/zclconf/go-cty/cty"
)

func TestParseHCL(t *testing.T) {
	src := []byte(strings.Join([]string{
		"# comment",
		`name = "hello"`,
		`other = "say \"hi\"\n"`,
		"heredoc = <<EOT",
		"hello",
		"world",
		"EOT",
		"flush = <<-EOT",
		"  hello",
		"  world",
		"EOT",
		`escaped = "$${not} %%{if}"`,
		`my-var = "x"`,
		"",
	}, "\n"))
	got, err := Parse(src, "secrets.auto.tfvars")
	if err != nil {
		t.Fatal(err)
	}
	want := []Entry{
		{"name", "hello", 2},
		{"other", "say \"hi\"\n", 3},
		{"heredoc", "hello\nworld\n", 4},
		{"flush", "hello\nworld\n", 8},
		{"escaped", "${not} %{if}", 12},
		{"my-var", "x", 13},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestParseRejects(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want string
	}{
		{"interpolation", "name = \"hello ${var.foo}\"\n", "secrets.tfvars:1: Variables not allowed"},
		{"heredoc interpolation", "name = <<EOT\nhello ${var.x}\nEOT\n", "Variables not allowed"},
		{"bare ident", "name = foo\n", "Variables not allowed"},
		{"call", "name = upper(\"x\")\n", "Function calls not allowed"},
		{"number", "count = 1\n", "secrets.tfvars:1: value is number, want a string"},
		{"bool", "ok = true\n", "value is bool, want a string"},
		{"list", "xs = [\"a\"]\n", "value is tuple, want a string"},
		{"map", "m = {a = \"b\"}\n", "value is object, want a string"},
		{"null", "name = null\n", "value is null, want a string"},
		{"directive", "name = \"%{if true}yes%{else}no%{endif}\"\n", "template directives are not allowed"},
		{"block", "resource \"x\" \"y\" {\n  a = \"b\"\n}\n", "blocks are not allowed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.src), "secrets.tfvars")
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestSkipNonString(t *testing.T) {
	src := []byte("name = \"ok\"\ncount = 1\nflag = true\n")
	entries, skipped, err := ParseWith(src, "s.tfvars", Options{SkipNonString: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Value != "ok" {
		t.Fatalf("entries = %+v", entries)
	}
	if len(skipped) != 2 || skipped[0].Key != "count" || skipped[1].Key != "flag" {
		t.Fatalf("skipped = %+v", skipped)
	}
	if _, _, err := ParseWith([]byte("resource \"x\" \"y\" {}\n"), "s.tfvars", Options{SkipNonString: true}); err == nil || !strings.Contains(err.Error(), "blocks") {
		t.Fatalf("blocks must still fail: %v", err)
	}
}

func TestParseJSON(t *testing.T) {
	src := []byte("{\n  \"b\": \"two\",\n  \"a\": \"one\",\n  \"n\": 1\n}\n")
	_, err := Parse(src, "secrets.auto.tfvars.json")
	if err == nil || !strings.Contains(err.Error(), "value is number") {
		t.Fatalf("error = %v", err)
	}
	entries, skipped, err := ParseWith(src, "in.json", Options{Syntax: SyntaxJSON, SkipNonString: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Key != "b" || entries[0].Value != "two" || entries[0].Line != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[1].Key != "a" || entries[1].Line != 3 {
		t.Fatalf("second = %+v", entries[1])
	}
	if len(skipped) != 1 || skipped[0].Key != "n" || skipped[0].Line != 4 {
		t.Fatalf("skipped = %+v", skipped)
	}
	if _, err := Parse([]byte("[1]"), "a.json"); err == nil {
		t.Fatal("JSON array must fail")
	}
}

func TestFormatRoundTrip(t *testing.T) {
	values := []string{
		"",
		"plain",
		"hello ${name}",
		"percent %{if}",
		"quote \" and \\ slash",
		"line\nbreak",
		"tab\there",
		"unicode café",
		"null\x00byte",
		"${",
		"%{",
		"it's",
		"cr\rlf",
		"nfc caf\u00e9 \u00c5",
	}
	for _, v := range values {
		formatted, err := Format([]Entry{{Key: "name", Value: v}})
		if err != nil {
			t.Fatalf("value %q: %v", v, err)
		}
		got, err := Parse(formatted, "out.tfvars")
		if err != nil {
			t.Fatalf("value %q: %v\n%s", v, err, formatted)
		}
		if len(got) != 1 || got[0].Key != "name" || got[0].Value != v {
			t.Fatalf("value %q: got %+v\n%s", v, got, formatted)
		}
	}
}

// CE-4: cty NFC-normalizes strings and cannot hold invalid UTF-8, so Format
// must refuse such a value, naming only the key, instead of writing another one.
func TestFormatRejectsValuesItWouldChange(t *testing.T) {
	for name, value := range map[string]string{
		"decomposed":  "caf" + "e\u0301",
		"angstrom":    "\u212b",
		"invalid":     "ab\xffcd",
		"lone-lead":   "x\xc3",
		"overlong-nl": "\xc0\x8a",
	} {
		_, err := Format([]Entry{{Key: "OK", Value: "fine"}, {Key: "k-" + name, Value: value}})
		if err == nil || !strings.Contains(err.Error(), `"k-`+name+`"`) {
			t.Errorf("%s: error = %v", name, err)
			continue
		}
		if strings.Contains(err.Error(), value) || strings.Contains(err.Error(), "fine") {
			t.Errorf("%s: error leaks a value: %v", name, err)
		}
	}
	if out, err := Format(nil); err != nil || len(out) != 0 {
		t.Fatalf("empty: %q %v", out, err)
	}
}

func TestValidName(t *testing.T) {
	for _, ok := range []string{"a", "A", "_", "my-var", "TF_VAR_db"} {
		if !ValidName(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "1abc", "my.key", "a b", "é"} {
		if ValidName(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

func FuzzRoundTrip(f *testing.F) {
	for _, s := range []string{
		"",
		"plain",
		"hello ${name}",
		"percent %{if}",
		"quote \" \\",
		"line\n",
		"café",
		"\t",
		"${",
		"%{",
		"\x01",
		"nfd " + string([]rune{'e', '\u0301'}),
		"ab\xffcd",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, value string) {
		formatted, err := Format([]Entry{{Key: "name", Value: value}})
		if !utf8.ValidString(value) || cty.NormalizeString(value) != value {
			// cty would change this value, so Format must refuse it.
			if err == nil {
				t.Fatalf("lossy value %q was formatted:\n%s", value, formatted)
			}
			return
		}
		if err != nil {
			t.Fatalf("format %q: %v", value, err)
		}
		got, err := Parse(formatted, "fuzz.tfvars")
		if err != nil {
			t.Fatalf("parse: %v\n%s", err, formatted)
		}
		if len(got) != 1 || got[0].Key != "name" || got[0].Value != value {
			t.Fatalf("got %+v want %q\n%s", got, value, formatted)
		}
	})
}
