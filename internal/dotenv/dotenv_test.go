package dotenv

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSyntax(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []Entry
		err  string
	}{
		{name: "simple", in: "A=hello\n", want: []Entry{{"A", "hello", 1}}},
		{name: "no newline", in: "A=hello", want: []Entry{{"A", "hello", 1}}},
		{name: "empty value", in: "A=\nB=''\nC=\"\"\n", want: []Entry{{"A", "", 1}, {"B", "", 2}, {"C", "", 3}}},
		{name: "blank and comment", in: "\n# comment\n\nA=1\n", want: []Entry{{"A", "1", 4}}},
		{name: "indented comment", in: "  # c\nA=1\n", want: []Entry{{"A", "1", 2}}},
		{name: "export prefix", in: "export A=1\n  export   B=2\n", want: []Entry{{"A", "1", 1}, {"B", "2", 2}}},
		{name: "export is a key", in: "export=1\n", want: []Entry{{"export", "1", 1}}},
		{name: "colon", in: "A: hello\nB:  world  \n", want: []Entry{{"A", "hello", 1}, {"B", "world", 2}}},
		{name: "colon no space", in: "A:hello\n", err: "line 1: invalid key"},
		{name: "whitespace around equals", in: "  A  =  hello  \n", want: []Entry{{"A", "hello", 1}}},
		{name: "unquoted inline comment", in: "A=hello # comment\nB=hello\t#c\nC=hello#not\n", want: []Entry{{"A", "hello", 1}, {"B", "hello", 2}, {"C", "hello#not", 3}}},
		{name: "hash value", in: "A=#not-a-comment\nB= # comment\n", want: []Entry{{"A", "#not-a-comment", 1}, {"B", "", 2}}},
		{name: "single quotes literal", in: "A='a $b \\n `c`'\n", want: []Entry{{"A", "a $b \\n `c`", 1}}},
		{name: "single quotes keep spaces", in: "A=' a '\n", want: []Entry{{"A", " a ", 1}}},
		{name: "single multiline", in: "A='x\ny'\nB=z\n", want: []Entry{{"A", "x\ny", 1}, {"B", "z", 3}}},
		{name: "double escapes", in: "A=\"a\\nb\\rc\\td\\\"e\\\\f\\$g\\`h\"\n", want: []Entry{{"A", "a\nb\rc\td\"e\\f$g`h", 1}}},
		{name: "unknown escape kept", in: "A=\"\\q\"\n", want: []Entry{{"A", "\\q", 1}}},
		{name: "double multiline", in: "A=\"x\ny\"\n", want: []Entry{{"A", "x\ny", 1}}},
		{name: "backtick literal", in: "A=`$HOME $(echo)`\n", want: []Entry{{"A", "$HOME $(echo)", 1}}},
		{name: "backtick multiline", in: "A=`x\ny`\n", want: []Entry{{"A", "x\ny", 1}}},
		{name: "trailing comment", in: "A='v' # c\nB=\"v\"#c\nC=`v`   # c\n", want: []Entry{{"A", "v", 1}, {"B", "v", 2}, {"C", "v", 3}}},
		{name: "bom and crlf", in: "\uFEFFA=1\r\nB=2\r\n", want: []Entry{{"A", "1", 1}, {"B", "2", 2}}},
		{name: "dots dashes digits", in: "A.b-c_1=x\n", want: []Entry{{"A.b-c_1", "x", 1}}},
		{name: "duplicates kept", in: "A=1\nA=2\n", want: []Entry{{"A", "1", 1}, {"A", "2", 2}}},
		{name: "unicode", in: "A=café\n", want: []Entry{{"A", "café", 1}}},
		{name: "unterminated single", in: "A='nope\n", err: "line 1: unterminated quote"},
		{name: "unterminated double", in: "\nA=\"nope", err: "line 2: unterminated quote"},
		{name: "unterminated backtick", in: "A=`nope", err: "line 1: unterminated quote"},
		{name: "unterminated starts at quote", in: "\n\nA='x\ny", err: "line 3: unterminated quote"},
		{name: "garbage", in: "A='v' junk\n", err: "line 1: garbage after closing quote"},
		{name: "garbage later line", in: "A='x\ny' junk\n", err: "line 2: garbage after closing quote"},
		{name: "invalid key space", in: "bad key=value\n", err: "line 1: invalid key"},
		{name: "invalid key empty", in: "=value\n", err: "line 1: invalid key"},
		{name: "invalid key only", in: "ONLY\n", err: "line 1: invalid key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Parse(strings.NewReader(tt.in))
			if tt.err != "" {
				if err == nil || err.Error() != tt.err {
					t.Fatalf("error = %v, want %q", err, tt.err)
				}
				if got != nil {
					t.Fatalf("entries on error = %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("entry %d = %+v, want %+v", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestExpand(t *testing.T) {
	lookup := func(name string) (string, bool) {
		if name == "HOME" {
			return "/Users/me", true
		}
		if name == "EMPTY" {
			return "", true
		}
		return "", false
	}
	tests := []struct {
		name   string
		in     string
		expand bool
		want   []Entry
		err    string
	}{
		{name: "off", in: "A=one\nB=$A\nC=${A}\n", want: []Entry{{"A", "one", 1}, {"B", "$A", 2}, {"C", "${A}", 3}}},
		{name: "earlier key", in: "A=one\nB=$A\nC=${A}x\n", expand: true, want: []Entry{{"A", "one", 1}, {"B", "one", 2}, {"C", "onex", 3}}},
		{name: "last earlier wins", in: "A=one\nA=two\nB=$A\n", expand: true, want: []Entry{{"A", "one", 1}, {"A", "two", 2}, {"B", "two", 3}}},
		{name: "lookup", in: "A=$HOME\n", expand: true, want: []Entry{{"A", "/Users/me", 1}}},
		{name: "file beats lookup", in: "HOME=custom\nA=$HOME\n", expand: true, want: []Entry{{"HOME", "custom", 1}, {"A", "custom", 2}}},
		{name: "default", in: "A=${MISSING:-fallback}\nB=${MISSING:-}\n", expand: true, want: []Entry{{"A", "fallback", 1}, {"B", "", 2}}},
		{name: "default not used when set", in: "A=one\nB=${A:-fallback}\n", expand: true, want: []Entry{{"A", "one", 1}, {"B", "one", 2}}},
		{name: "empty is defined", in: "A=\nB=${A:-fallback}\n", expand: true, want: []Entry{{"A", "", 1}, {"B", "", 2}}},
		{name: "empty lookup is defined", in: "A=${EMPTY:-fallback}\n", expand: true, want: []Entry{{"A", "", 1}}},
		{name: "default is literal", in: "A=${MISSING:-$HOME}\n", expand: true, want: []Entry{{"A", "$HOME", 1}}},
		{name: "undefined", in: "A=$MISSING\n", expand: true, err: `line 1: undefined variable "MISSING"`},
		{name: "undefined braces", in: "A=${MISSING}\n", expand: true, err: `line 1: undefined variable "MISSING"`},
		{name: "single quoted", in: "A='$HOME ${HOME}'\n", expand: true, want: []Entry{{"A", "$HOME ${HOME}", 1}}},
		{name: "backtick quoted", in: "A=`$HOME`\n", expand: true, want: []Entry{{"A", "$HOME", 1}}},
		{name: "escaped double", in: "A=one\nB=\"\\$A ${A}\"\n", expand: true, want: []Entry{{"A", "one", 1}, {"B", "$A one", 2}}},
		{name: "escaped unquoted", in: "A=one\nB=\\$A\n", expand: true, want: []Entry{{"A", "one", 1}, {"B", "$A", 2}}},
		{name: "escaped unquoted stays when off", in: "B=\\$A\n", want: []Entry{{"B", "\\$A", 1}}},
		{name: "double escaped backslash still expands", in: "A=one\nB=\"\\\\$A\"\n", expand: true, want: []Entry{{"A", "one", 1}, {"B", "\\one", 2}}},
		{name: "unterminated", in: "A=${NOPE\n", expand: true, err: "line 1: unterminated expansion"},
		{name: "invalid", in: "A=${NOT A}\n", expand: true, err: `line 1: invalid expansion "NOT A"`},
		{name: "lone dollar", in: "A=$\nB=$1\n", expand: true, want: []Entry{{"A", "$", 1}, {"B", "$1", 2}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _, err := ParseWith(strings.NewReader(tt.in), ParseOptions{Expand: tt.expand, Lookup: lookup})
			if tt.err != "" {
				if err == nil || err.Error() != tt.err {
					t.Fatalf("error = %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("entry %d = %+v, want %+v", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestSkipInvalid(t *testing.T) {
	got, skipped, err := ParseWith(strings.NewReader("GOOD=1\nbad key=2\nALSO=3\n"), ParseOptions{SkipInvalid: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Key != "GOOD" || got[1].Key != "ALSO" {
		t.Fatalf("entries = %+v", got)
	}
	if len(skipped) != 1 || skipped[0].Line != 2 || skipped[0].Msg != "invalid key" {
		t.Fatalf("skipped = %+v", skipped)
	}
	if _, err := Parse(strings.NewReader("A='unterminated")); err == nil {
		t.Fatal("unterminated quote must still fail when skipping invalid keys")
	}
}

func TestFormatRoundTrip(t *testing.T) {
	values := []string{
		"",
		"plain",
		"'",
		`"`,
		"`",
		"$",
		"${}",
		"${VAR}",
		"${VAR:-default}",
		"\\",
		"\\\\",
		"#",
		" # comment",
		"  spaced  ",
		"\r",
		"\n",
		"\r\n",
		"\t",
		"café",
		"a'b\nc",
		"`$(echo hi)`",
		"it's \"quoted\" $HOME",
		"line1\nline2\r",
		string(rune(0)),
		"\xff\xfe",
	}
	for _, v := range values {
		in := []Entry{{Key: "K", Value: v, Line: 1}}
		got, err := Parse(bytes.NewReader(Format(in)))
		if err != nil {
			t.Fatalf("value %q: %v\n%s", v, err, Format(in))
		}
		if len(got) != 1 || got[0] != in[0] {
			t.Fatalf("value %q: got %+v\n%s", v, got, Format(in))
		}
	}
}

func TestFormatSafeToSource(t *testing.T) {
	values := []string{
		"plain",
		"`touch PWNED`",
		"$(touch PWNED)",
		"$HOME and ${PATH}",
		"a'b `c` $(d) $HOME",
		"line1\nline2",
	}
	var entries []Entry
	for i, v := range values {
		entries = append(entries, Entry{Key: fmt.Sprintf("V%d", i), Value: v})
	}
	dir := t.TempDir()
	script := string(Format(entries))
	for i := range values {
		script += fmt.Sprintf("printf '%%s\\0' \"$V%d\"\n", i)
	}
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/bin:/usr/bin", "HOME=/Users/me"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sourcing failed: %v\n%s\nscript:\n%s", err, out, script)
	}
	if _, err := os.Stat(filepath.Join(dir, "PWNED")); err == nil {
		t.Fatalf("sourcing executed a command:\n%s", script)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	// Values without a raw line break round-trip through /bin/sh. A line
	// break is written as the dotenv escape \n, which a shell does not
	// decode, but it also cannot expand or execute.
	for i, v := range values {
		if strings.ContainsAny(v, "\n\r") {
			if strings.Contains(got[i], "/Users/me") || strings.Contains(got[i], "PWNED") {
				t.Errorf("V%d was expanded: %q", i, got[i])
			}
			continue
		}
		if got[i] != v {
			t.Errorf("V%d sourced as %q, want %q", i, got[i], v)
		}
	}
}

func FuzzRoundTrip(f *testing.F) {
	for _, s := range []string{
		"",
		"plain",
		"'",
		`"`,
		"`",
		"$",
		"${}",
		"${VAR}",
		"${VAR:-default}",
		"\\",
		"#",
		" # comment",
		"  spaced  ",
		"\r",
		"\n",
		"\t",
		"café",
		"a'b\nc",
		"`$(echo hi)`",
		"it's \"quoted\" $HOME",
		string(rune(0)),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, value string) {
		in := []Entry{{Key: "K", Value: value, Line: 1}}
		got, err := Parse(bytes.NewReader(Format(in)))
		if err != nil {
			t.Fatalf("parse: %v\n%s", err, Format(in))
		}
		if len(got) != 1 || got[0] != in[0] {
			t.Fatalf("got %#v want %#v\n%s", got, in, Format(in))
		}
	})
}
