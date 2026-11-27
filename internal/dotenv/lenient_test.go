package dotenv

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func lenientOpts() ParseOptions { return ParseOptions{Lenient: true, CollectErrors: true} }

func TestLenientFormats(t *testing.T) {
	pem := "-----BEGIN KEY-----\nabc\ndef\n-----END KEY-----"
	tests := []struct {
		name string
		in   string
		want []Entry
	}{
		{"plain", "NAME=value\n", []Entry{{"NAME", "value", 1}}},
		{"export", "export NAME=value\n", []Entry{{"NAME", "value", 1}}},
		{"export quoted", "export NAME=\"a b\"\nexport B='c d'\nexport C=`e f`\n",
			[]Entry{{"NAME", "a b", 1}, {"B", "c d", 2}, {"C", "e f", 3}}},
		{"powershell", "$Env:NAME=\"v\"\n$env:B='w'\n$ENV:C = `x`\n$env:D=plain\n",
			[]Entry{{"NAME", "v", 1}, {"B", "w", 2}, {"C", "x", 3}, {"D", "plain", 4}}},
		{"cmd set", "set NAME=value\nSET B=two\nSet C=\"three\"\n",
			[]Entry{{"NAME", "value", 1}, {"B", "two", 2}, {"C", "three", 3}}},
		{"cmd set quoted whole", "set \"NAME=va lue\"\nset \"B=a\"b\"\nset \"E=\"\n",
			[]Entry{{"NAME", "va lue", 1}, {"B", "a\"b", 2}, {"E", "", 3}}},
		{"cmd set quoted literal", "set \"A=$HOME\\n#x\"\n", []Entry{{"A", "$HOME\\n#x", 1}}},
		{"set space", "set NAME value\nset B \"two words\"\nset C 'x y'\nset D `z`\n",
			[]Entry{{"NAME", "value", 1}, {"B", "two words", 2}, {"C", "x y", 3}, {"D", "z", 4}}},
		{"setx", "setx NAME value\nsetx B \"quoted value\"\nsetx C=3\n",
			[]Entry{{"NAME", "value", 1}, {"B", "quoted value", 2}, {"C", "3", 3}}},
		{"fish", "set -x NAME value\nset -gx B 'v w'\nset -Ux C \"d\"\nset -x -g D e\nset -gx F=g\n",
			[]Entry{{"NAME", "value", 1}, {"B", "v w", 2}, {"C", "d", 3}, {"D", "e", 4}, {"F", "g", 5}}},
		{"key named set", "set = 1\nset=2\n", []Entry{{"set", "1", 1}, {"set", "2", 2}}},
		{"aws credentials", "[default]\naws_access_key_id = AKIAXXXX\naws_secret_access_key = abc/def+gh==\n; c\n# c\n[profile x]\nregion = us-east-1\n",
			[]Entry{{"aws_access_key_id", "AKIAXXXX", 2}, {"aws_secret_access_key", "abc/def+gh==", 3}, {"region", "us-east-1", 7}}},
		{"pem double", "KEY=\"" + pem + "\"\nNEXT=1\n", []Entry{{"KEY", pem, 1}, {"NEXT", "1", 5}}},
		{"pem export", "export KEY=\"" + pem + "\"\n", []Entry{{"KEY", pem, 1}}},
		{"pem set space", "set KEY \"" + pem + "\"\nB=1\n", []Entry{{"KEY", pem, 1}, {"B", "1", 5}}},
		{"crlf", "set A=1\r\n$env:B=\"2\"\r\n", []Entry{{"A", "1", 1}, {"B", "2", 2}}},
		{"keys as written", "set aws_Region=eu\n", []Entry{{"aws_Region", "eu", 1}}},
		{"macos console paste", "export AWS_ACCESS_KEY_ID=\"ASIAX\"\nexport AWS_SECRET_ACCESS_KEY=\"sec/ret\"\nexport AWS_SESSION_TOKEN=\"tok==\"\n",
			[]Entry{{"AWS_ACCESS_KEY_ID", "ASIAX", 1}, {"AWS_SECRET_ACCESS_KEY", "sec/ret", 2}, {"AWS_SESSION_TOKEN", "tok==", 3}}},
		{"windows cmd paste", "set AWS_ACCESS_KEY_ID=ASIAX\nset AWS_SECRET_ACCESS_KEY=sec/ret\nset AWS_SESSION_TOKEN=tok==\n",
			[]Entry{{"AWS_ACCESS_KEY_ID", "ASIAX", 1}, {"AWS_SECRET_ACCESS_KEY", "sec/ret", 2}, {"AWS_SESSION_TOKEN", "tok==", 3}}},
		{"powershell paste", "$Env:AWS_ACCESS_KEY_ID=\"ASIAX\"\n$Env:AWS_SECRET_ACCESS_KEY=\"sec/ret\"\n$Env:AWS_SESSION_TOKEN=\"tok==\"\n",
			[]Entry{{"AWS_ACCESS_KEY_ID", "ASIAX", 1}, {"AWS_SECRET_ACCESS_KEY", "sec/ret", 2}, {"AWS_SESSION_TOKEN", "tok==", 3}}},
		{"mixed", "A=1\nexport B=2\n$Env:C=\"3\"\nset D=4\nset \"E=5\"\nset F 6\nsetx G 7\nset -gx H 8\n[default]\nI = 9\n",
			[]Entry{{"A", "1", 1}, {"B", "2", 2}, {"C", "3", 3}, {"D", "4", 4}, {"E", "5", 5}, {"F", "6", 6}, {"G", "7", 7}, {"H", "8", 8}, {"I", "9", 10}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ParseAll(strings.NewReader(tc.in), lenientOpts())
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Errors) != 0 {
				t.Fatalf("errors: %+v", res.Errors)
			}
			if !reflect.DeepEqual(res.Entries, tc.want) {
				t.Fatalf("got %+v\nwant %+v", res.Entries, tc.want)
			}
			// Also without CollectErrors.
			res2, err := ParseAll(strings.NewReader(tc.in), ParseOptions{Lenient: true})
			if err != nil || !reflect.DeepEqual(res2.Entries, tc.want) {
				t.Fatalf("no-collect: %v %+v", err, res2.Entries)
			}
		})
	}
}

func TestLenientErrors(t *testing.T) {
	const secret = "s3cr3tVALUE"
	tests := []struct {
		name    string
		in      string
		entries []string
		errs    []LineError
	}{
		{"bad key continues", "A=1\nnot a line " + secret + "\nB=2\n", []string{"A", "B"},
			[]LineError{{2, "can't parse: invalid key"}}},
		{"bad key chars", "A=1\n$bad=" + secret + "\nB=2\n", []string{"A", "B"},
			[]LineError{{2, "can't parse: invalid key"}}},
		{"two errors", "x y\nA=1\nset\nB=2\n", []string{"A", "B"},
			[]LineError{{1, "can't parse: invalid key"}, {3, "can't parse: invalid key"}}},
		{"set missing value", "set NAME\nset N2 # c\nA=1\n", []string{"A"},
			[]LineError{{1, "can't parse: missing value"}, {2, "can't parse: missing value"}}},
		{"garbage after quote", "A=\"" + secret + "\" tail\nB=2\n", []string{"B"},
			[]LineError{{1, "can't parse: garbage after closing quote"}}},
		{"set quoted unterminated line", "set \"A=" + secret + "\nB=2\n", []string{"B"},
			[]LineError{{1, "can't parse: unterminated quote"}}},
		{"unterminated stops", "A=1\nB=\"" + secret + "\nC=3\nD=4\n", []string{"A"},
			[]LineError{{2, "can't parse: unterminated quote"}}},
		{"unterminated single stops", "A=1\nset B '" + secret + "\nC=3\n", []string{"A"},
			[]LineError{{2, "can't parse: unterminated quote"}}},
		{"error after multiline entry", "P=\"a\nb\nc\"\nbad line\nZ=1\n", []string{"P", "Z"},
			[]LineError{{4, "can't parse: invalid key"}}},
		{"unterminated section header", "[default\nA=1\n", []string{"A"},
			[]LineError{{1, "can't parse: invalid key"}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ParseAll(strings.NewReader(tc.in), lenientOpts())
			if err != nil {
				t.Fatal(err)
			}
			var keys []string
			for _, e := range res.Entries {
				keys = append(keys, e.Key)
			}
			if !reflect.DeepEqual(keys, tc.entries) {
				t.Fatalf("entries %v, want %v", keys, tc.entries)
			}
			if !reflect.DeepEqual(res.Errors, tc.errs) {
				t.Fatalf("errors %+v, want %+v", res.Errors, tc.errs)
			}
			for _, e := range res.Errors {
				if strings.Contains(e.Msg, secret) {
					t.Fatalf("message leaks value: %q", e.Msg)
				}
			}
			// Without CollectErrors the first error is returned and nothing else.
			_, err = ParseAll(strings.NewReader(tc.in), ParseOptions{Lenient: true})
			if err == nil {
				t.Fatal("expected error without CollectErrors")
			}
			if want := tc.errs[0]; !strings.HasPrefix(err.Error(), "line "+itoa(want.Line)+": ") {
				t.Fatalf("first error %q, want line %d", err, want.Line)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("error leaks value: %q", err)
			}
		})
	}
}

func itoa(n int) string { return fmt.Sprint(n) }

func TestCollectErrorsExpansionHidesText(t *testing.T) {
	in := "A=${bad name}\nB=$s3cr3t\nC=1\n"
	res, err := ParseAll(strings.NewReader(in), ParseOptions{Lenient: true, CollectErrors: true, Expand: true})
	if err != nil {
		t.Fatal(err)
	}
	want := []LineError{{1, "can't parse: invalid expansion"}, {2, "can't parse: undefined variable in expansion"}}
	if !reflect.DeepEqual(res.Errors, want) {
		t.Fatalf("got %+v", res.Errors)
	}
	if len(res.Entries) != 1 || res.Entries[0].Key != "C" || res.Entries[0].Line != 3 {
		t.Fatalf("entries %+v", res.Entries)
	}
}

func TestLenientSkipInvalid(t *testing.T) {
	res, err := ParseAll(strings.NewReader("A=1\nnot valid\nB=2\n"), ParseOptions{Lenient: true, CollectErrors: true, SkipInvalid: true})
	if err != nil || len(res.Errors) != 0 || len(res.Skipped) != 1 || res.Skipped[0].Line != 2 || len(res.Entries) != 2 {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestStrictRejectsLenientForms(t *testing.T) {
	for _, in := range []string{
		"set FOO=bar\n", "set \"FOO=bar\"\n", "set FOO bar\n", "setx FOO bar\n", "set -x FOO bar\n",
		"$Env:FOO=\"bar\"\n", "[default]\n", "; comment\n",
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("strict accepted %q", in)
		}
		// CollectErrors alone does not enable the dialect.
		res, err := ParseAll(strings.NewReader(in), ParseOptions{CollectErrors: true})
		if err != nil || len(res.Errors) != 1 || len(res.Entries) != 0 {
			t.Errorf("%q: %v %+v", in, err, res)
		}
	}
	// Strict message is unchanged by the collect plumbing.
	_, err := Parse(strings.NewReader("set FOO=bar\n"))
	if err == nil || err.Error() != "line 1: invalid key" {
		t.Fatalf("got %v", err)
	}
}
