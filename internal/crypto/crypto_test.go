package crypto

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
	"testing"
)

func TestSealOpenRoundTrip(t *testing.T) {
	key, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, pt := range [][]byte{{}, []byte("x"), []byte("updated\nvalue\n"), bytes.Repeat([]byte{0, 255}, 1000)} {
		sealed, err := Seal(key, pt, []byte("aad"))
		if err != nil {
			t.Fatal(err)
		}
		got, err := Open(key, sealed, []byte("aad"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("round trip: got %q want %q", got, pt)
		}
	}
}

func TestSealIsRandomized(t *testing.T) {
	key, _ := NewKey()
	a, _ := Seal(key, []byte("same"), nil)
	b, _ := Seal(key, []byte("same"), nil)
	if bytes.Equal(a, b) {
		t.Fatal("two seals of the same plaintext are identical; nonce reuse?")
	}
}

func TestOpenRejects(t *testing.T) {
	key, _ := NewKey()
	other, _ := NewKey()
	sealed, _ := Seal(key, []byte("secret"), []byte("env:1|key:a"))

	tampered := bytes.Clone(sealed)
	tampered[len(tampered)-1] ^= 1

	cases := map[string]func() ([]byte, error){
		"wrong key":   func() ([]byte, error) { return Open(other, sealed, []byte("env:1|key:a")) },
		"wrong aad":   func() ([]byte, error) { return Open(key, sealed, []byte("env:1|key:b")) },
		"tampered":    func() ([]byte, error) { return Open(key, tampered, []byte("env:1|key:a")) },
		"truncated":   func() ([]byte, error) { return Open(key, sealed[:5], []byte("env:1|key:a")) },
		"bad version": func() ([]byte, error) { s := bytes.Clone(sealed); s[0] = 9; return Open(key, s, []byte("env:1|key:a")) },
	}
	for name, fn := range cases {
		if _, err := fn(); !errors.Is(err, ErrDecrypt) {
			t.Errorf("%s: got %v, want ErrDecrypt", name, err)
		}
	}
	if _, err := Seal([]byte("short"), []byte("x"), nil); err == nil {
		t.Error("short key accepted")
	}
}

func TestHint(t *testing.T) {
	cases := map[string]string{
		"sk-live-abcdef":     "sk-",
		"1234567":            "", // too short
		"12345678":           "123",
		"héllo-wörld":        "hél", // runes, not bytes
		"\xff\xfe\xfd123456": "",    // invalid UTF-8
		"":                   "",
	}
	for in, want := range cases {
		if got := Hint([]byte(in)); got != want {
			t.Errorf("Hint(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRandom(t *testing.T) {
	cases := []struct {
		charset string
		length  int
		re      string
	}{
		{"hex", 16, `^[0-9a-f]{32}$`},
		{"base64", 12, `^[A-Za-z0-9+/]{16}$`},
		{"alnum", 40, `^[A-Za-z0-9]{40}$`},
		{"numeric", 6, `^[0-9]{6}$`},
		{"ascii", 20, `^[[:graph:]]{20}$`},
	}
	for _, c := range cases {
		got, err := Random(c.charset, c.length)
		if err != nil {
			t.Fatalf("%s: %v", c.charset, err)
		}
		if !regexp.MustCompile(c.re).MatchString(got) {
			t.Errorf("Random(%s,%d) = %q, does not match %s", c.charset, c.length, got, c.re)
		}
	}
	if _, err := Random("nope", 8); err == nil || !strings.Contains(err.Error(), "unknown charset") {
		t.Errorf("unknown charset: %v", err)
	}
	if _, err := Random("hex", 0); err == nil {
		t.Error("zero length accepted")
	}
}
