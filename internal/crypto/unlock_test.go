package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"testing"
)

func TestUnlockKeyAndCanonicalMAC(t *testing.T) {
	master := bytes.Repeat([]byte{42}, KeySize)
	got, err := UnlockKey(master)
	if err != nil || len(got) != sha256.Size {
		t.Fatalf("key: %x %v", got, err)
	}
	// Independently perform HKDF extract and the single SHA-256 expand block.
	extract := hmac.New(sha256.New, make([]byte, sha256.Size))
	extract.Write(master)
	expand := hmac.New(sha256.New, extract.Sum(nil))
	expand.Write([]byte("mac-secrets:unlock-grant:v1"))
	expand.Write([]byte{1})
	if !bytes.Equal(got, expand.Sum(nil)) || bytes.Equal(got, master) {
		t.Fatal("incorrect HKDF domain/key")
	}
	if _, err := UnlockKey([]byte("short")); err == nil {
		t.Fatal("short master key accepted")
	}
	fields := []string{"key-id", "1", "2", "project", "env", "start", "end"}
	mac := UnlockMAC(got, fields...)
	for i := range fields {
		changed := append([]string(nil), fields...)
		changed[i] += "x"
		if hmac.Equal(mac, UnlockMAC(got, changed...)) {
			t.Fatalf("field %d unbound", i)
		}
	}
	if hmac.Equal(UnlockMAC(got, "a|b", "c"), UnlockMAC(got, "a", "b|c")) {
		t.Fatal("ambiguous canonical encoding")
	}
}
