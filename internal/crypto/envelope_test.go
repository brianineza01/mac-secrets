package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"testing"
)

var updateVectors = flag.Bool("update-vectors", false, "rewrite testdata/envelope_go.json")

// envelopeVector is shared with ui/scripts/envelope-vectors.ts. The
// recipient private key is a JWK so WebCrypto can import it.
type envelopeVector struct {
	RecipientJWK map[string]string `json:"recipient_jwk"`
	RecipientPub []byte            `json:"recipient_pub"`
	Info         string            `json:"info"`
	PSK          []byte            `json:"psk"`
	Plaintext    []byte            `json:"plaintext"`
	Envelope     Envelope          `json:"envelope"`
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func jwkPrivate(t *testing.T, k *ecdh.PrivateKey) map[string]string {
	t.Helper()
	pub := k.PublicKey().Bytes()
	return map[string]string{"kty": "EC", "crv": "P-256", "d": b64url(k.Bytes()), "x": b64url(pub[1:33]), "y": b64url(pub[33:])}
}

func privateFromJWK(t *testing.T, jwk map[string]string) *ecdh.PrivateKey {
	t.Helper()
	d, err := base64.RawURLEncoding.DecodeString(jwk["d"])
	if err != nil {
		t.Fatal(err)
	}
	k, err := ecdh.P256().NewPrivateKey(d)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestEnvelopeRoundTrip(t *testing.T) {
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	info := []byte("mac-secrets:test:v1|ctx")
	for _, psk := range [][]byte{nil, []byte("link-secret-and-password")} {
		e, err := SealTo(priv.PublicKey(), []byte("hunter2"), info, psk)
		if err != nil {
			t.Fatal(err)
		}
		pt, err := OpenEnvelope(priv, e, info, psk)
		if err != nil || string(pt) != "hunter2" {
			t.Fatalf("open = %q, %v", pt, err)
		}
		other, _ := ecdh.P256().GenerateKey(rand.Reader)
		bad := []struct {
			name string
			priv *ecdh.PrivateKey
			e    Envelope
			info []byte
			psk  []byte
		}{
			{"wrong key", other, e, info, psk},
			{"wrong info", priv, e, []byte("mac-secrets:test:v1|other"), psk},
			{"wrong psk", priv, e, info, append([]byte("x"), psk...)},
			{"tampered", priv, Envelope{V: 1, EPK: e.EPK, Nonce: e.Nonce, CT: append([]byte{e.CT[0] ^ 1}, e.CT[1:]...)}, info, psk},
			{"version", priv, Envelope{V: 2, EPK: e.EPK, Nonce: e.Nonce, CT: e.CT}, info, psk},
			{"empty info", priv, e, nil, psk},
		}
		for _, b := range bad {
			if _, err := OpenEnvelope(b.priv, b.e, b.info, b.psk); !errors.Is(err, ErrDecrypt) {
				t.Errorf("%s: err = %v, want ErrDecrypt", b.name, err)
			}
		}
	}
	if _, err := SealTo(priv.PublicKey(), []byte("x"), nil, nil); err == nil {
		t.Error("empty info accepted")
	}
}

func TestParseP256PublicKey(t *testing.T) {
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	if _, err := ParseP256PublicKey(priv.PublicKey().Bytes()); err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{nil, make([]byte, 65), priv.PublicKey().Bytes()[:33]} {
		if _, err := ParseP256PublicKey(raw); err == nil {
			t.Errorf("accepted %x", raw)
		}
	}
}

func readVector(t *testing.T, path string) envelopeVector {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v envelopeVector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestEnvelopeVectors pins the format: Go must open what WebCrypto sealed
// (envelope_js.json) and what it sealed itself earlier (envelope_go.json).
func TestEnvelopeVectors(t *testing.T) {
	if *updateVectors {
		priv, _ := ecdh.P256().GenerateKey(rand.Reader)
		v := envelopeVector{RecipientJWK: jwkPrivate(t, priv), RecipientPub: priv.PublicKey().Bytes(), Info: "mac-secrets:vector:v1|go", PSK: []byte("vector psk"), Plaintext: []byte("value from Go ✓")}
		e, err := SealTo(priv.PublicKey(), v.Plaintext, []byte(v.Info), v.PSK)
		if err != nil {
			t.Fatal(err)
		}
		v.Envelope = e
		data, _ := json.MarshalIndent(v, "", "  ")
		if err := os.WriteFile("testdata/envelope_go.json", append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"testdata/envelope_go.json", "testdata/envelope_js.json"} {
		v := readVector(t, path)
		priv := privateFromJWK(t, v.RecipientJWK)
		if !bytes.Equal(priv.PublicKey().Bytes(), v.RecipientPub) {
			t.Fatalf("%s: recipient_pub does not match the JWK", path)
		}
		pt, err := OpenEnvelope(priv, v.Envelope, []byte(v.Info), v.PSK)
		if err != nil || !bytes.Equal(pt, v.Plaintext) {
			t.Fatalf("%s: open = %q, %v", path, pt, err)
		}
	}
}
