package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"os"
	"regexp"
	"testing"
)

// shareVector is shared with ui/scripts/share-vectors.ts: both sides derive
// key, proof and code from the inputs and open the envelope.
type shareVector struct {
	ShareID      string            `json:"share_id"`
	RequestID    string            `json:"request_id"`
	LinkSecret   string            `json:"link_secret"`
	Password     string            `json:"password"` // as typed: lower case and spaces
	Iterations   int               `json:"iterations"`
	RecipientJWK map[string]string `json:"recipient_jwk"`
	RecipientPub []byte            `json:"recipient_pub"`
	Key          []byte            `json:"key"`
	Proof        []byte            `json:"proof"`
	Code         string            `json:"code"`
	Info         string            `json:"info"`
	Plaintext    []byte            `json:"plaintext"`
	Envelope     Envelope          `json:"envelope"`
}

func TestSharePassword(t *testing.T) {
	seen := map[string]bool{}
	for range 50 {
		p, err := NewSharePassword()
		if err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(`^[2-9A-HJKMNP-Z]{4}-[2-9A-HJKMNP-Z]{4}-[2-9A-HJKMNP-Z]{4}$`).MatchString(p) {
			t.Fatalf("password %q has the wrong shape", p)
		}
		if NormalizeSharePassword(p) != NormalizeSharePassword(" "+toLower(p)+" ") {
			t.Fatalf("normalization of %q is not case and space insensitive", p)
		}
		seen[p] = true
	}
	if len(seen) < 50 {
		t.Fatal("passwords repeat")
	}
}

func toLower(s string) string { return string(bytes.ToLower([]byte(s))) }

func TestShareProof(t *testing.T) {
	secret, _ := NewShareSecret()
	key, err := ShareKey("share1", secret, "ABCD-EFGH-JKMN")
	if err != nil {
		t.Fatal(err)
	}
	same, _ := ShareKey("share1", secret, "abcd efgh jkmn")
	if !bytes.Equal(key, same) {
		t.Fatal("password normalization changes the key")
	}
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	pub := priv.PublicKey().Bytes()
	proof, err := ShareProof(key, "share1", pub)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyShareProof(key, "share1", pub, proof) {
		t.Fatal("valid proof rejected")
	}
	other, _ := ecdh.P256().GenerateKey(rand.Reader)
	wrongPW, _ := ShareKey("share1", secret, "ABCD-EFGH-JKMP")
	otherSecret, _ := NewShareSecret()
	wrongSecret, _ := ShareKey("share1", otherSecret, "ABCD-EFGH-JKMN")
	for name, ok := range map[string]bool{
		"other public key": VerifyShareProof(key, "share1", other.PublicKey().Bytes(), proof),
		"other share id":   VerifyShareProof(key, "share2", pub, proof),
		"wrong password":   VerifyShareProof(wrongPW, "share1", pub, proof),
		"wrong secret":     VerifyShareProof(wrongSecret, "share1", pub, proof),
		"truncated proof":  VerifyShareProof(key, "share1", pub, proof[:16]),
	} {
		if ok {
			t.Errorf("%s: proof accepted", name)
		}
	}
	if _, err := ShareKey("share1", "not base64!", "x"); err == nil {
		t.Error("malformed link secret accepted")
	}
	if _, err := ShareKey("share1", secret, " - "); err == nil {
		t.Error("empty password accepted")
	}
	if c := ShareCode("share1", pub); !regexp.MustCompile(`^\d{3} \d{3}$`).MatchString(c) {
		t.Errorf("code %q has the wrong shape", c)
	}
}

// TestShareVectors pins the derivation the browser repeats. With
// -update-vectors it writes a fresh testdata/share_go.json.
func TestShareVectors(t *testing.T) {
	path := "testdata/share_go.json"
	if *updateVectors {
		priv, _ := ecdh.P256().GenerateKey(rand.Reader)
		secret, _ := NewShareSecret()
		v := shareVector{ShareID: "vEcToRsHaRe1", RequestID: "vector-request", LinkSecret: secret, Password: "7kqm 4x29-prt3", Iterations: SharePasswordIterations,
			RecipientJWK: jwkPrivate(t, priv), RecipientPub: priv.PublicKey().Bytes(),
			Plaintext: []byte(`{"project":"myapp","env":"prod","secrets":[{"name":"API_KEY","value":"sk-✓"}]}`)}
		v.Info = string(ShareInfo(v.ShareID, v.RequestID))
		data, _ := json.MarshalIndent(fillShareVector(t, v, true), "", "  ")
		if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v shareVector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if v.Iterations != SharePasswordIterations {
		t.Fatalf("vector uses %d iterations, code uses %d", v.Iterations, SharePasswordIterations)
	}
	got := fillShareVector(t, v, false)
	if !bytes.Equal(got.Key, v.Key) || !bytes.Equal(got.Proof, v.Proof) || got.Code != v.Code {
		t.Fatalf("derivation changed: key %x proof %x code %q", got.Key, got.Proof, got.Code)
	}
	priv := privateFromJWK(t, v.RecipientJWK)
	pt, err := OpenEnvelope(priv, v.Envelope, []byte(v.Info), v.Key)
	if err != nil || !bytes.Equal(pt, v.Plaintext) {
		t.Fatalf("open = %q, %v", pt, err)
	}
}

func fillShareVector(t *testing.T, v shareVector, seal bool) shareVector {
	t.Helper()
	var err error
	if v.Key, err = ShareKey(v.ShareID, v.LinkSecret, v.Password); err != nil {
		t.Fatal(err)
	}
	if v.Proof, err = ShareProof(v.Key, v.ShareID, v.RecipientPub); err != nil {
		t.Fatal(err)
	}
	v.Code = ShareCode(v.ShareID, v.RecipientPub)
	if seal {
		pub, err := ParseP256PublicKey(v.RecipientPub)
		if err != nil {
			t.Fatal(err)
		}
		if v.Envelope, err = SealTo(pub, v.Plaintext, []byte(v.Info), v.Key); err != nil {
			t.Fatal(err)
		}
	}
	return v
}
