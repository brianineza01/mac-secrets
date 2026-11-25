package remote

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// softAuth is a minimal platform authenticator: ES256, "none" attestation,
// always user-present and user-verified (like Touch ID succeeding).
type softAuth struct {
	key        *ecdsa.PrivateKey
	credID     []byte
	userHandle []byte
	count      uint32
	rpID       string
	origin     string
	noUV       bool // simulate an authenticator that skipped verification
}

var b64u = base64.RawURLEncoding

func newSoftAuth(t *testing.T, rpID, origin string) *softAuth {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	rand.Read(id)
	return &softAuth{key: k, credID: id, rpID: rpID, origin: origin}
}

func (a *softAuth) flags(extra byte) byte {
	f := byte(0x01) | extra // UP
	if !a.noUV {
		f |= 0x04 // UV
	}
	return f
}

func (a *softAuth) authData(flags byte, attested []byte) []byte {
	rp := sha256.Sum256([]byte(a.rpID))
	a.count++
	out := append(rp[:], flags)
	out = binary.BigEndian.AppendUint32(out, a.count)
	return append(out, attested...)
}

func clientData(t *testing.T, typ, challenge, origin string) []byte {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}

type options struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RPID      string `json:"rpId"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		AuthenticatorSelection struct {
			UserVerification string `json:"userVerification"`
			ResidentKey      string `json:"residentKey"`
		} `json:"authenticatorSelection"`
		UserVerification string          `json:"userVerification"`
		Extensions       json.RawMessage `json:"extensions"`
	} `json:"publicKey"`
}

func parseOptions(t *testing.T, raw json.RawMessage) options {
	t.Helper()
	var o options
	if err := json.Unmarshal(raw, &o); err != nil {
		t.Fatalf("options %s: %v", raw, err)
	}
	return o
}

// create answers navigator.credentials.create().
func (a *softAuth) create(t *testing.T, raw json.RawMessage) json.RawMessage {
	t.Helper()
	o := parseOptions(t, raw)
	if o.PublicKey.RP.ID != a.rpID {
		t.Fatalf("rp id %q, want %q", o.PublicKey.RP.ID, a.rpID)
	}
	var err error
	if a.userHandle, err = b64u.DecodeString(o.PublicKey.User.ID); err != nil {
		t.Fatal(err)
	}
	pub, _ := a.key.PublicKey.Bytes()
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:]})
	if err != nil {
		t.Fatal(err)
	}
	attested := make([]byte, 16) // AAGUID
	attested = binary.BigEndian.AppendUint16(attested, uint16(len(a.credID)))
	attested = append(append(attested, a.credID...), cose...)
	authData := a.authData(a.flags(0x40), attested) // AT
	att, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData})
	if err != nil {
		t.Fatal(err)
	}
	cd := clientData(t, "webauthn.create", o.PublicKey.Challenge, a.origin)
	out, _ := json.Marshal(map[string]any{
		"id": b64u.EncodeToString(a.credID), "rawId": b64u.EncodeToString(a.credID), "type": "public-key",
		"authenticatorAttachment": "platform",
		"response": map[string]any{
			"clientDataJSON": b64u.EncodeToString(cd), "attestationObject": b64u.EncodeToString(att), "transports": []string{"internal"},
		},
		"clientExtensionResults": map[string]any{"prf": map[string]any{"enabled": true}},
	})
	return out
}

// get answers navigator.credentials.get().
func (a *softAuth) get(t *testing.T, raw json.RawMessage) json.RawMessage {
	t.Helper()
	o := parseOptions(t, raw)
	if o.PublicKey.UserVerification != "required" {
		t.Fatalf("userVerification = %q, want required", o.PublicKey.UserVerification)
	}
	authData := a.authData(a.flags(0), nil)
	cd := clientData(t, "webauthn.get", o.PublicKey.Challenge, a.origin)
	cdh := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte(nil), authData...), cdh[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{
		"id": b64u.EncodeToString(a.credID), "rawId": b64u.EncodeToString(a.credID), "type": "public-key",
		"authenticatorAttachment": "platform",
		"response": map[string]any{
			"clientDataJSON": b64u.EncodeToString(cd), "authenticatorData": b64u.EncodeToString(authData),
			"signature": b64u.EncodeToString(sig), "userHandle": b64u.EncodeToString(a.userHandle),
		},
		"clientExtensionResults": map[string]any{},
	})
	return out
}
