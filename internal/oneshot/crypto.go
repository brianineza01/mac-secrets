// Package oneshot shares one secret through its own short-lived web server.
//
// The owner's Mac encrypts the value before the server starts. The link is
//
//	https://<random>.trycloudflare.com/<id>#<key>
//
// The key is in the fragment, which browsers never send, so the server, the
// tunnel and anything in between see only ciphertext. An optional password,
// sent over another channel, is mixed into the key. The server releases the
// ciphertext once, to whoever proves knowledge of the key (and password), and
// then shuts itself and its tunnel down.
//
//	pw    = PBKDF2-SHA256(NormalizePassword(password), salt = "mac-secrets:oneshot-password:v1|" + id,
//	                      PasswordIterations, 32)            (empty without a password)
//	ikm   = key || pw
//	enc   = HKDF-SHA256(ikm, salt = "mac-secrets:oneshot:v1", info = "enc|" + id, 32)
//	claim = HKDF-SHA256(ikm, salt = "mac-secrets:oneshot:v1", info = "claim|" + id, 32)
//	blob  = nonce(12) || AES-256-GCM(enc, nonce, payload, aad = "mac-secrets:oneshot:v1|" + id)
//
// The server stores SHA-256(claim) and the blob; it never has key or pw. The
// browser side is ui/src/share/crypto.ts; both are checked against
// testdata/vectors.json (go test ./internal/oneshot, npm run test:oneshot).
package oneshot

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
)

const (
	// PasswordIterations slows guessing for someone who has the link and a
	// recorded claim. Online guessing is capped by MaxAttempts anyway.
	PasswordIterations = 210_000
	keyBytes           = 32
	idBytes            = 16
	salt               = "mac-secrets:oneshot:v1"
	passwordAlphabet   = "23456789ABCDEFGHJKMNPQRSTUVWXYZ" // no 0/O, 1/I/L
	passwordGroups     = 3
	passwordGroupLen   = 4
)

var b64 = base64.RawURLEncoding

// Payload is what the recipient decrypts.
type Payload struct {
	V     int    `json:"v"`
	Name  string `json:"name"`
	Value []byte `json:"value"` // base64 in JSON
	Note  string `json:"note,omitempty"`
}

// Sealed is a share ready to serve. Key and Password go to the recipient;
// only ID, ClaimHash and Blob are given to the server.
type Sealed struct {
	ID        string
	Key       string // base64url, the URL fragment
	Password  string // "" when the share has none
	ClaimHash [32]byte
	Blob      []byte
}

// Fragment is the part after '#' in the link.
func (s Sealed) Fragment() string { return s.Key }

// NewPassword returns a password like "7KQM-4X29-PRT3" (about 59 bits).
func NewPassword() (string, error) {
	max := big.NewInt(int64(len(passwordAlphabet)))
	var b strings.Builder
	for i := range passwordGroups * passwordGroupLen {
		if i > 0 && i%passwordGroupLen == 0 {
			b.WriteByte('-')
		}
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b.WriteByte(passwordAlphabet[n.Int64()])
	}
	return b.String(), nil
}

// NormalizePassword makes typed passwords forgiving: case, spaces and dashes
// don't matter.
func NormalizePassword(p string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(p) {
		if r == '-' || r == ' ' || r == '\t' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return b64.EncodeToString(b), nil
}

// keys derives the encryption key and the claim token.
func keys(id string, key []byte, password string) (enc, claim []byte, err error) {
	ikm := append([]byte(nil), key...)
	if password != "" {
		pw, err := pbkdf2.Key(sha256.New, NormalizePassword(password), []byte("mac-secrets:oneshot-password:v1|"+id), PasswordIterations, 32)
		if err != nil {
			return nil, nil, err
		}
		ikm = append(ikm, pw...)
	}
	if enc, err = hkdf.Key(sha256.New, ikm, []byte(salt), "enc|"+id, 32); err != nil {
		return nil, nil, err
	}
	claim, err = hkdf.Key(sha256.New, ikm, []byte(salt), "claim|"+id, 32)
	return enc, claim, err
}

func aad(id string) []byte { return []byte(salt + "|" + id) }

// Seal encrypts p under a fresh id and key. With withPassword a password is
// generated and mixed in.
func Seal(p Payload, withPassword bool) (Sealed, error) {
	id, err := randomToken(idBytes)
	if err != nil {
		return Sealed{}, err
	}
	key := make([]byte, keyBytes)
	if _, err := rand.Read(key); err != nil {
		return Sealed{}, err
	}
	password := ""
	if withPassword {
		if password, err = NewPassword(); err != nil {
			return Sealed{}, err
		}
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return Sealed{}, err
	}
	return sealWith(p, id, key, password, nonce)
}

func sealWith(p Payload, id string, key []byte, password string, nonce []byte) (Sealed, error) {
	p.V = 1
	enc, claim, err := keys(id, key, password)
	if err != nil {
		return Sealed{}, err
	}
	pt, err := json.Marshal(p)
	if err != nil {
		return Sealed{}, err
	}
	gcm, err := newGCM(enc)
	if err != nil {
		return Sealed{}, err
	}
	blob := gcm.Seal(append([]byte(nil), nonce...), nonce, pt, aad(id))
	clear(pt)
	return Sealed{ID: id, Key: b64.EncodeToString(key), Password: password, ClaimHash: sha256.Sum256(claim), Blob: blob}, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// ErrWrongKey means the key or password doesn't match the share.
var ErrWrongKey = errors.New("wrong link or password")

// Claim returns the claim token for a link key and password.
func Claim(id, fragment, password string) ([]byte, error) {
	key, err := decodeKey(fragment)
	if err != nil {
		return nil, err
	}
	_, claim, err := keys(id, key, password)
	return claim, err
}

// Open decrypts a blob served for id.
func Open(id, fragment, password string, blob []byte) (Payload, error) {
	key, err := decodeKey(fragment)
	if err != nil {
		return Payload{}, err
	}
	enc, _, err := keys(id, key, password)
	if err != nil {
		return Payload{}, err
	}
	gcm, err := newGCM(enc)
	if err != nil {
		return Payload{}, err
	}
	if len(blob) < gcm.NonceSize()+gcm.Overhead() {
		return Payload{}, errors.New("share data is truncated")
	}
	pt, err := gcm.Open(nil, blob[:gcm.NonceSize()], blob[gcm.NonceSize():], aad(id))
	if err != nil {
		return Payload{}, ErrWrongKey
	}
	defer clear(pt)
	var p Payload
	if err := json.Unmarshal(pt, &p); err != nil || p.V != 1 {
		return Payload{}, errors.New("share data has an unknown format")
	}
	return p, nil
}

func decodeKey(fragment string) ([]byte, error) {
	key, err := b64.DecodeString(fragment)
	if err != nil || len(key) != keyBytes {
		return nil, errors.New("the link is incomplete: the part after # is missing or damaged")
	}
	return key, nil
}
