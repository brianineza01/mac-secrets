// Package oneshot shares secrets through its own short-lived web server.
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
	"unicode"
	"unicode/utf8"
)

const (
	// MaxSecretSize bounds plaintext secret values.
	MaxSecretSize = 1 << 20
	// MaxPayloadSize bounds the combined plaintext values in a bundle.
	MaxPayloadSize = 4 << 20
	// MaxBundleSecrets bounds the number of secrets in one share.
	MaxBundleSecrets = 500
	// MaxTitleRunes bounds bundle titles by Unicode code points.
	MaxTitleRunes = 200
	// MaxNoteRunes bounds notes by Unicode code points.
	MaxNoteRunes = 500
	// PasswordIterations slows offline guessing of the password.
	PasswordIterations = 210_000
	keyBytes           = 32
	idBytes            = 16
	salt               = "mac-secrets:oneshot:v1"
	passwordAlphabet   = "23456789ABCDEFGHJKMNPQRSTUVWXYZ" // no 0/O, 1/I/L
	passwordGroups     = 3
	passwordGroupLen   = 4
)

var b64 = base64.RawURLEncoding

// SecretItem is one named value in a bundle.
type SecretItem struct {
	Name  string `json:"name"`
	Value []byte `json:"value"` // base64 in JSON
}

// Payload is what the recipient decrypts. V1 contains Name and Value; V2
// contains Secrets and an optional Title. Both use the same encryption protocol.
type Payload struct {
	V       int          `json:"v"`
	Name    string       `json:"name,omitempty"`
	Value   []byte       `json:"value,omitempty"` // base64 in JSON (v1)
	Secrets []SecretItem `json:"secrets,omitempty"`
	Title   string       `json:"title,omitempty"`
	Note    string       `json:"note,omitempty"`
}

// Items returns the secrets in either payload version. Values are not copied.
func (p Payload) Items() []SecretItem {
	if len(p.Secrets) == 0 && p.Name != "" {
		return []SecretItem{{Name: p.Name, Value: p.Value}}
	}
	return p.Secrets
}

// IsBundle reports whether the payload represents a bundle, even with one item.
func (p Payload) IsBundle() bool { return p.V == 2 || len(p.Secrets) > 1 }

// Clear zeroes all plaintext value buffers, including those returned by Items.
func (p *Payload) Clear() {
	clear(p.Value)
	for i := range p.Secrets {
		clear(p.Secrets[i].Value)
	}
}

// Sealed is a share ready to serve. Key and Password go to the recipient;
// only ID, LinkAuthHash, ClaimHash and Blob are given to the server.
type Sealed struct {
	ID           string
	Key          string // base64url, the URL fragment
	Password     string // "" when the share has none
	LinkAuthHash [32]byte
	ClaimHash    [32]byte
	Blob         []byte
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
		if r == '-' || unicode.IsSpace(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	defer clear(b)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return b64.EncodeToString(b), nil
}

// keys derives the encryption key and the claim token.
func keys(id string, key []byte, password string) (enc, claim []byte, err error) {
	defer func() {
		if err != nil {
			clear(enc)
			clear(claim)
			enc, claim = nil, nil
		}
	}()
	ikm := make([]byte, len(key), len(key)+32)
	copy(ikm, key)
	defer func() { clear(ikm) }()
	password = NormalizePassword(password)
	if password != "" {
		pw, err := pbkdf2.Key(sha256.New, password, []byte("mac-secrets:oneshot-password:v1|"+id), PasswordIterations, 32)
		if err != nil {
			clear(pw)
			return nil, nil, err
		}
		ikm = append(ikm, pw...)
		clear(pw)
	}
	if enc, err = hkdf.Key(sha256.New, ikm, []byte(salt), "enc|"+id, 32); err != nil {
		return enc, claim, err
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
	defer clear(key)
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
	if err := validatePayloadText(p); err != nil {
		return Sealed{}, err
	}
	if len(p.Secrets) == 0 {
		p.V = 1
		p.Title = ""
	} else if len(p.Secrets) == 1 && p.Title == "" {
		p.V, p.Name, p.Value = 1, p.Secrets[0].Name, p.Secrets[0].Value
		p.Secrets = nil
	} else {
		p.V, p.Name, p.Value = 2, "", nil
	}
	if err := validatePayload(p); err != nil {
		return Sealed{}, err
	}
	if NormalizePassword(password) == "" {
		password = ""
	}
	enc, claim, err := keys(id, key, password)
	if err != nil {
		return Sealed{}, err
	}
	defer clear(enc)
	defer clear(claim)
	pt, err := json.Marshal(p)
	if err != nil {
		return Sealed{}, err
	}
	defer clear(pt)
	gcm, err := newGCM(enc)
	if err != nil {
		return Sealed{}, err
	}
	blob := gcm.Seal(append([]byte(nil), nonce...), nonce, pt, aad(id))
	clear(pt)
	linkAuth, err := hkdf.Key(sha256.New, key, []byte("mac-secrets/oneshot/v1/link-auth"), id, 32)
	defer clear(linkAuth)
	if err != nil {
		return Sealed{}, err
	}
	return Sealed{LinkAuthHash: sha256.Sum256(linkAuth), ID: id, Key: b64.EncodeToString(key), Password: password, ClaimHash: sha256.Sum256(claim), Blob: blob}, nil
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
	defer clear(key)
	enc, claim, err := keys(id, key, password)
	defer clear(enc)
	return claim, err
}

// Open decrypts a blob served for id.
func Open(id, fragment, password string, blob []byte) (Payload, error) {
	key, err := decodeKey(fragment)
	if err != nil {
		return Payload{}, err
	}
	defer clear(key)
	enc, claim, err := keys(id, key, password)
	defer clear(enc)
	defer clear(claim)
	if err != nil {
		return Payload{}, err
	}
	return openWith(id, enc, blob)
}

func openWith(id string, enc, blob []byte) (Payload, error) {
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
	if err := json.Unmarshal(pt, &p); err != nil || (p.V != 1 && p.V != 2) {
		p.Clear()
		return Payload{}, errors.New("share data has an unknown format")
	}
	if err := validatePayload(p); err != nil {
		p.Clear()
		return Payload{}, err
	}
	return p, nil
}

func decodeKey(fragment string) ([]byte, error) {
	if !ValidLinkKey(fragment) {
		return nil, errors.New("the link is incomplete: the part after # is missing or damaged")
	}
	key, err := b64.DecodeString(fragment)
	if err != nil {
		clear(key)
		return nil, errors.New("the link is incomplete: the part after # is missing or damaged")
	}
	return key, nil
}

// Keys contains independently scoped keys for a share. The caller must clear
// these buffers after use.
type Keys struct{ Encryption, Claim, LinkAuth []byte }

// DeriveKeys derives the password-dependent keys once and a password-independent link proof.
func DeriveKeys(id, fragment, password string) (Keys, error) {
	if !ValidID(id) {
		return Keys{}, ErrBadLink
	}
	key, err := decodeKey(fragment)
	if err != nil {
		return Keys{}, err
	}
	defer clear(key)
	enc, claim, err := keys(id, key, password)
	if err != nil {
		return Keys{}, err
	}
	auth, err := hkdf.Key(sha256.New, key, []byte("mac-secrets/oneshot/v1/link-auth"), id, 32)
	if err != nil {
		clear(enc)
		clear(claim)
		clear(auth)
		return Keys{}, err
	}
	return Keys{Encryption: enc, Claim: claim, LinkAuth: auth}, nil
}

// LinkAuthToken returns the canonical link proof without deriving password keys.
func LinkAuthToken(id, fragment string) (string, error) {
	if !ValidID(id) {
		return "", ErrBadLink
	}
	key, err := decodeKey(fragment)
	if err != nil {
		return "", err
	}
	defer clear(key)
	auth, err := hkdf.Key(sha256.New, key, []byte("mac-secrets/oneshot/v1/link-auth"), id, 32)
	defer clear(auth)
	if err != nil {
		return "", err
	}
	return b64.EncodeToString(auth), nil
}

func validEncoded(s string, n int) bool {
	if len(s) != b64.EncodedLen(n) {
		return false
	}
	v, err := b64.Strict().DecodeString(s)
	defer clear(v)
	return err == nil && len(v) == n && b64.EncodeToString(v) == s
}

// ValidID checks for a canonical 16-byte raw base64url ID.
func ValidID(s string) bool { return validEncoded(s, idBytes) }

// ValidLinkKey checks for a canonical 32-byte raw base64url link key.
func ValidLinkKey(s string) bool { return validEncoded(s, keyBytes) }

// ValidToken checks for a canonical 32-byte raw base64url proof or lease.
func ValidToken(s string) bool { return validEncoded(s, keyBytes) }
func validatePayload(p Payload) error {
	switch p.V {
	case 1:
		if p.Name == "" || len(p.Secrets) != 0 {
			return errors.New("single-secret share must have a name and no bundle")
		}
	case 2:
		if len(p.Secrets) == 0 || p.Name != "" || len(p.Value) != 0 {
			return errors.New("bundle must contain secrets and no single-secret value")
		}
	default:
		return errors.New("share data has an unknown format")
	}
	items := p.Items()
	if len(items) == 0 || len(items) > MaxBundleSecrets {
		return errors.New("share must contain between 1 and 500 secrets")
	}
	seen := make(map[string]bool, len(items))
	total := 0
	for _, item := range items {
		if item.Name == "" {
			return errors.New("secret name must not be empty")
		}
		if seen[item.Name] {
			return errors.New("share contains duplicate secret names")
		}
		seen[item.Name] = true
		if len(item.Value) > MaxSecretSize {
			return errors.New("secret exceeds 1 MiB")
		}
		total += len(item.Value)
		if total > MaxPayloadSize {
			return errors.New("combined secret values exceed 4 MiB")
		}
	}
	return validatePayloadText(p)
}

// TruncateTitle bounds generated titles without splitting UTF-8 characters.
func TruncateTitle(s string) string {
	runes := []rune(s)
	if len(runes) > MaxTitleRunes {
		return string(runes[:MaxTitleRunes-1]) + "…"
	}
	return s
}

func validatePayloadText(p Payload) error {
	for _, item := range p.Items() {
		for _, r := range item.Name {
			if r < 0x20 || r == 0x7f {
				return errors.New("secret name contains control characters")
			}
		}
	}
	if !utf8.ValidString(p.Note) || utf8.RuneCountInString(p.Note) > MaxNoteRunes {
		return errors.New("note exceeds 500 characters or is invalid UTF-8")
	}
	if !utf8.ValidString(p.Title) || utf8.RuneCountInString(p.Title) > MaxTitleRunes {
		return errors.New("title exceeds 200 characters or is invalid UTF-8")
	}
	return nil
}
