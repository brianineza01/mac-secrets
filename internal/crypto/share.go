package crypto

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// Share links. A share has a public id (in the URL path), a link secret (in
// the URL fragment, which browsers never send) and a password sent over a
// second channel. The recipient's browser combines the two into the share
// key; the server only ever stores that key, sealed with the master key.
//
//	pw    = PBKDF2-SHA256(NormalizeSharePassword(password),
//	                      salt = "mac-secrets:share-password:v1|" + id, SharePasswordIterations)
//	key   = HKDF-SHA256(ikm = linkSecret || pw, salt = "mac-secrets:share:v1",
//	                    info = "mac-secrets:share-key:v1|" + id)
//	proof = HMAC-SHA256(HKDF-SHA256(key, salt = "mac-secrets:share:v1",
//	                                info = "mac-secrets:share-proof:v1|" + id),
//	                    recipientPub)
//	code  = SHA-256("mac-secrets:share-code:v1|" + id + "|" || recipientPub)[0:4]
//	        as a big-endian uint32 mod 1e6, shown as "123 456"
//
// key is also the envelope psk, so delivering needs the link secret, the
// password and the recipient's private key. The proof binds the request to
// the recipient's public key: a tunnel without the link secret and password
// can neither forge a request nor swap in its own key. Both sides are in
// ui/src/public/share/shareCrypto.ts; the vectors in testdata/share_*.json
// are checked by `go test ./internal/crypto` and `npm run test:share`.

const (
	// SharePasswordIterations slows offline guessing for anyone who holds
	// the link secret and a recorded proof.
	SharePasswordIterations = 210_000
	shareSecretBytes        = 16
	shareSalt               = "mac-secrets:share:v1"
	// sharePasswordAlphabet has no 0/O, 1/I/L, so it reads aloud well.
	sharePasswordAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
	sharePasswordGroups   = 3
	sharePasswordGroupLen = 4
)

// NewShareSecret returns a random link secret, base64url without padding.
func NewShareSecret() (string, error) { return randomURLToken(shareSecretBytes) }

// RandomToken returns n random bytes as base64url without padding, for ids.
func RandomToken(n int) (string, error) { return randomURLToken(n) }

func randomURLToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// NewSharePassword returns a password like "7KQM-4X29-PRT3" (about 59 bits).
func NewSharePassword() (string, error) {
	max := big.NewInt(int64(len(sharePasswordAlphabet)))
	var b strings.Builder
	for i := range sharePasswordGroups * sharePasswordGroupLen {
		if i > 0 && i%sharePasswordGroupLen == 0 {
			b.WriteByte('-')
		}
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b.WriteByte(sharePasswordAlphabet[n.Int64()])
	}
	return b.String(), nil
}

// NormalizeSharePassword makes typing forgiving: case, spaces and dashes are
// ignored. Other characters are kept as typed.
func NormalizeSharePassword(p string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(p) {
		if r == '-' || r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// ShareKey derives the share key from the link secret (base64url) and the
// password.
func ShareKey(shareID, linkSecret, password string) ([]byte, error) {
	secret, err := base64.RawURLEncoding.DecodeString(linkSecret)
	if err != nil || len(secret) != shareSecretBytes {
		return nil, errors.New("invalid link secret")
	}
	pw := NormalizeSharePassword(password)
	if pw == "" {
		return nil, errors.New("password must not be empty")
	}
	stretched, err := pbkdf2.Key(sha256.New, pw, []byte("mac-secrets:share-password:v1|"+shareID), SharePasswordIterations, KeySize)
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, append(secret, stretched...), []byte(shareSalt), "mac-secrets:share-key:v1|"+shareID, KeySize)
}

// ShareProof authenticates a request for recipientPub with the share key.
func ShareProof(shareKey []byte, shareID string, recipientPub []byte) ([]byte, error) {
	if len(shareKey) != KeySize {
		return nil, fmt.Errorf("share key must be %d bytes", KeySize)
	}
	k, err := hkdf.Key(sha256.New, shareKey, []byte(shareSalt), "mac-secrets:share-proof:v1|"+shareID, KeySize)
	if err != nil {
		return nil, err
	}
	h := hmac.New(sha256.New, k)
	h.Write(recipientPub)
	return h.Sum(nil), nil
}

// VerifyShareProof compares in constant time.
func VerifyShareProof(shareKey []byte, shareID string, recipientPub, proof []byte) bool {
	want, err := ShareProof(shareKey, shareID, recipientPub)
	return err == nil && hmac.Equal(want, proof)
}

// ShareCode is the 6-digit code both the recipient and the owner see, so the
// owner can tell which request belongs to the person they sent the link to.
func ShareCode(shareID string, recipientPub []byte) string {
	h := sha256.New()
	h.Write([]byte("mac-secrets:share-code:v1|" + shareID + "|"))
	h.Write(recipientPub)
	n := binary.BigEndian.Uint32(h.Sum(nil)[:4]) % 1_000_000
	return fmt.Sprintf("%03d %03d", n/1000, n%1000)
}

// ShareInfo is the envelope info for one delivery.
func ShareInfo(shareID, requestID string) []byte {
	return []byte("mac-secrets:share:v1|" + shareID + "|" + requestID)
}
