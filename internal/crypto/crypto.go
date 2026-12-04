// Package crypto seals secret values with AES-256-GCM and derives the
// plaintext hints shown by `list`.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"runtime"
	"unicode/utf8"
)

// KeySize is the master key length in bytes (AES-256).
const KeySize = 32

// version prefixes every ciphertext so the format can evolve.
const version byte = 1

// ErrDecrypt is returned when a ciphertext fails authentication: the key is
// wrong, the data was tampered with, or it was moved to another secret.
var ErrDecrypt = errors.New("decryption failed: wrong key or corrupted data")

// NewKey returns a fresh random master key.
func NewKey() ([]byte, error) {
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	return key, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("master key must be %d bytes, got %d", KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Zero overwrites b with zeros. Use it on buffers this code owns and that held
// key material or plaintext once they are no longer needed. It cannot reach
// copies the runtime or the garbage collector may have made.
func Zero(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}

// Cipher is AES-256-GCM bound to one key. Building the AES key schedule and
// GCM tables is the expensive part of Seal and Open, so code that handles many
// values (import, reveal, rename) builds one Cipher and reuses it. It does not
// keep the key slice it was built from, so the caller may Zero that slice
// straight away. A Cipher is safe for concurrent use.
type Cipher struct{ gcm cipher.AEAD }

// NewCipher returns a Cipher for key, which must be KeySize bytes.
func NewCipher(key []byte) (*Cipher, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return &Cipher{gcm: gcm}, nil
}

// Seal encrypts plaintext and binds it to aad (additional authenticated data,
// e.g. which environment and key it belongs to). Every call draws a fresh
// random 96-bit nonce. Output: version|nonce|ciphertext.
func (c *Cipher) Seal(plaintext, aad []byte) ([]byte, error) {
	n := c.gcm.NonceSize()
	out := make([]byte, 1+n, 1+n+len(plaintext)+c.gcm.Overhead())
	out[0] = version
	if _, err := rand.Read(out[1:]); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	return c.gcm.Seal(out, out[1:], plaintext, aad), nil
}

// Open reverses Seal. The same aad must be supplied.
func (c *Cipher) Open(sealed, aad []byte) ([]byte, error) {
	n := c.gcm.NonceSize()
	if len(sealed) < 1+n+c.gcm.Overhead() || sealed[0] != version {
		return nil, ErrDecrypt
	}
	pt, err := c.gcm.Open(nil, sealed[1:1+n], sealed[1+n:], aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// Seal encrypts plaintext under key; see Cipher.Seal. Prefer a shared Cipher
// when sealing more than one value.
func Seal(key, plaintext, aad []byte) ([]byte, error) {
	c, err := NewCipher(key)
	if err != nil {
		return nil, err
	}
	return c.Seal(plaintext, aad)
}

// Open reverses Seal; see Cipher.Open.
func Open(key, sealed, aad []byte) ([]byte, error) {
	c, err := NewCipher(key)
	if err != nil {
		return nil, err
	}
	return c.Open(sealed, aad)
}

// HintLen is how many leading characters of a secret are kept in plaintext.
const HintLen = 3

// MinHintSource is the shortest value (in characters) that gets a hint. Short
// values would leak too large a fraction of themselves, so they get none.
const MinHintSource = 8

// Hint returns the first HintLen characters (runes) of value, or "" when the
// value is shorter than MinHintSource characters or is not valid UTF-8.
func Hint(value []byte) string {
	if !utf8.Valid(value) || utf8.RuneCount(value) < MinHintSource {
		return ""
	}
	n, i := 0, 0
	for i < len(value) && n < HintLen {
		_, size := utf8.DecodeRune(value[i:])
		i += size
		n++
	}
	return string(value[:i])
}
