// Package crypto seals secret values with AES-256-GCM and derives the
// plaintext hints shown by `list`.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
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

// Seal encrypts plaintext and binds it to aad (additional authenticated data,
// e.g. which environment and key it belongs to). Output: version|nonce|ciphertext.
func Seal(key, plaintext, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 1+gcm.NonceSize(), 1+gcm.NonceSize()+len(plaintext)+gcm.Overhead())
	out[0] = version
	if _, err := rand.Read(out[1:]); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	return gcm.Seal(out, out[1:], plaintext, aad), nil
}

// Open reverses Seal. The same aad must be supplied.
func Open(key, sealed, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < 1+gcm.NonceSize()+gcm.Overhead() || sealed[0] != version {
		return nil, ErrDecrypt
	}
	nonce := sealed[1 : 1+gcm.NonceSize()]
	pt, err := gcm.Open(nil, nonce, sealed[1+gcm.NonceSize():], aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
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
