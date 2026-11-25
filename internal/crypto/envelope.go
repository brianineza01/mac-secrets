package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
)

// Envelopes deliver plaintext to a recipient's P-256 key so that anything
// between the vault and the recipient (a tunnel, a proxy) only sees
// ciphertext. The construction is ECIES-style and implementable with
// WebCrypto alone:
//
//	shared = ECDH(ephemeral, recipient)            32-byte x coordinate
//	key    = HKDF-SHA256(ikm  = shared || psk,
//	                     salt = epk || recipientPub, // uncompressed points
//	                     info = info)              32 bytes
//	ct     = AES-256-GCM(key, nonce, plaintext, aad = info)
//
// psk is optional extra key material both sides already hold (for share
// links: a key derived from the link secret and password); info binds the
// envelope to its purpose and context and must match exactly on both sides.

// EnvelopeVersion is the only envelope format.
const EnvelopeVersion = 1

// Envelope is the wire form. Byte fields encode as standard base64 in JSON.
type Envelope struct {
	V     int    `json:"v"`
	EPK   []byte `json:"epk"`   // ephemeral public key, uncompressed P-256 point
	Nonce []byte `json:"nonce"` // 12 bytes
	CT    []byte `json:"ct"`    // ciphertext and GCM tag
}

// ParseP256PublicKey accepts an uncompressed point (65 bytes, 0x04 prefix),
// the format WebCrypto exports as "raw".
func ParseP256PublicKey(raw []byte) (*ecdh.PublicKey, error) {
	if len(raw) != 65 || raw[0] != 4 {
		return nil, errors.New("public key must be an uncompressed P-256 point")
	}
	return ecdh.P256().NewPublicKey(raw)
}

func envelopeKey(shared, psk, epk, recipient, info []byte) ([]byte, error) {
	ikm := make([]byte, 0, len(shared)+len(psk))
	ikm = append(append(ikm, shared...), psk...)
	salt := make([]byte, 0, len(epk)+len(recipient))
	salt = append(append(salt, epk...), recipient...)
	return hkdf.Key(sha256.New, ikm, salt, string(info), KeySize)
}

// SealTo encrypts plaintext for recipient. info must be non-empty.
func SealTo(recipient *ecdh.PublicKey, plaintext, info, psk []byte) (Envelope, error) {
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return Envelope{}, err
	}
	return sealWith(eph, rand.Reader, recipient, plaintext, info, psk)
}

func sealWith(eph *ecdh.PrivateKey, nonces io.Reader, recipient *ecdh.PublicKey, plaintext, info, psk []byte) (Envelope, error) {
	if len(info) == 0 {
		return Envelope{}, errors.New("envelope info must not be empty")
	}
	if recipient.Curve() != ecdh.P256() {
		return Envelope{}, errors.New("recipient must be a P-256 key")
	}
	shared, err := eph.ECDH(recipient)
	if err != nil {
		return Envelope{}, err
	}
	epk := eph.PublicKey().Bytes()
	key, err := envelopeKey(shared, psk, epk, recipient.Bytes(), info)
	if err != nil {
		return Envelope{}, err
	}
	gcm, err := newGCMKey(key)
	if err != nil {
		return Envelope{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(nonces, nonce); err != nil {
		return Envelope{}, fmt.Errorf("generate nonce: %w", err)
	}
	return Envelope{V: EnvelopeVersion, EPK: epk, Nonce: nonce, CT: gcm.Seal(nil, nonce, plaintext, info)}, nil
}

// OpenEnvelope reverses SealTo with the recipient's private key.
func OpenEnvelope(priv *ecdh.PrivateKey, e Envelope, info, psk []byte) ([]byte, error) {
	if e.V != EnvelopeVersion || len(info) == 0 {
		return nil, ErrDecrypt
	}
	epk, err := ParseP256PublicKey(e.EPK)
	if err != nil || priv.Curve() != ecdh.P256() {
		return nil, ErrDecrypt
	}
	shared, err := priv.ECDH(epk)
	if err != nil {
		return nil, ErrDecrypt
	}
	key, err := envelopeKey(shared, psk, e.EPK, priv.PublicKey().Bytes(), info)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCMKey(key)
	if err != nil {
		return nil, err
	}
	if len(e.Nonce) != gcm.NonceSize() {
		return nil, ErrDecrypt
	}
	pt, err := gcm.Open(nil, e.Nonce, e.CT, info)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

func newGCMKey(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
