package crypto

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
)

// UnlockKey separates grant authentication from encryption of secret values.
func UnlockKey(master []byte) ([]byte, error) {
	if len(master) != KeySize {
		return nil, fmt.Errorf("master key must be %d bytes", KeySize)
	}
	return hkdf.Key(sha256.New, master, nil, "mac-secrets:unlock-grant:v1", sha256.Size)
}

// UnlockMAC authenticates an ordered list of fields. A JSON string array is
// unambiguous even when fields contain delimiters; integer fields use decimal.
func UnlockMAC(key []byte, fields ...string) []byte {
	encoded, _ := json.Marshal(fields) // strings always have a JSON encoding
	h := hmac.New(sha256.New, key)
	h.Write(encoded)
	return h.Sum(nil)
}

// RemoteKey authenticates remote-access rows (passkeys, devices, enrollment
// links, remote-enabled environments). Separate from UnlockKey so a MAC from
// one table can never be replayed as another.
func RemoteKey(master []byte) ([]byte, error) {
	if len(master) != KeySize {
		return nil, fmt.Errorf("master key must be %d bytes", KeySize)
	}
	return hkdf.Key(sha256.New, master, nil, "mac-secrets:remote-access:v1", sha256.Size)
}
