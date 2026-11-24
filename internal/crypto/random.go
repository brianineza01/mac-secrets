package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"sort"
	"strings"
)

// Charsets usable with Random.
var charsets = map[string]string{
	"alnum":   "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
	"ascii":   "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,-./:;<=>?@[]^_{|}~",
	"numeric": "0123456789",
}

// Charsets lists the names accepted by Random, including the byte encodings
// "hex" and "base64".
func Charsets() []string {
	names := []string{"hex", "base64"}
	for k := range charsets {
		names = append(names, k)
	}
	sort.Strings(names[2:])
	return names
}

// Random generates a random secret.
//
// For "hex" and "base64", length is the number of random bytes, matching
// `openssl rand -hex N` / `openssl rand -base64 N`. For the other charsets it
// is the number of characters.
func Random(charset string, length int) (string, error) {
	if length <= 0 || length > 4096 {
		return "", fmt.Errorf("length must be between 1 and 4096, got %d", length)
	}
	switch charset {
	case "hex", "base64":
		buf := make([]byte, length)
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		if charset == "hex" {
			return hex.EncodeToString(buf), nil
		}
		return base64.StdEncoding.EncodeToString(buf), nil
	}
	alphabet, ok := charsets[charset]
	if !ok {
		return "", fmt.Errorf("unknown charset %q (choose from %s)", charset, strings.Join(Charsets(), ", "))
	}
	max := big.NewInt(int64(len(alphabet)))
	var b strings.Builder
	b.Grow(length)
	for range length {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b.WriteByte(alphabet[n.Int64()])
	}
	return b.String(), nil
}
