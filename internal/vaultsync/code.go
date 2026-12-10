package vaultsync

import (
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"strings"
	"unicode"

	"github.com/brianineza/mac-secrets/internal/crypto"
	"github.com/brianineza/mac-secrets/internal/vault"
)

// Connection is everything a Mac needs to join a synced vault except the
// master key: where the bucket is, how to sign in to it, and the key that
// opens the records in it.
type Connection struct {
	VaultID         string // 32 hex characters
	SyncKey         []byte // 32 bytes
	Endpoint        string
	Bucket          string
	AccessKeyID     string
	SecretAccessKey string
}

const (
	connPrefix = "mssync1-"
	keyPrefix  = "msk1-"
	codeFormat = 1
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// group splits s into dash-separated groups of four for reading aloud or
// comparing by eye.
func group(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(s[i:min(i+4, len(s))])
	}
	return b.String()
}

func encodeCode(prefix string, body []byte) string {
	sum := crc32.ChecksumIEEE(body)
	body = binary.BigEndian.AppendUint32(body, sum)
	return prefix + group(b32.EncodeToString(body))
}

func decodeCode(prefix, s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return nil, fmt.Errorf("not a %s code", strings.TrimSuffix(prefix, "-"))
	}
	rest := s[len(prefix):]
	body, err := b32.DecodeString(strings.ToUpper(strings.ReplaceAll(rest, "-", "")))
	if err != nil || len(body) < 5 {
		return nil, errors.New("the code is damaged or incomplete; copy it again")
	}
	payload, sum := body[:len(body)-4], binary.BigEndian.Uint32(body[len(body)-4:])
	if crc32.ChecksumIEEE(payload) != sum {
		return nil, errors.New("the code is damaged or incomplete; copy it again")
	}
	if payload[0] != codeFormat {
		return nil, fmt.Errorf("code format %d needs a newer mac-secrets", payload[0])
	}
	return payload[1:], nil
}

func appendString(b []byte, s string) []byte {
	b = binary.AppendUvarint(b, uint64(len(s)))
	return append(b, s...)
}

func readString(b []byte) (string, []byte, error) {
	n, k := binary.Uvarint(b)
	if k <= 0 || uint64(len(b)-k) < n {
		return "", nil, errors.New("the code is damaged or incomplete; copy it again")
	}
	return string(b[k : k+int(n)]), b[k+int(n):], nil
}

// Code renders the connection as a "mssync1-" code.
func (c Connection) Code() string {
	id, _ := hex.DecodeString(c.VaultID)
	b := []byte{codeFormat}
	b = append(b, id...)
	b = append(b, c.SyncKey...)
	for _, s := range []string{c.Endpoint, c.Bucket, c.AccessKeyID, c.SecretAccessKey} {
		b = appendString(b, s)
	}
	return encodeCode(connPrefix, b)
}

// ParseCode reads a connection code, ignoring spaces and line breaks.
func ParseCode(s string) (Connection, error) {
	b, err := decodeCode(connPrefix, s)
	if err != nil {
		return Connection{}, fmt.Errorf("connection code: %w", err)
	}
	if len(b) < 16+crypto.KeySize {
		return Connection{}, errors.New("connection code: the code is damaged or incomplete; copy it again")
	}
	c := Connection{VaultID: hex.EncodeToString(b[:16]), SyncKey: append([]byte(nil), b[16:16+crypto.KeySize]...)}
	b = b[16+crypto.KeySize:]
	for _, dst := range []*string{&c.Endpoint, &c.Bucket, &c.AccessKeyID, &c.SecretAccessKey} {
		if *dst, b, err = readString(b); err != nil {
			return Connection{}, fmt.Errorf("connection code: %w", err)
		}
	}
	return c, nil
}

// MasterKeyCode renders a master key as a "msk1-" code. The check value is
// not included: the receiving Mac verifies the key against the vault.
func MasterKeyCode(mk vault.MasterKey) string {
	b := appendString([]byte{codeFormat}, mk.ID)
	return encodeCode(keyPrefix, append(b, mk.Key...))
}

// ParseMasterKeyCode reads a master key code.
func ParseMasterKeyCode(s string) (vault.MasterKey, error) {
	b, err := decodeCode(keyPrefix, s)
	if err != nil {
		return vault.MasterKey{}, fmt.Errorf("master key: %w", err)
	}
	id, rest, err := readString(b)
	if err != nil || len(rest) != crypto.KeySize || id == "" {
		return vault.MasterKey{}, errors.New("master key: the code is damaged or incomplete; copy it again")
	}
	return vault.MasterKey{ID: id, Key: append([]byte(nil), rest...)}, nil
}
