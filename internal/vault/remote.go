package vault

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/crypto"
	"github.com/brianineza/mac-secrets/internal/store"
)

// Enrollment links are short-lived and single-use.
const (
	PasskeyInviteValid = 10 * time.Minute
	DeviceInviteValid  = 15 * time.Minute
	DefaultDeviceTTL   = 90 * 24 * time.Hour
	MaxDeviceTTL       = 365 * 24 * time.Hour
)

// RemoteAuth derives the remote-access HMAC subkey. It reads the Keychain
// (no sheet) and never returns the encryption key.
func (v *Vault) RemoteAuth() (store.RemoteAuth, error) {
	id, err := v.KeyID()
	if err != nil {
		return store.RemoteAuth{}, err
	}
	if id == "" {
		return store.RemoteAuth{}, nil
	}
	key, err := v.masterKey(false)
	if err != nil {
		return store.RemoteAuth{}, err
	}
	sub, err := crypto.RemoteKey(key)
	return store.RemoteAuth{KeyID: id, Key: sub}, err
}

// WithAuth returns a vault that shares the store and Keychain but uses a
// different authenticator (auth.Proven for a verified passkey, auth.Refuse
// for devices).
func (v *Vault) WithAuth(a auth.Authenticator) *Vault {
	c := *v
	c.Auth = a
	return &c
}

// SetRemoteAccess allows or stops reads of env through the public listener.
// Allowing always authenticates; stopping never does.
func (v *Vault) SetRemoteAccess(env store.Env, enabled bool) error {
	e, err := v.currentEnv(env)
	if err != nil {
		return err
	}
	if !enabled {
		a, _ := v.RemoteAuth()
		return v.Store.SetRemoteAccess(e, a, false)
	}
	if err := v.Auth.Authenticate(fmt.Sprintf("allow remote access to %s", e.Path())); err != nil {
		return err
	}
	if _, err := v.masterKey(true); err != nil {
		return err
	}
	a, err := v.RemoteAuth()
	if err != nil {
		return err
	}
	return v.Store.SetRemoteAccess(e, a, true)
}

// RemoteEnabled never prompts.
func (v *Vault) RemoteEnabled(env store.Env) (bool, error) {
	a, err := v.RemoteAuth()
	if err != nil {
		return false, err
	}
	return v.Store.RemoteEnabled(env, a)
}

// RemoteEnvs lists environments that currently allow remote access.
func (v *Vault) RemoteEnvs() ([]store.Env, error) {
	a, err := v.RemoteAuth()
	if err != nil {
		return nil, err
	}
	all, err := v.Store.ListEnvs("")
	if err != nil {
		return nil, err
	}
	var out []store.Env
	for _, e := range all {
		ok, err := v.Store.RemoteEnabled(e, a)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, e)
		}
	}
	return out, nil
}

// TokenHash is how enrollment tokens are stored and looked up.
func TokenHash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func validLabel(name string) error {
	if name == "" || len(name) > 64 {
		return errors.New("name must be 1 to 64 characters")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return errors.New("name must not contain control characters")
		}
	}
	return nil
}

// InvitePasskey authenticates, then returns a one-time token for adding a
// passkey through the public listener.
func (v *Vault) InvitePasskey(name string) (string, store.Enrollment, error) {
	if err := validLabel(name); err != nil {
		return "", store.Enrollment{}, err
	}
	if err := v.Auth.Authenticate(fmt.Sprintf("add a passkey named %q for remote access", name)); err != nil {
		return "", store.Enrollment{}, err
	}
	return v.invite(store.EnrollPasskey, name, nil, 0, PasskeyInviteValid)
}

// InviteDevice authenticates, then returns a one-time token a device (for
// example a VPS) redeems with its public key. The device may read only
// scopes, and only while each one allows remote access and is unlocked.
func (v *Vault) InviteDevice(name string, scopes []store.Env, ttl time.Duration) (string, store.Enrollment, error) {
	if err := validLabel(name); err != nil {
		return "", store.Enrollment{}, err
	}
	if len(scopes) == 0 {
		return "", store.Enrollment{}, errors.New("choose at least one environment for the device")
	}
	if ttl < time.Hour || ttl > MaxDeviceTTL {
		return "", store.Enrollment{}, errors.New("device lifetime must be between 1h and 365 days")
	}
	refs := make([]store.EnvRef, len(scopes))
	paths := ""
	for i, s := range scopes {
		e, err := v.currentEnv(s)
		if err != nil {
			return "", store.Enrollment{}, err
		}
		refs[i] = store.RefOf(e)
		if i > 0 {
			paths += ", "
		}
		paths += e.Path()
	}
	if err := v.Auth.Authenticate(fmt.Sprintf("let device %q read %s", name, paths)); err != nil {
		return "", store.Enrollment{}, err
	}
	return v.invite(store.EnrollDevice, name, refs, int(ttl/time.Second), DeviceInviteValid)
}

func (v *Vault) invite(kind, name string, scopes []store.EnvRef, ttl int, valid time.Duration) (string, store.Enrollment, error) {
	if _, err := v.masterKey(true); err != nil {
		return "", store.Enrollment{}, err
	}
	a, err := v.RemoteAuth()
	if err != nil {
		return "", store.Enrollment{}, err
	}
	token, err := newToken()
	if err != nil {
		return "", store.Enrollment{}, err
	}
	e, err := v.Store.CreateEnrollment(a, kind, name, scopes, ttl, TokenHash(token), valid)
	return token, e, err
}
