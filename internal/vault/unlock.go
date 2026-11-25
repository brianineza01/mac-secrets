package vault

import (
	"fmt"
	"time"

	"github.com/brianineza/mac-secrets/internal/crypto"
	"github.com/brianineza/mac-secrets/internal/store"
)

func (v *Vault) unlockAuth(create bool) (store.UnlockAuth, error) {
	id, err := v.KeyID()
	if err != nil {
		return store.UnlockAuth{}, err
	}
	if id == "" && !create {
		return store.UnlockAuth{}, nil
	}
	key, err := v.masterKey(create)
	if err != nil {
		return store.UnlockAuth{}, err
	}
	return v.unlockAuthForKey(key)
}

func (v *Vault) unlockAuthForKey(key []byte) (store.UnlockAuth, error) {
	id, err := v.KeyID()
	if err != nil {
		return store.UnlockAuth{}, err
	}
	subkey, err := crypto.UnlockKey(key)
	return store.UnlockAuth{KeyID: id, Key: subkey}, err
}

// currentEnv rejects stale selections and always uses the current policy.
func (v *Vault) currentEnv(env store.Env) (store.Env, error) {
	e, err := v.Store.GetEnv(env.Project, env.Name)
	if err != nil {
		return e, err
	}
	if e.ID != env.ID || e.ProjectID != env.ProjectID || !e.CreatedAt.Equal(env.CreatedAt) {
		return e, store.ErrNotFound
	}
	return e, nil
}

func (v *Vault) UnlockedUntil(env store.Env) (*time.Time, error) {
	e, err := v.currentEnv(env)
	if err != nil || e.UnlockTTLSeconds == 0 {
		return nil, err
	}
	a, err := v.unlockAuth(false)
	if err != nil {
		return nil, err
	}
	return v.Store.UnlockedUntil(e, a)
}

// SetUnlockPolicy always authenticates, including when the value is unchanged.
func (v *Vault) SetUnlockPolicy(env store.Env, raw string) (store.Env, error) {
	seconds, err := store.ParseUnlockPolicy(raw)
	if err != nil {
		return store.Env{}, err
	}
	e, err := v.currentEnv(env)
	if err != nil {
		return e, err
	}
	if err := v.Auth.Authenticate(fmt.Sprintf("change unlock policy of %s to %s", e.Path(), store.FormatUnlockPolicy(seconds))); err != nil {
		return e, err
	}
	if err := v.Store.SetUnlockPolicy(e, seconds); err != nil {
		return e, err
	}
	return v.Store.GetEnv(e.Project, e.Name)
}

// Unlock explicitly replaces the grant, even if the environment is unlocked.
func (v *Vault) Unlock(env store.Env, raw string) (time.Time, error) {
	return v.UnlockFor(env, raw, "manual")
}

// UnlockFor is Unlock with the requester recorded in the grant and audit log
// (e.g. "remote passkey iphone").
func (v *Vault) UnlockFor(env store.Env, raw, purpose string) (time.Time, error) {
	e, err := v.currentEnv(env)
	if err != nil {
		return time.Time{}, err
	}
	if e.UnlockTTLSeconds == 0 {
		return time.Time{}, fmt.Errorf("%s asks for Touch ID on every read; change it with: mac-secrets env policy --unlock timed", e.Path())
	}
	seconds := e.UnlockTTLSeconds
	if raw != "" {
		seconds, err = store.ParseUnlockPolicy(raw)
		if err != nil {
			return time.Time{}, err
		}
	}
	if seconds < 60 || seconds > e.UnlockTTLSeconds {
		return time.Time{}, fmt.Errorf("unlock duration must be between 1m and the policy (%s)", store.FormatUnlockPolicy(e.UnlockTTLSeconds))
	}
	if err := v.Auth.Authenticate(unlockReason(e, seconds)); err != nil {
		return time.Time{}, err
	}
	a, err := v.unlockAuth(true)
	if err != nil {
		return time.Time{}, err
	}
	return v.Store.GrantUnlock(e, a, seconds, purpose)
}

func unlockReason(e store.Env, seconds int) string {
	return fmt.Sprintf("unlock %s for %s (reads only)", e.Path(), store.FormatUnlockPolicy(seconds))
}

// Lock needs no authentication and can revoke grants even if the Keychain is
// unavailable. In that case there is no verifiable active grant to report.
func (v *Vault) Lock(env *store.Env) ([]string, error) {
	a, _ := v.unlockAuth(false)
	return v.Store.Lock(env, a)
}
