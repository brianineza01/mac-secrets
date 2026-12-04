package vault

import (
	"errors"
	"fmt"
	"strings"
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
	defer crypto.Zero(key)
	// Read the key id again: masterKey(true) may just have created the key, and
	// with it the id.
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
	defer crypto.Zero(a.Key)
	return v.Store.UnlockedUntil(e, a)
}

// UnlockStatus is one environment's live row and when its unlock ends (nil when
// locked, or when the environment asks for Touch ID on every read).
type UnlockStatus = store.UnlockState

// UnlockStatuses is UnlockedUntil for many environments at once, keyed by
// environment id. The master key is read from the Keychain, and the unlock
// subkey derived from it, once for the whole batch (and not at all when no
// environment has a timed policy); the live environments and their active
// grants are each one SQL query, not one per environment. Every grant is still
// MAC-verified against the current policy. A stale handle fails the call with
// store.ErrNotFound, like UnlockedUntil does.
func (v *Vault) UnlockStatuses(envs []store.Env) (map[int64]UnlockStatus, error) {
	var a store.UnlockAuth
	defer func() { crypto.Zero(a.Key) }()
	return v.Store.UnlockStates(envs, func() (store.UnlockAuth, error) {
		var err error
		a, err = v.unlockAuth(false)
		return a, err
	})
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
	until, err := v.UnlockMany([]store.Env{env}, raw)
	if err != nil {
		return time.Time{}, err
	}
	return until[0].Until, nil
}

// Unlocked is one environment's grant from UnlockMany.
type Unlocked struct {
	Env   store.Env
	Until time.Time
}

// UnlockMany unlocks several environments, in the order given (repeats
// dropped), after one owner prompt. Every environment is checked before the
// prompt; raw (when set) must fit each environment's policy.
func (v *Vault) UnlockMany(envs []store.Env, raw string) ([]Unlocked, error) {
	if len(envs) == 0 {
		return nil, errors.New("no environment selected")
	}
	type grant struct {
		env     store.Env
		seconds int
	}
	var grants []grant
	seen := map[int64]bool{}
	for _, env := range envs {
		e, err := v.currentEnv(env)
		if err != nil {
			return nil, err
		}
		if seen[e.ID] {
			continue
		}
		seen[e.ID] = true
		if e.UnlockTTLSeconds == 0 {
			return nil, fmt.Errorf("%s asks for Touch ID on every read; change it with: mac-secrets env policy --unlock timed", e.Path())
		}
		seconds := e.UnlockTTLSeconds
		if raw != "" {
			seconds, err = store.ParseUnlockPolicy(raw)
			if err != nil {
				return nil, err
			}
		}
		if seconds < 60 || seconds > e.UnlockTTLSeconds {
			return nil, fmt.Errorf("unlock duration must be between 1m and the policy (%s)", store.FormatUnlockPolicy(e.UnlockTTLSeconds))
		}
		grants = append(grants, grant{e, seconds})
	}
	reason := unlockReason(grants[0].env, grants[0].seconds)
	if len(grants) > 1 {
		parts := make([]string, len(grants))
		for i, g := range grants {
			parts[i] = g.env.Path() + " for " + store.FormatUnlockPolicy(g.seconds)
		}
		reason = "unlock " + strings.Join(parts, ", ") + " (reads only)"
	}
	if err := v.Auth.Authenticate(reason); err != nil {
		return nil, err
	}
	a, err := v.unlockAuth(true)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(a.Key)
	out := make([]Unlocked, len(grants))
	for i, g := range grants {
		until, err := v.Store.GrantUnlock(g.env, a, g.seconds, "manual")
		if err != nil {
			return nil, err
		}
		out[i] = Unlocked{g.env, until}
	}
	return out, nil
}

func unlockReason(e store.Env, seconds int) string {
	return fmt.Sprintf("unlock %s for %s (reads only)", e.Path(), store.FormatUnlockPolicy(seconds))
}

// Lock needs no authentication and can revoke grants even if the Keychain is
// unavailable. In that case there is no verifiable active grant to report.
func (v *Vault) Lock(env *store.Env) ([]string, error) {
	a, _ := v.unlockAuth(false)
	defer crypto.Zero(a.Key)
	return v.Store.Lock(env, a)
}
