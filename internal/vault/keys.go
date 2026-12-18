package vault

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/brianineza/mac-secrets/internal/crypto"
	"github.com/brianineza/mac-secrets/internal/keychain"
	"github.com/brianineza/mac-secrets/internal/store"
)

// MasterKey is a vault's value-encryption key with the id it is stored under
// in the Keychain and the check value recorded in the database.
type MasterKey struct {
	ID    string
	Key   []byte
	Check string // base64 sealed key check
}

// CheckMasterKey reports whether key opens check.
func CheckMasterKey(key []byte, check string) error {
	sealed, err := base64.StdEncoding.DecodeString(check)
	if err != nil {
		return errors.New("malformed master key check")
	}
	if pt, err := crypto.Open(key, sealed, keyCheckAAD); err != nil || string(pt) != keyCheckPlaintext {
		return errors.New("this master key does not belong to the vault")
	}
	return nil
}

// LoadMasterKey reads the master key from the Keychain without a prompt,
// creating it first when create is set and none exists.
func (v *Vault) LoadMasterKey(create bool) (MasterKey, error) {
	key, err := v.masterKey(create)
	if err != nil {
		return MasterKey{}, err
	}
	id, err := v.KeyID()
	if err != nil {
		return MasterKey{}, err
	}
	check, _, err := v.Store.GetMeta(store.MetaKeyCheck)
	return MasterKey{ID: id, Key: key, Check: check}, err
}

// ExportMasterKey shows the owner prompt and returns the master key, so it
// can be moved to another Mac by hand.
func (v *Vault) ExportMasterKey() (MasterKey, error) {
	id, err := v.KeyID()
	if err != nil {
		return MasterKey{}, err
	}
	if id == "" {
		return MasterKey{}, errors.New("this vault has no master key yet: add a secret first")
	}
	release, err := v.authenticate("", "", "export the master key of this vault")
	if err != nil {
		return MasterKey{}, err
	}
	defer release()
	return v.LoadMasterKey(false)
}

// UpgradeCiphertexts reseals values still bound to local row ids (see
// aadV1) so every Mac can open them. It returns how many it changed.
func (v *Vault) UpgradeCiphertexts() (int, error) {
	rows, err := v.Store.ActiveSealed()
	if err != nil || len(rows) == 0 {
		return 0, err
	}
	key, err := v.masterKey(false)
	if err != nil {
		return 0, err
	}
	var old, repl []store.SealedSecret
	for _, r := range rows {
		if _, err := crypto.Open(key, r.Ciphertext, aad(r.Env, r.Name)); err == nil {
			continue
		}
		pt, err := crypto.Open(key, r.Ciphertext, aadV1(r.Env, r.Name))
		if err != nil {
			return 0, fmt.Errorf("secret %q in %s: %w", r.Name, r.Env.Path(), err)
		}
		ct, err := crypto.Seal(key, pt, aad(r.Env, r.Name))
		clear(pt)
		if err != nil {
			return 0, err
		}
		n := r
		n.Ciphertext = ct
		old, repl = append(old, r), append(repl, n)
	}
	if len(repl) == 0 {
		return 0, nil
	}
	return len(repl), v.Store.ReplaceCiphertexts(old, repl, nil)
}

// AdoptMasterKey makes mk this vault's master key. Values sealed with the
// current key are re-encrypted with mk in one transaction; the old Keychain
// item is deleted only after that commits. It returns how many values were
// re-encrypted.
func (v *Vault) AdoptMasterKey(mk MasterKey) (int, error) {
	if len(mk.Key) != crypto.KeySize || mk.ID == "" {
		return 0, errors.New("malformed master key")
	}
	if err := CheckMasterKey(mk.Key, mk.Check); err != nil {
		return 0, err
	}
	current, err := v.KeyID()
	if err != nil {
		return 0, err
	}
	encoded := []byte(base64.StdEncoding.EncodeToString(mk.Key))
	added, err := v.storeKey(mk.ID, encoded)
	if err != nil {
		return 0, err
	}
	if current == mk.ID {
		return 0, v.Store.SetMeta(store.MetaKeyCheck, mk.Check)
	}

	rows, err := v.Store.ActiveSealed()
	if err != nil {
		return 0, err
	}
	var repl []store.SealedSecret
	if len(rows) > 0 {
		oldKey, err := v.masterKey(false)
		if err != nil {
			v.dropKey(added, mk.ID)
			return 0, err
		}
		for _, r := range rows {
			pt, err := openValue(oldKey, r.Env, r.Name, r.Ciphertext)
			if err != nil {
				v.dropKey(added, mk.ID)
				return 0, fmt.Errorf("secret %q in %s: %w", r.Name, r.Env.Path(), err)
			}
			ct, err := crypto.Seal(mk.Key, pt, aad(r.Env, r.Name))
			clear(pt)
			if err != nil {
				v.dropKey(added, mk.ID)
				return 0, err
			}
			n := r
			n.Ciphertext = ct
			repl = append(repl, n)
		}
	}
	meta := map[string]string{store.MetaKeyID: mk.ID, store.MetaKeyCheck: mk.Check}
	if err := v.Store.ReplaceCiphertexts(rows, repl, meta); err != nil {
		v.dropKey(added, mk.ID)
		return 0, err
	}
	if current != "" {
		v.Keys.Delete(v.service(), current) // best effort: nothing uses it any more
	}
	return len(repl), nil
}

// storeKey adds an encoded key under id, or verifies the one already there.
func (v *Vault) storeKey(id string, encoded []byte) (added bool, err error) {
	err = v.Keys.Add(v.service(), id, "mac-secrets master key", encoded)
	if errors.Is(err, keychain.ErrExists) {
		have, gerr := v.Keys.Get(v.service(), id)
		if gerr != nil {
			return false, gerr
		}
		if !bytes.Equal(have, encoded) {
			return false, fmt.Errorf("the Keychain already holds a different key named %q", id)
		}
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store master key in Keychain: %w", err)
	}
	return true, nil
}

func (v *Vault) dropKey(added bool, id string) {
	if added {
		v.Keys.Delete(v.service(), id)
	}
}

// RestoreConflict makes a value kept from a sync conflict current again,
// after the owner prompt.
func (v *Vault) RestoreConflict(id int64) (store.Conflict, error) {
	c, err := v.Store.GetConflict(id)
	if err != nil {
		return c, err
	}
	if c.Removed {
		return c, fmt.Errorf("conflict %d records a removal; there is no value to restore", id)
	}
	env, err := v.Store.GetEnv(c.Project, c.Env)
	if err != nil {
		return c, err
	}
	key, err := v.masterKey(false)
	if err != nil {
		return c, err
	}
	pt, err := openValue(key, env, c.Secret, c.Ciphertext)
	if err != nil {
		return c, fmt.Errorf("conflict %d cannot be opened with this vault's master key: %w", id, err)
	}
	clear(pt)
	from := c.DeviceName
	if from == "" {
		from = c.Device
	}
	release, err := v.authenticate(env.Project, env.Name, fmt.Sprintf("replace secret %q in %s with the value from %s", c.Secret, env.Path(), from))
	if err != nil {
		return c, err
	}
	defer release()
	return c, v.Store.RestoreConflict(id, env)
}

// AdoptMasterKeyID points a vault with no secrets at another Mac's master
// key before the key itself arrives ("mac-secrets key import" adds it).
func (v *Vault) AdoptMasterKeyID(id, check string) error {
	n, err := v.Store.CountSecrets()
	if err != nil {
		return err
	}
	if n > 0 {
		return fmt.Errorf("this vault already has secrets sealed with its own master key (%d)", n)
	}
	current, err := v.KeyID()
	if err != nil {
		return err
	}
	if err := v.Store.SetMetas(map[string]string{store.MetaKeyID: id, store.MetaKeyCheck: check}); err != nil {
		return err
	}
	if current != "" && current != id {
		v.Keys.Delete(v.service(), current)
	}
	return nil
}

// ImportMasterKey stores the master key this vault already names (after a
// join without the key) in the Keychain.
func (v *Vault) ImportMasterKey(mk MasterKey) error {
	id, err := v.KeyID()
	if err != nil {
		return err
	}
	check, _, err := v.Store.GetMeta(store.MetaKeyCheck)
	if err != nil {
		return err
	}
	if id == "" {
		return errors.New(`this vault has no master key to import into: use "mac-secrets sync join" with the key instead`)
	}
	if mk.ID != id {
		return errors.New("that master key belongs to a different vault")
	}
	if err := CheckMasterKey(mk.Key, check); err != nil {
		return err
	}
	_, err = v.storeKey(id, []byte(base64.StdEncoding.EncodeToString(mk.Key)))
	return err
}

// Confirm shows the owner prompt for an action that reveals no secret value
// but should still need the owner, such as printing the sync code.
func (v *Vault) Confirm(reason string) error {
	release, err := v.authenticate("", "", reason)
	if err != nil {
		return err
	}
	release()
	return nil
}
