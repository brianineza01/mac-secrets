// Package vault combines the metadata store, encryption, the Keychain-held
// master key and owner authentication into the operations the CLI exposes.
package vault

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/crypto"
	"github.com/brianineza/mac-secrets/internal/keychain"
	"github.com/brianineza/mac-secrets/internal/store"
)

// DefaultService is the Keychain service name the master key is stored under.
const DefaultService = "mac-secrets"

const keyCheckPlaintext = "mac-secrets key check"

var keyCheckAAD = []byte("mac-secrets:key-check")

type Vault struct {
	Store   *store.Store
	Keys    keychain.Store
	Auth    auth.Authenticator
	Service string // Keychain service; DefaultService when empty
}

func (v *Vault) service() string {
	if v.Service == "" {
		return DefaultService
	}
	return v.Service
}

// aad binds a ciphertext to the environment and name it was stored under, so
// rows can't be swapped around in the database undetected.
func aad(env store.Env, name string) []byte {
	return fmt.Appendf(nil, "mac-secrets:v1|env:%d|key:%s", env.ID, name)
}

// ---- master key ----

// KeyID returns the Keychain account holding this database's master key, or
// "" if none has been created yet.
func (v *Vault) KeyID() (string, error) {
	id, _, err := v.Store.GetMeta(store.MetaKeyID)
	return id, err
}

// masterKey loads the master key from the Keychain, creating it on first use
// when create is true.
func (v *Vault) masterKey(create bool) ([]byte, error) {
	id, err := v.KeyID()
	if err != nil {
		return nil, err
	}
	if id == "" {
		if !create {
			return nil, errors.New("no master key yet: nothing has been stored in this database")
		}
		return v.createMasterKey()
	}
	raw, err := v.Keys.Get(v.service(), id)
	if errors.Is(err, keychain.ErrNotFound) {
		return nil, fmt.Errorf("master key %q is missing from the Keychain (service %q); secrets in this database cannot be decrypted", id, v.service())
	}
	if err != nil {
		return nil, err
	}
	// Decode straight from the Keychain bytes: converting them to a string
	// would leave an immutable copy of the encoded key that cannot be wiped.
	defer crypto.Zero(raw)
	buf := make([]byte, base64.StdEncoding.DecodedLen(len(raw)))
	n, err := base64.StdEncoding.Decode(buf, raw)
	if err != nil || n != crypto.KeySize {
		crypto.Zero(buf)
		return nil, fmt.Errorf("master key %q in the Keychain is malformed", id)
	}
	key := buf[:n]
	check, _, err := v.Store.GetMeta(store.MetaKeyCheck)
	if err != nil {
		crypto.Zero(buf)
		return nil, err
	}
	sealed, _ := base64.StdEncoding.DecodeString(check)
	c, err := crypto.NewCipher(key)
	if err != nil {
		crypto.Zero(buf)
		return nil, err
	}
	if pt, err := c.Open(sealed, keyCheckAAD); err != nil || string(pt) != keyCheckPlaintext {
		crypto.Zero(buf)
		return nil, fmt.Errorf("master key %q in the Keychain does not match this database", id)
	}
	return key, nil
}

// masterCipher is masterKey followed by building the Cipher, wiping the key
// copy as soon as the Cipher exists. Use it when the key itself is not needed.
func (v *Vault) masterCipher(create bool) (*crypto.Cipher, error) {
	key, err := v.masterKey(create)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(key)
	return crypto.NewCipher(key)
}

func (v *Vault) createMasterKey() ([]byte, error) {
	key, err := crypto.NewKey()
	if err != nil {
		return nil, err
	}
	idb := make([]byte, 16)
	if _, err := rand.Read(idb); err != nil {
		return nil, err
	}
	id := "master-key-" + hex.EncodeToString(idb)
	check, err := crypto.Seal(key, []byte(keyCheckPlaintext), keyCheckAAD)
	if err != nil {
		crypto.Zero(key)
		return nil, err
	}
	encoded := base64.StdEncoding.AppendEncode(nil, key)
	err = v.Keys.Add(v.service(), id, "mac-secrets master key", encoded)
	crypto.Zero(encoded)
	if err != nil {
		crypto.Zero(key)
		return nil, fmt.Errorf("store master key in Keychain: %w", err)
	}
	winner, installed, err := v.Store.InstallMasterKey(id, base64.StdEncoding.EncodeToString(check))
	if err != nil || !installed {
		v.Keys.Delete(v.service(), id) // don't leave an orphan behind
	}
	if err != nil {
		crypto.Zero(key)
		return nil, err
	}
	if !installed {
		crypto.Zero(key) // ours lost the race; the winner's key is used instead
		// Another process created this database's key first; use theirs.
		if winner == "" {
			return nil, errors.New("master key installation raced and no key id was recorded")
		}
		return v.masterKey(false)
	}
	return key, nil
}

// Init makes sure the master key exists and returns its Keychain account.
func (v *Vault) Init() (id string, created bool, err error) {
	before, err := v.KeyID()
	if err != nil {
		return "", false, err
	}
	key, err := v.masterKey(true)
	if err != nil {
		return "", false, err
	}
	crypto.Zero(key)
	id, err = v.KeyID()
	return id, before == "", err
}

// ---- context ----

// Context holds the selected project/environment and where they came from.
type Context struct {
	Project, Env string
}

// Resolve picks the environment to operate on. Explicit values (flags or env
// vars, already merged by the caller) win over the saved context. When only
// the project is given, the saved environment is reused if that project has
// one with the same name; otherwise a project with a single environment uses it.
func (v *Vault) Resolve(project, env string) (store.Env, error) {
	cur, err := v.Current()
	if err != nil {
		return store.Env{}, err
	}
	if project == "" {
		project = cur.Project
	}
	if project == "" {
		return store.Env{}, errors.New(`no project selected: run "mac-secrets use <project> [env]" or pass --project`)
	}
	if env == "" {
		env, err = v.defaultEnv(project, cur.Env)
		if err != nil {
			return store.Env{}, err
		}
	}
	return v.Store.GetEnv(project, env)
}

func (v *Vault) defaultEnv(project, preferred string) (string, error) {
	envs, err := v.Store.ListEnvs(project)
	if err != nil {
		return "", err
	}
	var names []string
	for _, e := range envs {
		if e.Name == preferred {
			return e.Name, nil
		}
		names = append(names, e.Name)
	}
	switch len(names) {
	case 0:
		return "", fmt.Errorf("project %q has no environments: run \"mac-secrets env add <name> -p %s\"", project, project)
	case 1:
		return names[0], nil
	}
	return "", fmt.Errorf("project %q has several environments (%s): pick one with --env or \"mac-secrets use %s <env>\"", project, strings.Join(names, ", "), project)
}

// Current returns the saved context.
func (v *Vault) Current() (Context, error) {
	p, _, err := v.Store.GetMeta(store.MetaCurrentProject)
	if err != nil {
		return Context{}, err
	}
	e, _, err := v.Store.GetMeta(store.MetaCurrentEnv)
	return Context{Project: p, Env: e}, err
}

// Use saves project/env as the current context and returns the resolved env.
func (v *Vault) Use(project, env string) (store.Env, error) {
	if _, err := v.Store.GetProject(project); err != nil {
		return store.Env{}, err
	}
	if env == "" {
		cur, err := v.Current()
		if err != nil {
			return store.Env{}, err
		}
		if env, err = v.defaultEnv(project, cur.Env); err != nil {
			return store.Env{}, err
		}
	}
	e, err := v.Store.GetEnv(project, env)
	if err != nil {
		return e, err
	}
	return e, v.Store.SetMetas(map[string]string{store.MetaCurrentProject: e.Project, store.MetaCurrentEnv: e.Name})
}

// ForgetIfCurrent clears the saved context if it points at the given project
// (and env, when non-empty). Call after removing them.
func (v *Vault) ForgetIfCurrent(project, env string) error {
	cur, err := v.Current()
	if err != nil {
		return err
	}
	if cur.Project != project || (env != "" && cur.Env != env) {
		return nil
	}
	if env == "" {
		return v.Store.SetMetas(map[string]string{store.MetaCurrentProject: "", store.MetaCurrentEnv: ""})
	}
	return v.Store.SetMeta(store.MetaCurrentEnv, "")
}

// ---- secrets ----

// Options tweak how a value is stored.
type Options struct {
	NoHint bool // don't keep the plaintext 3-character hint
}

func (v *Vault) seal(env store.Env, name string, value []byte, opt Options) ([]byte, string, error) {
	if !store.ValidName(name) {
		return nil, "", fmt.Errorf("invalid secret name %q: use letters, digits, dots, dashes and underscores", name)
	}
	c, err := v.masterCipher(true)
	if err != nil {
		return nil, "", err
	}
	ct, err := c.Seal(value, aad(env, name))
	if err != nil {
		return nil, "", err
	}
	hint := ""
	if !opt.NoHint {
		hint = crypto.Hint(value)
	}
	return ct, hint, nil
}

// List returns env's secrets by name: names, hints and timestamps, never the
// values. It reads only metadata, so the cost does not grow with the size of
// the stored values, and it needs no master key and no authentication. With
// includeRemoved, removed secrets are listed too (most recent first within a
// name). The returned Secrets have a nil Ciphertext. A stale env (removed or
// replaced since it was resolved) is rejected with store.ErrNotFound.
func (v *Vault) List(env store.Env, includeRemoved bool) ([]store.Secret, error) {
	e, err := v.currentEnv(env)
	if err != nil {
		return nil, err
	}
	return v.Store.ListSecretMetas(e, includeRemoved)
}

// Add stores a new secret; it fails if the name is already in use.
func (v *Vault) Add(env store.Env, name string, value []byte, opt Options) error {
	if _, err := v.Store.GetSecret(env, name); err == nil {
		return fmt.Errorf("secret %q in %s: %w", name, env.Path(), store.ErrExists)
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	ct, hint, err := v.seal(env, name, value, opt)
	if err != nil {
		return err
	}
	return v.Store.InsertSecret(env, name, ct, hint)
}

// Update replaces an existing secret's value.
func (v *Vault) Update(env store.Env, name string, value []byte, opt Options) error {
	if _, err := v.Store.GetSecret(env, name); err != nil {
		return err
	}
	if err := v.Auth.Authenticate(fmt.Sprintf("update secret %q in %s", name, env.Path())); err != nil {
		return err
	}
	ct, hint, err := v.seal(env, name, value, opt)
	if err != nil {
		return err
	}
	return v.Store.UpdateSecret(env, name, ct, hint)
}

// Set adds or updates; created reports which happened.
func (v *Vault) Set(env store.Env, name string, value []byte, opt Options) (created bool, err error) {
	if _, err := v.Store.GetSecret(env, name); errors.Is(err, store.ErrNotFound) {
		return true, v.Add(env, name, value, opt)
	} else if err != nil {
		return false, err
	}
	return false, v.Update(env, name, value, opt)
}

// Remove soft-deletes secrets after one authentication.
func (v *Vault) Remove(env store.Env, names ...string) error {
	if len(names) == 0 {
		return errors.New("no secrets specified")
	}
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			return fmt.Errorf("duplicate secret %q", n)
		}
		seen[n] = true
		if _, err := v.Store.GetSecret(env, n); err != nil {
			return err
		}
	}
	reason := fmt.Sprintf("remove %d secrets from %s", len(names), env.Path())
	if len(names) == 1 {
		reason = fmt.Sprintf("remove secret %q from %s", names[0], env.Path())
	}
	if err := v.Auth.Authenticate(reason); err != nil {
		return err
	}
	return v.Store.RemoveSecrets(env, names...)
}

// Rename authenticates and rebinds ciphertext to the new name atomically.
func (v *Vault) Rename(env store.Env, old, new string) error {
	if !store.ValidName(new) {
		return fmt.Errorf("invalid secret name %q: use letters, digits, dots, dashes and underscores", new)
	}
	if _, err := v.Store.GetSecret(env, old); err != nil {
		return err
	}
	if _, err := v.Store.GetSecret(env, new); err == nil {
		return fmt.Errorf("secret %q in %s: %w", new, env.Path(), store.ErrExists)
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err := v.Auth.Authenticate(fmt.Sprintf("rename secret %q to %q in %s", old, new, env.Path())); err != nil {
		return err
	}
	c, err := v.masterCipher(false)
	if err != nil {
		return err
	}
	return v.Store.RenameSecret(env, old, new, func(ct []byte) ([]byte, error) {
		pt, err := c.Open(ct, aad(env, old))
		if err != nil {
			return nil, err
		}
		defer crypto.Zero(pt)
		return c.Seal(pt, aad(env, new))
	})
}

// RemoveEnv and RemoveProject authenticate if active secrets would be removed.
func (v *Vault) RemoveEnv(project, name string) error {
	e, err := v.Store.GetEnv(project, name)
	if err != nil {
		return err
	}
	if e.SecretCount > 0 {
		if err := v.Auth.Authenticate(fmt.Sprintf("remove environment %s and its %d secrets", e.Path(), e.SecretCount)); err != nil {
			return err
		}
	}
	if err := v.Store.DeleteEnvChecked(e); err != nil {
		return err
	}
	return v.ForgetIfCurrent(project, name)
}

func (v *Vault) RemoveProject(name string) error {
	p, err := v.Store.GetProject(name)
	if err != nil {
		return err
	}
	envs, err := v.Store.ListEnvs(name)
	if err != nil {
		return err
	}
	n := 0
	for _, e := range envs {
		n += e.SecretCount
	}
	if n > 0 {
		if err := v.Auth.Authenticate(fmt.Sprintf("remove project %s and its %d secrets", name, n)); err != nil {
			return err
		}
	}
	if err := v.Store.DeleteProjectChecked(p, n); err != nil {
		return err
	}
	return v.ForgetIfCurrent(name, "")
}

// Revealed is the plaintext RevealMany decrypted from one environment.
type Revealed struct {
	Env    store.Env
	Values map[string][]byte
}

// Reveal authenticates once or verifies a timed unlock, then decrypts secrets (all
// active secrets of env when names is empty). purpose is recorded in the
// audit log and shown in the prompt (e.g. "show", "copy", "export").
func (v *Vault) Reveal(env store.Env, names []string, purpose string) (map[string][]byte, error) {
	sets, err := v.RevealMany([]store.Env{env}, names, purpose)
	if err != nil {
		return nil, err
	}
	return sets[0].Values, nil
}

// revealPlan is one environment's part of a RevealMany call.
type revealPlan struct {
	env     store.Env
	secrets []store.Secret
	auth    bool // needs the owner prompt
	grant   int  // seconds of timed unlock the prompt grants
}

// RevealMany is Reveal across several environments, returned in the order
// given (repeats dropped), with at most one owner prompt for all of them.
// Every environment with an "always" policy, or a timed policy and no active
// unlock, shares that prompt; the timed ones are then unlocked for their
// policy. With names, each name must exist in at least one environment and is
// read from every environment that has it.
func (v *Vault) RevealMany(envs []store.Env, names []string, purpose string) ([]Revealed, error) {
	return v.revealMany(envs, names, purpose, false)
}

// RevealForced requires fresh owner authentication, even during a timed unlock.
// Empty names selects all active secrets; an empty environment needs no prompt.
func (v *Vault) RevealForced(env store.Env, names []string, purpose string) (map[string][]byte, error) {
	sets, err := v.revealMany([]store.Env{env}, names, purpose, true)
	if err != nil {
		return nil, err
	}
	return sets[0].Values, nil
}

// namedSecrets reads the active secrets called names from env, in the order
// the names were given (a repeated name yields a repeated entry), with a
// single bulk query. A missing name is ErrNotFound, or is skipped when
// skipMissing is set because another environment may have it. Errors come in
// name order: an invalid name or a missing one is reported at its position,
// whichever comes first.
func (v *Vault) namedSecrets(env store.Env, names []string, skipMissing bool) ([]store.Secret, error) {
	valid := make([]string, 0, len(names))
	for _, n := range names {
		if store.ValidName(n) {
			valid = append(valid, n)
		}
	}
	got, err := v.Store.GetActiveSecretsByNames(env, valid)
	if err != nil {
		return nil, err
	}
	secrets := make([]store.Secret, 0, len(names))
	for _, n := range names {
		if !store.ValidName(n) {
			return nil, fmt.Errorf("invalid secret name %q: use letters, digits, dots, dashes and underscores", n)
		}
		s, ok := got[n]
		if !ok {
			if skipMissing {
				continue // checked across every environment by the caller
			}
			return nil, fmt.Errorf("secret %q in %s: %w", n, env.Path(), store.ErrNotFound)
		}
		secrets = append(secrets, s)
	}
	return secrets, nil
}

// wipeRevealed zeroes decrypted values that are being discarded.
func wipeRevealed(sets []Revealed) {
	for _, r := range sets {
		for _, pt := range r.Values {
			crypto.Zero(pt)
		}
	}
}

func (v *Vault) revealMany(envs []store.Env, names []string, purpose string, force bool) ([]Revealed, error) {
	if len(envs) == 0 {
		return nil, errors.New("no environment selected")
	}
	plans := make([]revealPlan, 0, len(envs))
	seen := map[int64]bool{}
	var found map[string]struct{} // names located so far, for the multi-environment check
	if len(envs) > 1 {
		found = make(map[string]struct{}, len(names))
	}
	for _, env := range envs {
		env, err := v.currentEnv(env)
		if err != nil {
			return nil, err
		}
		if seen[env.ID] {
			continue
		}
		seen[env.ID] = true
		var secrets []store.Secret
		if len(names) == 0 {
			if secrets, err = v.Store.ListSecrets(env, false); err != nil {
				return nil, err
			}
		} else if secrets, err = v.namedSecrets(env, names, len(envs) > 1); err != nil {
			return nil, err
		}
		for _, s := range secrets {
			if found != nil {
				found[s.Name] = struct{}{}
			}
		}
		plans = append(plans, revealPlan{env: env, secrets: secrets})
	}
	if len(envs) > 1 {
		for _, n := range names {
			if _, ok := found[n]; !ok {
				return nil, fmt.Errorf("secret %q in %s: %w", n, planPaths(plans), store.ErrNotFound)
			}
		}
	}

	// The master key and the unlock subkey live only for this call.
	var key []byte
	var access store.UnlockAuth
	defer func() {
		crypto.Zero(key)
		crypto.Zero(access.Key)
	}()
	var err error
	for i := range plans {
		p := &plans[i]
		if len(p.secrets) == 0 {
			continue
		}
		if force || p.env.UnlockTTLSeconds == 0 {
			p.auth = true
			continue
		}
		if key == nil {
			key, err = v.masterKey(false) // Keychain reads do not open an auth sheet.
			if err != nil {
				return nil, err
			}
			access, err = v.unlockAuthForKey(key)
			if err != nil {
				return nil, err
			}
		}
		until, err := v.Store.UnlockedUntil(p.env, access)
		if err != nil {
			return nil, err
		}
		if until == nil {
			p.auth, p.grant = true, p.env.UnlockTTLSeconds
		}
	}
	reason := revealManyReason(plans, purpose)
	if force && reason != "" && len(names) == 0 && (purpose == "share" || purpose == "ui-share") {
		reason = "share all secrets from " + planPaths(plans)
	}
	if reason != "" {
		if err := v.Auth.Authenticate(reason); err != nil {
			return nil, err
		}
	}
	// One Cipher for every secret of every environment.
	var c *crypto.Cipher
	out := make([]Revealed, len(plans))
	for i, p := range plans {
		out[i] = Revealed{Env: p.env, Values: make(map[string][]byte, len(p.secrets))}
		if len(p.secrets) > 0 && c == nil {
			if key == nil {
				if key, err = v.masterKey(false); err != nil {
					wipeRevealed(out)
					return nil, err
				}
			}
			if c, err = crypto.NewCipher(key); err != nil {
				wipeRevealed(out)
				return nil, err
			}
		}
		for _, s := range p.secrets {
			pt, err := c.Open(s.Ciphertext, aad(p.env, s.Name))
			if err != nil {
				wipeRevealed(out)
				return nil, fmt.Errorf("secret %q in %s: %w", s.Name, p.env.Path(), err)
			}
			if prev, dup := out[i].Values[s.Name]; dup {
				crypto.Zero(prev) // a repeated name decrypts twice; keep one copy
			}
			out[i].Values[s.Name] = pt
		}
	}
	// Fail closed: plaintext is returned only after every reveal is recorded.
	for _, p := range plans {
		if len(p.secrets) == 0 {
			continue
		}
		revealed := make([]string, len(p.secrets))
		for i, s := range p.secrets {
			revealed[i] = s.Name
		}
		if err := v.Store.RecordReveal(p.env, access, revealed, purpose, p.auth, p.grant); err != nil {
			wipeRevealed(out)
			return nil, err
		}
	}
	return out, nil
}

func planPaths(plans []revealPlan) string {
	paths := make([]string, len(plans))
	for i, p := range plans {
		paths[i] = p.env.Path()
	}
	return strings.Join(paths, ", ")
}

// revealManyReason is the one prompt for a RevealMany call, or "" when no
// environment needs it. A single environment keeps its usual reason.
func revealManyReason(plans []revealPlan, purpose string) string {
	var active, grants []revealPlan
	var secrets []store.Secret
	prompt := false
	for _, p := range plans {
		if len(p.secrets) == 0 {
			continue
		}
		active = append(active, p)
		secrets = append(secrets, p.secrets...)
		prompt = prompt || p.auth
		if p.grant > 0 {
			grants = append(grants, p)
		}
	}
	switch {
	case !prompt:
		return ""
	case len(active) == 1 && len(grants) == 1:
		return unlockReason(active[0].env, active[0].grant)
	case len(active) == 1:
		return revealReason(active[0].env.Path(), secrets, purpose)
	}
	reason := revealReason(planPaths(active), secrets, purpose)
	if len(grants) > 0 {
		parts := make([]string, len(grants))
		for i, p := range grants {
			parts[i] = p.env.Path() + " for " + store.FormatUnlockPolicy(p.grant)
		}
		reason += " and unlock " + strings.Join(parts, ", ") + " (reads only)"
	}
	return reason
}

func revealReason(path string, secrets []store.Secret, purpose string) string {
	if purpose == "shell" || purpose == "inject" {
		verb, suffix := "load", " into a shell"
		if purpose == "inject" {
			verb, suffix = "inject", " into this shell"
		}
		if len(secrets) == 1 {
			return fmt.Sprintf("%s secret %q from %s%s", verb, secrets[0].Name, path, suffix)
		}
		return fmt.Sprintf("%s %d secrets from %s%s", verb, len(secrets), path, suffix)
	}
	verb := map[string]string{"copy": "copy", "show": "reveal", "export": "export", "run": "inject",
		"ui-show": "reveal", "ui-copy": "copy", "ui-export": "export", "share": "share", "ui-share": "share"}[purpose]
	if verb == "" {
		verb = "reveal"
	}
	if len(secrets) == 1 {
		return fmt.Sprintf("%s secret %q from %s", verb, secrets[0].Name, path)
	}
	return fmt.Sprintf("%s %d secrets from %s", verb, len(secrets), path)
}

// ImportEntry is one plaintext secret to store.
type ImportEntry struct {
	Name  string
	Value []byte
}

// ImportOptions controls Import. Overwrite and SkipExisting contradict each
// other. SkipKeys names keys to leave alone whether or not they exist.
// DryRun classifies the import and writes nothing, and does not prompt.
type ImportOptions struct {
	Overwrite    bool
	SkipExisting bool
	SkipKeys     []string
	NoHint       bool
	DryRun       bool
}

// ImportResult is what Import stored, or would store when DryRun is set.
// Names are in first-seen order after duplicate keys are collapsed (last wins).
type ImportResult struct {
	Added   []string
	Updated []string
	Skipped []string
}

// Import stores entries in one transaction. New keys do not prompt. Replacing
// existing values authenticates once, before anything is written, with a
// reason like "overwrite 3 secrets in myapp/dev". A refused prompt or a
// conflicting key (an existing name when neither Overwrite nor SkipExisting
// is set) leaves the environment unchanged.
func (v *Vault) Import(env store.Env, entries []ImportEntry, opt ImportOptions) (ImportResult, error) {
	if opt.Overwrite && opt.SkipExisting {
		return ImportResult{}, errors.New("import cannot both overwrite and skip existing keys")
	}
	order := make([]string, 0, len(entries))
	vals := make(map[string][]byte, len(entries))
	// vals holds private copies of the plaintext; wipe them when done.
	defer func() {
		for _, pt := range vals {
			crypto.Zero(pt)
		}
	}()
	for _, e := range entries {
		if !store.ValidName(e.Name) {
			return ImportResult{}, fmt.Errorf("invalid secret name %q: use letters, digits, dots, dashes and underscores", e.Name)
		}
		if _, ok := vals[e.Name]; !ok {
			order = append(order, e.Name)
		} else {
			crypto.Zero(vals[e.Name]) // last duplicate wins; drop the earlier copy
		}
		vals[e.Name] = append([]byte(nil), e.Value...)
	}

	// Skipped keys are looked up in a set, and the rest are checked against the
	// environment in bulk, so the cost is linear in the entries, not
	// entries x skipped keys or one query per entry.
	skip := make(map[string]struct{}, len(opt.SkipKeys))
	for _, k := range opt.SkipKeys {
		skip[k] = struct{}{}
	}
	toCheck := make([]string, 0, len(order))
	for _, name := range order {
		if _, skipped := skip[name]; !skipped {
			toCheck = append(toCheck, name)
		}
	}
	existing, err := v.Store.ActiveSecretMetasByNames(env, toCheck)
	if err != nil {
		return ImportResult{}, err
	}

	var res ImportResult
	var conflicts []string
	type planned struct {
		name   string
		value  []byte
		update bool
	}
	var plan []planned
	for _, name := range order {
		if _, skipped := skip[name]; skipped {
			res.Skipped = append(res.Skipped, name)
			continue
		}
		if _, exists := existing[name]; exists {
			if opt.SkipExisting {
				res.Skipped = append(res.Skipped, name)
				continue
			}
			if !opt.Overwrite {
				conflicts = append(conflicts, name)
				continue
			}
			plan = append(plan, planned{name, vals[name], true})
			res.Updated = append(res.Updated, name)
		} else {
			plan = append(plan, planned{name, vals[name], false})
			res.Added = append(res.Added, name)
		}
	}
	if len(conflicts) > 0 {
		return ImportResult{}, fmt.Errorf("import aborted, existing keys would be overwritten: %s", strings.Join(conflicts, ", "))
	}
	if opt.DryRun || len(plan) == 0 {
		return res, nil
	}
	if n := len(res.Updated); n > 0 {
		noun := "secrets"
		if n == 1 {
			noun = "secret"
		}
		if err := v.Auth.Authenticate(fmt.Sprintf("overwrite %d %s in %s", n, noun, env.Path())); err != nil {
			return ImportResult{}, err
		}
	}

	c, err := v.masterCipher(true) // one Cipher for the whole batch
	if err != nil {
		return ImportResult{}, err
	}
	items := make([]store.ImportItem, len(plan))
	for i, p := range plan {
		ct, err := c.Seal(p.value, aad(env, p.name))
		if err != nil {
			return ImportResult{}, err
		}
		hint := ""
		if !opt.NoHint {
			hint = crypto.Hint(p.value)
		}
		items[i] = store.ImportItem{Name: p.name, Ciphertext: ct, Hint: hint, Update: p.update}
	}
	if err := v.Store.ImportSecrets(env, items); err != nil {
		return ImportResult{}, err
	}
	return res, nil
}

// SortedNames returns map keys in order.
func SortedNames(m map[string][]byte) []string {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}
