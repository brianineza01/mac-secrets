// Package vault combines the metadata store, encryption, the Keychain-held
// master key and owner authentication into the operations the CLI exposes.
package vault

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/awssso"
	"github.com/brianineza/mac-secrets/internal/crypto"
	"github.com/brianineza/mac-secrets/internal/keychain"
	"github.com/brianineza/mac-secrets/internal/store"
)

// DefaultService is the Keychain service name the master key is stored under.
const DefaultService = "mac-secrets"

const keyCheckPlaintext = "mac-secrets key check"

var keyCheckAAD = []byte("mac-secrets:key-check")

type Vault struct {
	Store         *store.Store
	Keys          keychain.Store
	Auth          auth.Authenticator
	Service       string // Keychain service; DefaultService when empty
	AWSSSOClients awssso.ClientFactory
	AWSSSOSleep   func(ctx context.Context, d time.Duration) error
}

func (v *Vault) service() string {
	if v.Service == "" {
		return DefaultService
	}
	return v.Service
}

// aad binds a ciphertext to the environment and name it was stored under, so
// rows can't be swapped around in the database undetected. Version 2 names
// the environment by project and name (neither can contain "/" or "|"), which
// is the same on every Mac that syncs this vault.
func aad(env store.Env, name string) []byte {
	return fmt.Appendf(nil, "mac-secrets:v2|env:%s/%s|key:%s", env.Project, env.Name, name)
}

// aadV1 bound values to the local environment row id. Values sealed before
// sync existed still open with it until UpgradeCiphertexts reseals them.
func aadV1(env store.Env, name string) []byte {
	return fmt.Appendf(nil, "mac-secrets:v1|env:%d|key:%s", env.ID, name)
}

// openValue opens a stored value sealed with either binding.
func openValue(key []byte, env store.Env, name string, ct []byte) ([]byte, error) {
	pt, err := crypto.Open(key, ct, aad(env, name))
	if err == nil {
		return pt, nil
	}
	if pt, err1 := crypto.Open(key, ct, aadV1(env, name)); err1 == nil {
		return pt, nil
	}
	return nil, err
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
		if on, _ := v.Store.SyncEnabled(); on {
			return nil, fmt.Errorf("the master key isn't on this Mac yet: run \"mac-secrets key export\" on the Mac you synced with, then \"mac-secrets key import\" here")
		}
		return nil, fmt.Errorf("master key %q is missing from the Keychain (service %q); secrets in this database cannot be decrypted", id, v.service())
	}
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(string(raw))
	if err != nil || len(key) != crypto.KeySize {
		return nil, fmt.Errorf("master key %q in the Keychain is malformed", id)
	}
	check, _, err := v.Store.GetMeta(store.MetaKeyCheck)
	if err != nil {
		return nil, err
	}
	sealed, _ := base64.StdEncoding.DecodeString(check)
	if pt, err := crypto.Open(key, sealed, keyCheckAAD); err != nil || string(pt) != keyCheckPlaintext {
		return nil, fmt.Errorf("master key %q in the Keychain does not match this database", id)
	}
	return key, nil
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
		return nil, err
	}
	if err := v.Keys.Add(v.service(), id, "mac-secrets master key", []byte(base64.StdEncoding.EncodeToString(key))); err != nil {
		return nil, fmt.Errorf("store master key in Keychain: %w", err)
	}
	winner, installed, err := v.Store.InstallMasterKey(id, base64.StdEncoding.EncodeToString(check))
	if err != nil || !installed {
		v.Keys.Delete(v.service(), id) // don't leave an orphan behind
	}
	if err != nil {
		return nil, err
	}
	if !installed {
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
	if _, err := v.masterKey(true); err != nil {
		return "", false, err
	}
	id, err = v.KeyID()
	return id, before == "", err
}

// authenticate shows the owner prompt. A refusal is recorded as auth.denied
// against project and env (either may be empty when the prompt covers
// several). After success the events written until release is called are
// marked as authenticated by the prompt.
func (v *Vault) authenticate(project, env, reason string) (release func(), err error) {
	if err := v.Auth.Authenticate(reason); err != nil {
		if lerr := v.Store.LogAuthDenied(project, env, reason+": "+err.Error()); lerr != nil {
			return nil, errors.Join(err, fmt.Errorf("record the refused prompt: %w", lerr))
		}
		return nil, err
	}
	v.Store.SetEventAuth("prompt")
	return func() { v.Store.SetEventAuth("") }, nil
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
	key, err := v.masterKey(true)
	if err != nil {
		return nil, "", err
	}
	ct, err := crypto.Seal(key, value, aad(env, name))
	if err != nil {
		return nil, "", err
	}
	hint := ""
	if !opt.NoHint {
		hint = crypto.Hint(value)
	}
	return ct, hint, nil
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
	release, err := v.authenticate(env.Project, env.Name, fmt.Sprintf("update secret %q in %s", name, env.Path()))
	if err != nil {
		return err
	}
	defer release()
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
	release, err := v.authenticate(env.Project, env.Name, reason)
	if err != nil {
		return err
	}
	defer release()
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
	release, err := v.authenticate(env.Project, env.Name, fmt.Sprintf("rename secret %q to %q in %s", old, new, env.Path()))
	if err != nil {
		return err
	}
	defer release()
	key, err := v.masterKey(false)
	if err != nil {
		return err
	}
	return v.Store.RenameSecret(env, old, new, func(ct []byte) ([]byte, error) {
		pt, err := openValue(key, env, old, ct)
		if err != nil {
			return nil, err
		}
		return crypto.Seal(key, pt, aad(env, new))
	})
}

// RemoveEnv and RemoveProject authenticate if active secrets would be removed.
func (v *Vault) RemoveEnv(project, name string) error {
	e, err := v.Store.GetEnv(project, name)
	if err != nil {
		return err
	}
	if e.SecretCount > 0 {
		release, err := v.authenticate(e.Project, e.Name, fmt.Sprintf("remove environment %s and its %d secrets", e.Path(), e.SecretCount))
		if err != nil {
			return err
		}
		defer release()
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
		release, err := v.authenticate(name, "", fmt.Sprintf("remove project %s and its %d secrets", name, n))
		if err != nil {
			return err
		}
		defer release()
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

func (v *Vault) revealMany(envs []store.Env, names []string, purpose string, force bool) ([]Revealed, error) {
	if len(envs) == 0 {
		return nil, errors.New("no environment selected")
	}
	plans := make([]revealPlan, 0, len(envs))
	seen := map[int64]bool{}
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
		}
		for _, n := range names {
			if !store.ValidName(n) {
				return nil, fmt.Errorf("invalid secret name %q: use letters, digits, dots, dashes and underscores", n)
			}
			s, err := v.Store.GetSecret(env, n)
			if errors.Is(err, store.ErrNotFound) && len(envs) > 1 {
				continue // checked across every environment below
			}
			if err != nil {
				return nil, err
			}
			secrets = append(secrets, s)
		}
		plans = append(plans, revealPlan{env: env, secrets: secrets})
	}
	if len(envs) > 1 {
		for _, n := range names {
			found := slices.ContainsFunc(plans, func(p revealPlan) bool {
				return slices.ContainsFunc(p.secrets, func(s store.Secret) bool { return s.Name == n })
			})
			if !found {
				return nil, fmt.Errorf("secret %q in %s: %w", n, planPaths(plans), store.ErrNotFound)
			}
		}
	}

	var key []byte
	var access store.UnlockAuth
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
		var project, name string
		if active := activePlans(plans); len(active) == 1 {
			project, name = active[0].env.Project, active[0].env.Name
		}
		// RecordReveal marks each reveal itself; no release needed.
		release, err := v.authenticate(project, name, reason)
		if err != nil {
			return nil, err
		}
		release()
	}
	out := make([]Revealed, len(plans))
	for i, p := range plans {
		out[i] = Revealed{Env: p.env, Values: make(map[string][]byte, len(p.secrets))}
		if len(p.secrets) > 0 && key == nil {
			if key, err = v.masterKey(false); err != nil {
				return nil, err
			}
		}
		for _, s := range p.secrets {
			pt, err := openValue(key, p.env, s.Name, s.Ciphertext)
			if err != nil {
				return nil, fmt.Errorf("secret %q in %s: %w", s.Name, p.env.Path(), err)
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
			return nil, err
		}
	}
	return out, nil
}

// activePlans are the plans that reveal at least one secret.
func activePlans(plans []revealPlan) []revealPlan {
	var out []revealPlan
	for _, p := range plans {
		if len(p.secrets) > 0 {
			out = append(out, p)
		}
	}
	return out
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
	for _, e := range entries {
		if !store.ValidName(e.Name) {
			return ImportResult{}, fmt.Errorf("invalid secret name %q: use letters, digits, dots, dashes and underscores", e.Name)
		}
		if _, ok := vals[e.Name]; !ok {
			order = append(order, e.Name)
		}
		vals[e.Name] = append([]byte(nil), e.Value...)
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
		if slices.Contains(opt.SkipKeys, name) {
			res.Skipped = append(res.Skipped, name)
			continue
		}
		_, err := v.Store.GetSecret(env, name)
		switch {
		case err == nil:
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
		case errors.Is(err, store.ErrNotFound):
			plan = append(plan, planned{name, vals[name], false})
			res.Added = append(res.Added, name)
		default:
			return ImportResult{}, err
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
		release, err := v.authenticate(env.Project, env.Name, fmt.Sprintf("overwrite %d %s in %s", n, noun, env.Path()))
		if err != nil {
			return ImportResult{}, err
		}
		defer release()
	}

	key, err := v.masterKey(true)
	if err != nil {
		return ImportResult{}, err
	}
	items := make([]store.ImportItem, len(plan))
	for i, p := range plan {
		ct, err := crypto.Seal(key, p.value, aad(env, p.name))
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
