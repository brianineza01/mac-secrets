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
	key, err := v.masterKey(false)
	if err != nil {
		return err
	}
	return v.Store.RenameSecret(env, old, new, func(ct []byte) ([]byte, error) {
		pt, err := crypto.Open(key, ct, aad(env, old))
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

// Reveal authenticates once or verifies a timed unlock, then decrypts secrets (all
// active secrets of env when names is empty). purpose is recorded in the
// audit log and shown in the prompt (e.g. "show", "copy", "export").
func (v *Vault) Reveal(env store.Env, names []string, purpose string) (map[string][]byte, error) {
	var err error
	env, err = v.currentEnv(env)
	if err != nil {
		return nil, err
	}
	var secrets []store.Secret
	if len(names) == 0 {
		all, err := v.Store.ListSecrets(env, false)
		if err != nil {
			return nil, err
		}
		secrets = all
	} else {
		for _, n := range names {
			if !store.ValidName(n) {
				return nil, fmt.Errorf("invalid secret name %q: use letters, digits, dots, dashes and underscores", n)
			}
			s, err := v.Store.GetSecret(env, n)
			if err != nil {
				return nil, err
			}
			secrets = append(secrets, s)
		}
	}
	if len(secrets) == 0 {
		return map[string][]byte{}, nil
	}

	var key []byte
	var access store.UnlockAuth
	authenticated := false
	grantSeconds := 0
	if env.UnlockTTLSeconds == 0 {
		if err := v.Auth.Authenticate(revealReason(env, secrets, purpose)); err != nil {
			return nil, err
		}
		authenticated = true
	} else {
		key, err = v.masterKey(false) // Keychain reads do not open an auth sheet.
		if err != nil {
			return nil, err
		}
		access, err = v.unlockAuthForKey(key)
		if err != nil {
			return nil, err
		}
		until, err := v.Store.UnlockedUntil(env, access)
		if err != nil {
			return nil, err
		}
		if until == nil {
			if err := v.Auth.Authenticate(unlockReason(env, env.UnlockTTLSeconds)); err != nil {
				return nil, err
			}
			authenticated = true
			grantSeconds = env.UnlockTTLSeconds
		}
	}
	if key == nil {
		key, err = v.masterKey(false)
		if err != nil {
			return nil, err
		}
	}
	out := make(map[string][]byte, len(secrets))
	revealed := make([]string, len(secrets))
	for i, s := range secrets {
		pt, err := crypto.Open(key, s.Ciphertext, aad(env, s.Name))
		if err != nil {
			return nil, fmt.Errorf("secret %q in %s: %w", s.Name, env.Path(), err)
		}
		out[s.Name] = pt
		revealed[i] = s.Name
	}
	// Fail closed: plaintext is returned only after every reveal is recorded.
	if err := v.Store.RecordReveal(env, access, revealed, purpose, authenticated, grantSeconds); err != nil {
		return nil, err
	}
	return out, nil
}

func revealReason(env store.Env, secrets []store.Secret, purpose string) string {
	if purpose == "shell" || purpose == "inject" {
		verb, suffix := "load", " into a shell"
		if purpose == "inject" {
			verb, suffix = "inject", " into this shell"
		}
		if len(secrets) == 1 {
			return fmt.Sprintf("%s secret %q from %s%s", verb, secrets[0].Name, env.Path(), suffix)
		}
		return fmt.Sprintf("%s %d secrets from %s%s", verb, len(secrets), env.Path(), suffix)
	}
	verb := map[string]string{"copy": "copy", "show": "reveal", "export": "export", "run": "inject",
		"ui-show": "reveal", "ui-copy": "copy", "ui-export": "export"}[purpose]
	if verb == "" {
		verb = "reveal"
	}
	if len(secrets) == 1 {
		return fmt.Sprintf("%s secret %q from %s", verb, secrets[0].Name, env.Path())
	}
	return fmt.Sprintf("%s %d secrets from %s", verb, len(secrets), env.Path())
}

// ImportEntry is one plaintext secret to store.
type ImportEntry struct {
	Name  string
	Value []byte
}

// ImportOptions controls Import. Overwrite and SkipExisting contradict each
// other. DryRun classifies the import and writes nothing, and does not prompt.
type ImportOptions struct {
	Overwrite    bool
	SkipExisting bool
	NoHint       bool
	DryRun       bool
	// Update and Skip decide existing keys one by one (final names) and win
	// over Overwrite and SkipExisting. A name in both is an error; names that
	// do not exist are ignored.
	Update []string
	Skip   []string
	// Via tags the recorded events: "paste" or "import" becomes the detail
	// "via paste" / "via import"; "" records no detail.
	Via string
}

// ImportResult is what Import stored, or would store when DryRun is set.
// Names are in first-seen order after duplicate keys are collapsed (last wins).
type ImportResult struct {
	Added   []string
	Updated []string
	Skipped []string
	// Undecided lists existing keys that no option decided. A DryRun reports
	// them; a real run fails when there are any.
	Undecided []string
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
	skipSet := make(map[string]bool, len(opt.Skip))
	for _, n := range opt.Skip {
		skipSet[n] = true
	}
	updateSet := make(map[string]bool, len(opt.Update))
	for _, n := range opt.Update {
		if skipSet[n] {
			return ImportResult{}, fmt.Errorf("import cannot both update and skip %q", n)
		}
		updateSet[n] = true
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
		_, err := v.Store.GetSecret(env, name)
		switch {
		case err == nil:
			switch {
			case skipSet[name]:
				res.Skipped = append(res.Skipped, name)
				continue
			case updateSet[name] || opt.Overwrite:
			case opt.SkipExisting:
				res.Skipped = append(res.Skipped, name)
				continue
			default:
				conflicts = append(conflicts, name)
				res.Undecided = append(res.Undecided, name)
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
	if opt.DryRun {
		return res, nil
	}
	if len(conflicts) > 0 {
		return ImportResult{}, fmt.Errorf("import aborted, existing keys would be overwritten: %s", strings.Join(conflicts, ", "))
	}
	if len(plan) == 0 {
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
	detail := ""
	if opt.Via != "" {
		detail = "via " + opt.Via
	}
	if err := v.Store.ImportSecrets(env, items, detail); err != nil {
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
