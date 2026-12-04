package vault

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brianineza/mac-secrets/internal/crypto"
	"github.com/brianineza/mac-secrets/internal/keychain"
	"github.com/brianineza/mac-secrets/internal/store"
)

// spyKeys counts Keychain reads and keeps every buffer it handed out, so tests
// can check the caller wiped them.
type spyKeys struct {
	*keychain.Memory
	mu    sync.Mutex
	gets  int
	given [][]byte
}

func (k *spyKeys) Get(service, account string) ([]byte, error) {
	b, err := k.Memory.Get(service, account)
	k.mu.Lock()
	k.gets++
	k.given = append(k.given, b)
	k.mu.Unlock()
	return b, err
}

func spied(v *Vault) *spyKeys {
	k := &spyKeys{Memory: v.Keys.(*keychain.Memory)}
	v.Keys = k
	return k
}

// ---- CE-1: lock is tamper-evident (end to end) ----

func TestLockCannotBeUndoneByEditingRevokedAt(t *testing.T) {
	v, a, db, _, e := unlockTest(t)
	e = policy(t, v, e, "1h")
	reveal(t, v, e, "show") // one prompt, grants the unlock
	a.Reasons = nil
	reveal(t, v, e, "show")
	if len(a.Reasons) != 0 {
		t.Fatalf("setup: unlock should be active, got prompts %v", a.Reasons)
	}
	if locked, err := v.Lock(&e); err != nil || len(locked) != 1 {
		t.Fatalf("lock: %v %v", locked, err)
	}
	if until, _ := v.UnlockedUntil(e); until != nil {
		t.Fatal("still unlocked after lock")
	}

	// Attacker with write access to the database file clears revoked_at.
	sqlExec(t, db, `UPDATE unlocks SET revoked_at = NULL`)
	if grantCount(t, db, true) == 0 {
		t.Fatal("test setup: the grant was not made active again")
	}
	if until, err := v.UnlockedUntil(e); err != nil || until != nil {
		t.Fatalf("revived grant counts as unlocked: %v %v", until, err)
	}
	statuses, err := v.UnlockStatuses([]store.Env{e})
	if err != nil || statuses[e.ID].Until != nil {
		t.Fatalf("revived grant counts as unlocked in the batch status: %+v %v", statuses[e.ID], err)
	}
	a.Reasons = nil
	reveal(t, v, e, "show")
	if len(a.Reasons) != 1 {
		t.Fatalf("a reveal after tampering must ask for Touch ID, prompts: %v", a.Reasons)
	}
}

// ---- CE-2: a deleted environment's ciphertext cannot decrypt elsewhere ----

func TestTransplantedCiphertextFailsInRecreatedEnvironment(t *testing.T) {
	v, _, _ := newTest(t)
	if _, err := v.Store.CreateProject("proj-a", []string{"prod"}); err != nil {
		t.Fatal(err)
	}
	prod, _ := v.Store.GetEnv("proj-a", "prod")
	if err := v.Add(prod, "TOKEN", []byte("prod-secret"), Options{}); err != nil {
		t.Fatal(err)
	}
	stolen, err := v.Store.GetSecret(prod, "TOKEN")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.RemoveProject("proj-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Store.CreateProject("proj-b", []string{"staging"}); err != nil {
		t.Fatal(err)
	}
	staging, _ := v.Store.GetEnv("proj-b", "staging")
	if staging.ID == prod.ID {
		t.Fatalf("environment id %d reused", staging.ID)
	}
	// Plant the old ciphertext under the same secret name in the new project.
	if err := v.Store.InsertSecret(staging, "TOKEN", stolen.Ciphertext, ""); err != nil {
		t.Fatal(err)
	}
	got, err := v.Reveal(staging, []string{"TOKEN"}, "show")
	if !errors.Is(err, crypto.ErrDecrypt) || got != nil {
		t.Fatalf("transplanted ciphertext decrypted in an unrelated project: %q %v", got, err)
	}
}

// ---- CE-9 at the vault layer ----

func TestStaleEnvHandleRejectedByVaultAfterRecreate(t *testing.T) {
	v, _, _ := newTest(t)
	old, err := v.Store.CreateEnv("default", "prod")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.RemoveEnv("default", "prod"); err != nil {
		t.Fatal(err)
	}
	fresh, err := v.Store.CreateEnv("default", "prod")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Add(old, "K", []byte("v"), Options{}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("add through stale handle: %v", err)
	}
	if _, err := v.Reveal(old, nil, "show"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("reveal through stale handle: %v", err)
	}
	if _, err := v.List(old, false); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("list through stale handle: %v", err)
	}
	if secs, err := v.List(fresh, true); err != nil || len(secs) != 0 {
		t.Fatalf("stale write landed in the new environment: %+v %v", secs, err)
	}
}

// ---- List ----

func TestListIsMetadataOnly(t *testing.T) {
	v, a, k := newTest(t)
	env, _ := v.Resolve("", "")
	for _, n := range []string{"ZED", "ALPHA", "MID"} {
		if err := v.Add(env, n, []byte("long-enough-"+n), Options{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.Remove(env, "MID"); err != nil {
		t.Fatal(err)
	}
	a.Reasons = nil
	spy := &spyKeys{Memory: k}
	v.Keys = spy
	for _, removed := range []bool{false, true} {
		got, err := v.List(env, removed)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := v.Store.ListSecrets(env, removed)
		for i := range want {
			want[i].Ciphertext = nil
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("removed=%v:\n got %+v\nwant %+v", removed, got, want)
		}
		for _, s := range got {
			if s.Ciphertext != nil {
				t.Fatalf("ciphertext in a listing: %+v", s)
			}
		}
	}
	if spy.gets != 0 || len(a.Reasons) != 0 {
		t.Fatalf("listing touched the Keychain %d times or prompted %v", spy.gets, a.Reasons)
	}
}

// ---- UnlockStatuses ----

func TestUnlockStatusesMatchesUnlockedUntilWithOneKeychainRead(t *testing.T) {
	v, _, db, now, e := unlockTest(t)
	_ = db
	var envs []store.Env
	envs = append(envs, e) // "always"
	for i := 0; i < 20; i++ {
		env, err := v.Store.CreateEnv(e.Project, fmt.Sprintf("timed-%02d", i))
		if err != nil {
			t.Fatal(err)
		}
		env = policy(t, v, env, "2h")
		envs = append(envs, env)
	}
	// Unlock every third one, with different durations.
	for i := 1; i < len(envs); i += 3 {
		if _, err := v.Unlock(envs[i], fmt.Sprintf("%dm", 10+i)); err != nil {
			t.Fatal(err)
		}
	}
	spy := spied(v)

	want := map[int64]*time.Time{}
	for _, env := range envs {
		until, err := v.UnlockedUntil(env)
		if err != nil {
			t.Fatal(err)
		}
		want[env.ID] = until
	}
	loopGets := spy.gets

	spy.gets = 0
	got, err := v.UnlockStatuses(append(envs, envs[3])) // a repeated handle is fine
	if err != nil {
		t.Fatal(err)
	}
	if spy.gets != 1 {
		t.Fatalf("batch read the master key %d times, want 1 (loop read it %d times)", spy.gets, loopGets)
	}
	if len(got) != len(envs) {
		t.Fatalf("%d statuses for %d environments", len(got), len(envs))
	}
	unlocked := 0
	for _, env := range envs {
		g, w := got[env.ID].Until, want[env.ID]
		if (g == nil) != (w == nil) || (g != nil && !g.Equal(*w)) {
			t.Fatalf("%s: batch %v, single %v", env.Path(), g, w)
		}
		if g != nil {
			unlocked++
		}
		if got[env.ID].Env.UnlockTTLSeconds != env.UnlockTTLSeconds || got[env.ID].Env.ID != env.ID {
			t.Fatalf("%s: live row %+v", env.Path(), got[env.ID].Env)
		}
	}
	if unlocked != 7 {
		t.Fatalf("%d unlocked, want 7", unlocked)
	}
	if u := got[envs[1].ID].Until; u == nil || !u.Equal(now.Add(11*time.Minute)) {
		t.Fatalf("first timed env until %v", u)
	}

	// Only "always" environments: the Keychain is never read.
	spy.gets = 0
	if st, err := v.UnlockStatuses([]store.Env{e}); err != nil || st[e.ID].Until != nil || spy.gets != 0 {
		t.Fatalf("always-only batch: %+v %v gets=%d", st[e.ID], err, spy.gets)
	}
	// Unlock subkey / key buffers handed out by the Keychain are wiped.
	for i, b := range spy.given {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatalf("Keychain buffer %d was left holding key material", i)
		}
	}
	// A stale handle fails the batch.
	if err := v.Store.DeleteEnv(envs[2].Project, envs[2].Name); err != nil {
		t.Fatal(err)
	}
	if _, err := v.UnlockStatuses(envs); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stale handle: %v", err)
	}
	// Before any key exists nothing is unlocked and nothing errors.
	empty, _, _ := newTest(t)
	env, _ := empty.Resolve("", "")
	env = policy(t, empty, env, "1h")
	if st, err := empty.UnlockStatuses([]store.Env{env}); err != nil || st[env.ID].Until != nil {
		t.Fatalf("no master key yet: %+v %v", st[env.ID], err)
	}
}

// ---- RevealMany with bulk lookups ----

func TestRevealManyErrorOrdering(t *testing.T) {
	v, a, def, shared := twoEnvs(t) // def: A B   shared: B C

	// Single environment: the first problem in name order wins.
	_, err := v.RevealMany([]store.Env{def}, []string{"A", "MISSING", "bad name"}, "show")
	if !errors.Is(err, store.ErrNotFound) || !strings.Contains(err.Error(), `"MISSING" in default/default`) {
		t.Fatalf("missing before invalid: %v", err)
	}
	_, err = v.RevealMany([]store.Env{def}, []string{"A", "bad name", "MISSING"}, "show")
	if err == nil || errors.Is(err, store.ErrNotFound) || !strings.Contains(err.Error(), `invalid secret name "bad name"`) {
		t.Fatalf("invalid before missing: %v", err)
	}
	// Several environments: a name missing everywhere names every environment.
	_, err = v.RevealMany([]store.Env{def, shared}, []string{"A", "NOPE", "ALSO_NOPE"}, "show")
	if !errors.Is(err, store.ErrNotFound) || !strings.Contains(err.Error(), `"NOPE" in default/default, default/shared`) {
		t.Fatalf("missing everywhere: %v", err)
	}
	// An invalid name still wins over a later missing one across environments.
	_, err = v.RevealMany([]store.Env{def, shared}, []string{"bad name", "NOPE"}, "show")
	if err == nil || !strings.Contains(err.Error(), "invalid secret name") {
		t.Fatalf("invalid across environments: %v", err)
	}
	if len(a.Reasons) != 0 {
		t.Fatalf("a failed lookup prompted: %v", a.Reasons)
	}

	// Layering: every environment that has the name is read, in the order given.
	sets, err := v.RevealMany([]store.Env{shared, def}, []string{"C", "B", "B"}, "export")
	if err != nil {
		t.Fatal(err)
	}
	want := []map[string]string{{"C": "shared-C", "B": "shared-B"}, {"B": "value-B"}}
	if !reflect.DeepEqual(values(sets), want) || sets[0].Env.ID != shared.ID || sets[1].Env.ID != def.ID {
		t.Fatalf("layers %v", values(sets))
	}
	// A repeated name is one value but is audited once per mention, as before.
	evs, _ := v.Store.ListEvents(store.EventFilter{Actions: []string{store.ActionSecretReveal}, Env: "shared"})
	if len(evs) != 3 {
		t.Fatalf("audit events for shared: %d", len(evs))
	}
}

func TestRevealManyManyNames(t *testing.T) {
	v, _, _ := newTest(t)
	env, _ := v.Resolve("", "")
	const n = 1100 // beyond one 500-name query
	entries := make([]ImportEntry, n)
	names := make([]string, n)
	for i := range entries {
		names[i] = fmt.Sprintf("K%04d", i)
		entries[i] = ImportEntry{Name: names[i], Value: []byte("value-" + names[i])}
	}
	if _, err := v.Import(env, entries, ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	got, err := v.Reveal(env, names, "export")
	if err != nil || len(got) != n {
		t.Fatalf("named reveal: %d %v", len(got), err)
	}
	all, err := v.Reveal(env, nil, "export")
	if err != nil || len(all) != n {
		t.Fatalf("whole-environment reveal: %d %v", len(all), err)
	}
	for _, name := range names {
		if string(got[name]) != "value-"+name || string(all[name]) != "value-"+name {
			t.Fatalf("%s: %q / %q", name, got[name], all[name])
		}
	}
}

func TestRevealWipesPlaintextWhenFailing(t *testing.T) {
	v, _, db, _, e := unlockTest(t)
	// Corrupt B after A: decryption fails part way through the environment.
	sqlExec(t, db, `UPDATE secrets SET ciphertext = X'0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20' WHERE name = 'B'`)
	got, err := v.Reveal(e, nil, "show")
	if got != nil || !errors.Is(err, crypto.ErrDecrypt) {
		t.Fatalf("corrupted secret: %v %v", got, err)
	}

	// The helper itself wipes every value.
	a, b := []byte("alpha"), []byte("beta")
	wipeRevealed([]Revealed{{Values: map[string][]byte{"A": a}}, {Values: map[string][]byte{"B": b}}})
	if !bytes.Equal(a, make([]byte, 5)) || !bytes.Equal(b, make([]byte, 4)) {
		t.Fatalf("not wiped: %q %q", a, b)
	}
}

// The master key copies the Keychain hands to this package are wiped once used.
func TestMasterKeyBuffersWiped(t *testing.T) {
	v, a, k := newTest(t)
	spy := &spyKeys{Memory: k}
	v.Keys = spy
	env, _ := v.Resolve("", "")
	if err := v.Add(env, "TOKEN", []byte("long-enough-value"), Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Reveal(env, nil, "show"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Lock(nil); err != nil {
		t.Fatal(err)
	}
	if len(a.Reasons) != 1 || len(spy.given) < 2 {
		t.Fatalf("setup: %d reads", len(spy.given))
	}
	for i, b := range spy.given {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatalf("Keychain buffer %d still holds the encoded master key", i)
		}
	}
}

// ---- Import ----

func TestImportLargeBatchMatchesPerEntryClassification(t *testing.T) {
	v, a, _ := newTest(t)
	env, _ := v.Resolve("", "")
	const n = 1300 // spans several existence-check chunks
	var seed, entries []ImportEntry
	var skip []string
	want := ImportResult{}
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("K%04d", i)
		entries = append(entries, ImportEntry{Name: name, Value: []byte("new-" + name)})
		switch i % 4 {
		case 0: // exists, replaced
			seed = append(seed, ImportEntry{Name: name, Value: []byte("old-" + name)})
			want.Updated = append(want.Updated, name)
		case 1: // exists, skipped by key
			seed = append(seed, ImportEntry{Name: name, Value: []byte("old-" + name)})
			skip = append(skip, name)
			want.Skipped = append(want.Skipped, name)
		case 2: // absent, skipped by key
			skip = append(skip, name)
			want.Skipped = append(want.Skipped, name)
		default: // absent, added
			want.Added = append(want.Added, name)
		}
	}
	// Duplicates collapse, last value wins, first position kept.
	entries = append(entries, ImportEntry{Name: "K0003", Value: []byte("last-wins")})
	if _, err := v.Import(env, seed, ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	a.Reasons = nil
	res, err := v.Import(env, entries, ImportOptions{Overwrite: true, SkipKeys: skip})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(res, want) {
		t.Fatalf("classification differs:\n got %d/%d/%d\nwant %d/%d/%d", len(res.Added), len(res.Updated), len(res.Skipped), len(want.Added), len(want.Updated), len(want.Skipped))
	}
	if len(a.Reasons) != 1 || a.Reasons[0] != fmt.Sprintf("overwrite %d secrets in default/default", len(want.Updated)) {
		t.Fatalf("prompts %v", a.Reasons)
	}
	got, err := v.Reveal(env, nil, "export")
	if err != nil {
		t.Fatal(err)
	}
	if string(got["K0000"]) != "new-K0000" || string(got["K0001"]) != "old-K0001" || got["K0002"] != nil || string(got["K0003"]) != "last-wins" {
		t.Fatalf("values: %q %q %q %q", got["K0000"], got["K0001"], got["K0002"], got["K0003"])
	}
	// Without Overwrite the conflicts are listed and nothing changes.
	if _, err := v.Import(env, entries[:8], ImportOptions{}); err == nil || !strings.Contains(err.Error(), "K0000") {
		t.Fatalf("conflicts: %v", err)
	}
}

func TestImportDoesNotRetainCallerPlaintext(t *testing.T) {
	v, _, _ := newTest(t)
	env, _ := v.Resolve("", "")
	value := []byte("caller-owned-value")
	if _, err := v.Import(env, []ImportEntry{{Name: "K", Value: value}}, ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	if string(value) != "caller-owned-value" {
		t.Fatal("Import must leave the caller's buffer alone")
	}
	got, err := v.Reveal(env, []string{"K"}, "show")
	if err != nil || string(got["K"]) != "caller-owned-value" {
		t.Fatalf("round trip: %q %v", got, err)
	}
}

// The very first unlock of a database that has never stored a secret creates
// the master key inside the unlock; the grant must still carry its key id.
func TestFirstEverUnlockCreatesKeyAndGrant(t *testing.T) {
	v, a, _ := newTest(t)
	env, err := v.Resolve("", "")
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := v.KeyID(); id != "" {
		t.Fatalf("setup: key %q already exists", id)
	}
	env = policy(t, v, env, "1h")
	end, err := v.Unlock(env, "")
	if err != nil {
		t.Fatal(err)
	}
	until, err := v.UnlockedUntil(env)
	if err != nil || until == nil || !until.Equal(end) {
		t.Fatalf("not unlocked after the first unlock: %v %v", until, err)
	}
	a.Reasons = nil
	if err := v.Add(env, "K", []byte("value"), Options{}); err != nil {
		t.Fatal(err)
	}
	if got, err := v.Reveal(env, nil, "show"); err != nil || string(got["K"]) != "value" || len(a.Reasons) != 0 {
		t.Fatalf("reveal during the unlock: %q %v prompts %v", got, err, a.Reasons)
	}
}
