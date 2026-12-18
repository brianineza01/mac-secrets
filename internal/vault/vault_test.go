package vault

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/keychain"
	"github.com/brianineza/mac-secrets/internal/store"

	_ "modernc.org/sqlite"
)

func newTest(t *testing.T) (*Vault, *auth.Fake, *keychain.Memory) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "secrets.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	a := &auth.Fake{}
	k := keychain.NewMemory()
	return &Vault{Store: s, Keys: k, Auth: a, Service: "test"}, a, k
}

func TestAddRevealRequiresAuth(t *testing.T) {
	v, a, _ := newTest(t)
	env, err := v.Resolve("", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Add(env, "API_KEY", []byte("sk-live-123456"), Options{}); err != nil {
		t.Fatal(err)
	}
	if len(a.Reasons) != 0 {
		t.Fatalf("adding should not prompt, got %v", a.Reasons)
	}
	sec, _ := v.Store.GetSecret(env, "API_KEY")
	if sec.Hint != "sk-" {
		t.Errorf("hint = %q", sec.Hint)
	}
	if strings.Contains(string(sec.Ciphertext), "live") {
		t.Error("ciphertext contains plaintext")
	}

	got, err := v.Reveal(env, []string{"API_KEY"}, "show")
	if err != nil {
		t.Fatal(err)
	}
	if string(got["API_KEY"]) != "sk-live-123456" {
		t.Errorf("revealed %q", got["API_KEY"])
	}
	if len(a.Reasons) != 1 || a.Reasons[0] != `reveal secret "API_KEY" from default/default` {
		t.Errorf("auth reasons = %q", a.Reasons)
	}

	// a refused prompt reveals nothing
	a.Err = auth.ErrCanceled
	if got, err := v.Reveal(env, []string{"API_KEY"}, "copy"); !errors.Is(err, auth.ErrCanceled) || got != nil {
		t.Errorf("canceled reveal: %v %v", got, err)
	}
	evs, _ := v.Store.ListEvents(store.EventFilter{Actions: []string{store.ActionSecretReveal}})
	if len(evs) != 1 || evs[0].Detail != "show" {
		t.Errorf("reveal events = %+v", evs)
	}
}

func TestAddUpdateSetRemove(t *testing.T) {
	v, _, _ := newTest(t)
	env, _ := v.Resolve("", "")
	if err := v.Add(env, "K", []byte("one"), Options{}); err != nil {
		t.Fatal(err)
	}
	if err := v.Add(env, "K", []byte("two"), Options{}); !errors.Is(err, store.ErrExists) {
		t.Errorf("duplicate add: %v", err)
	}
	if err := v.Update(env, "missing", []byte("x"), Options{}); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("update missing: %v", err)
	}
	if err := v.Update(env, "K", []byte("updated\nvalue\n"), Options{NoHint: true}); err != nil {
		t.Fatal(err)
	}
	created, err := v.Set(env, "NEW", []byte("abcdefghij"), Options{})
	if err != nil || !created {
		t.Fatalf("set new: %v %v", created, err)
	}
	created, err = v.Set(env, "NEW", []byte("zzzzzzzzzz"), Options{})
	if err != nil || created {
		t.Fatalf("set existing: %v %v", created, err)
	}
	all, err := v.Reveal(env, nil, "export")
	if err != nil {
		t.Fatal(err)
	}
	if string(all["K"]) != "updated\nvalue\n" || string(all["NEW"]) != "zzzzzzzzzz" || len(all) != 2 {
		t.Errorf("reveal all = %q", all)
	}
	if err := v.Remove(env, "K"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Reveal(env, []string{"K"}, "show"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("reveal removed: %v", err)
	}
	if _, err := v.Reveal(env, []string{"bad key"}, "show"); err == nil {
		t.Error("invalid name accepted")
	}
}

func TestMasterKeyChecks(t *testing.T) {
	v, _, k := newTest(t)
	env, _ := v.Resolve("", "")
	id, created, err := v.Init()
	if err != nil || !created || !strings.HasPrefix(id, "master-key-") {
		t.Fatalf("init: %q %v %v", id, created, err)
	}
	if id2, created, _ := v.Init(); created || id2 != id {
		t.Errorf("second init created a new key")
	}
	v.Add(env, "K", []byte("value"), Options{})

	// wrong key in the Keychain
	k.Delete("test", id)
	k.Add("test", id, "", []byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="))
	if _, err := v.Reveal(env, []string{"K"}, "show"); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("wrong key: %v", err)
	}
	// missing key
	k.Delete("test", id)
	if _, err := v.Reveal(env, []string{"K"}, "show"); err == nil || !strings.Contains(err.Error(), "missing from the Keychain") {
		t.Errorf("missing key: %v", err)
	}
}

func TestCiphertextBoundToName(t *testing.T) {
	v, _, _ := newTest(t)
	env, _ := v.Resolve("", "")
	v.Add(env, "A", []byte("aaaa"), Options{})
	v.Add(env, "B", []byte("bbbb"), Options{})
	a, _ := v.Store.GetSecret(env, "A")
	// copy A's ciphertext into B: decryption of B must now fail
	v.Store.UpdateSecret(env, "B", a.Ciphertext, "")
	if _, err := v.Reveal(env, []string{"B"}, "show"); err == nil {
		t.Error("swapped ciphertext decrypted")
	}
}

func TestResolveAndUse(t *testing.T) {
	v, _, _ := newTest(t)
	v.Store.CreateProject("myapp", []string{"dev", "prod"})
	v.Store.CreateProject("solo", []string{"only"})

	if _, err := v.Resolve("myapp", ""); err == nil || !strings.Contains(err.Error(), "several environments") {
		t.Errorf("ambiguous env: %v", err)
	}
	if e, err := v.Resolve("solo", ""); err != nil || e.Name != "only" {
		t.Errorf("single env: %v %v", e, err)
	}
	if e, err := v.Use("myapp", "prod"); err != nil || e.Path() != "myapp/prod" {
		t.Fatalf("use: %v %v", e, err)
	}
	if e, _ := v.Resolve("", ""); e.Path() != "myapp/prod" {
		t.Errorf("resolve after use = %s", e.Path())
	}
	if e, _ := v.Resolve("", "dev"); e.Path() != "myapp/dev" {
		t.Errorf("env override = %s", e.Path())
	}
	// switching project keeps the env name when it exists there
	v.Store.CreateEnv("solo", "prod")
	if e, err := v.Use("solo", ""); err != nil || e.Path() != "solo/prod" {
		t.Errorf("use solo = %v %v", e.Path(), err)
	}
	if _, err := v.Use("nope", ""); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("use missing: %v", err)
	}

	v.Store.DeleteProject("solo")
	v.ForgetIfCurrent("solo", "")
	if _, err := v.Resolve("", ""); err == nil || !strings.Contains(err.Error(), "no project selected") {
		t.Errorf("after removing current project: %v", err)
	}
}

// gatedKeys blocks each Add until released, so two "processes" can both
// decide to create a master key before either records it.
type gatedKeys struct {
	*keychain.Memory
	added   chan struct{}
	release chan struct{}
}

func (g *gatedKeys) Add(service, account, label string, data []byte) error {
	if err := g.Memory.Add(service, account, label, data); err != nil {
		return err
	}
	g.added <- struct{}{}
	<-g.release
	return nil
}

func TestImport(t *testing.T) {
	v, a, _ := newTest(t)
	env, err := v.Resolve("", "")
	if err != nil {
		t.Fatal(err)
	}
	res, err := v.Import(env, []ImportEntry{
		{Name: "A", Value: []byte("one")},
		{Name: "B", Value: []byte("two-two-two")},
	}, ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Reasons) != 0 {
		t.Fatalf("new keys prompted: %v", a.Reasons)
	}
	if len(res.Added) != 2 {
		t.Fatalf("added = %v", res.Added)
	}
	sec, _ := v.Store.GetSecret(env, "B")
	if sec.Hint != "two" {
		t.Errorf("hint = %q", sec.Hint)
	}

	if _, err := v.Import(env, []ImportEntry{
		{Name: "A", Value: []byte("x")},
		{Name: "C", Value: []byte("y")},
	}, ImportOptions{}); err == nil || !strings.Contains(err.Error(), "A") {
		t.Fatalf("conflict: %v", err)
	}
	if _, err := v.Store.GetSecret(env, "C"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("conflict wrote C")
	}

	a.Reasons = nil
	res, err = v.Import(env, []ImportEntry{
		{Name: "A", Value: []byte("new")},
		{Name: "C", Value: []byte("y")},
	}, ImportOptions{Overwrite: true, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Reasons) != 0 || len(res.Updated) != 1 || len(res.Added) != 1 {
		t.Fatalf("dry run prompted or miscounted: reasons %v result %+v", a.Reasons, res)
	}
	got, err := v.Reveal(env, []string{"A"}, "show")
	if err != nil || string(got["A"]) != "one" {
		t.Fatalf("dry run wrote %q (%v)", got["A"], err)
	}

	a.Reasons = nil
	a.Err = auth.ErrCanceled
	if _, err := v.Import(env, []ImportEntry{
		{Name: "A", Value: []byte("new")},
		{Name: "C", Value: []byte("y")},
	}, ImportOptions{Overwrite: true}); !errors.Is(err, auth.ErrCanceled) {
		t.Fatalf("refused: %v", err)
	}
	if len(a.Reasons) != 1 || a.Reasons[0] != "overwrite 1 secret in default/default" {
		t.Fatalf("reasons = %q", a.Reasons)
	}
	if _, err := v.Store.GetSecret(env, "C"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("refused import wrote C")
	}
	a.Err = nil
	got, _ = v.Reveal(env, []string{"A"}, "show")
	if string(got["A"]) != "one" {
		t.Fatalf("refused import changed A to %q", got["A"])
	}

	a.Reasons = nil
	res, err = v.Import(env, []ImportEntry{
		{Name: "A", Value: []byte("new")},
		{Name: "C", Value: []byte("y")},
	}, ImportOptions{Overwrite: true, NoHint: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Reasons) != 1 || a.Reasons[0] != "overwrite 1 secret in default/default" {
		t.Fatalf("overwrite reasons = %q", a.Reasons)
	}
	if sec, _ := v.Store.GetSecret(env, "A"); sec.Hint != "" {
		t.Errorf("no-hint hint = %q", sec.Hint)
	}
	got, err = v.Reveal(env, nil, "export")
	if err != nil || string(got["A"]) != "new" || string(got["B"]) != "two-two-two" || string(got["C"]) != "y" {
		t.Fatalf("after overwrite: %v %v", got, err)
	}

	a.Reasons = nil
	res, err = v.Import(env, []ImportEntry{
		{Name: "A", Value: []byte("nope")},
		{Name: "D", Value: []byte("d")},
	}, ImportOptions{SkipExisting: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Reasons) != 0 || len(res.Skipped) != 1 || res.Skipped[0] != "A" || len(res.Added) != 1 {
		t.Fatalf("skip: reasons %v result %+v", a.Reasons, res)
	}
}

func TestImportSkipKeys(t *testing.T) {
	v, a, _ := newTest(t)
	env, err := v.Resolve("", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Import(env, []ImportEntry{
		{Name: "A", Value: []byte("a-old")},
		{Name: "B", Value: []byte("b-old")},
		{Name: "C", Value: []byte("c-old")},
	}, ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	entries := []ImportEntry{
		{Name: "A", Value: []byte("a-new")},
		{Name: "B", Value: []byte("b-new")},
		{Name: "C", Value: []byte("c-new")},
		{Name: "D", Value: []byte("d-new")},
		{Name: "E", Value: []byte("e-new")},
	}
	skip := []string{"A", "C", "E", "MISSING"}
	want := ImportResult{Added: []string{"D"}, Updated: []string{"B"}, Skipped: []string{"A", "C", "E"}}

	a.Reasons = nil
	res, err := v.Import(env, entries, ImportOptions{Overwrite: true, SkipKeys: skip, DryRun: true})
	if err != nil || !reflect.DeepEqual(res, want) || len(a.Reasons) != 0 {
		t.Fatalf("dry run: %+v %v reasons %q", res, err, a.Reasons)
	}
	if _, err := v.Store.GetSecret(env, "D"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("dry run wrote D")
	}

	res, err = v.Import(env, entries, ImportOptions{Overwrite: true, SkipKeys: skip})
	if err != nil || !reflect.DeepEqual(res, want) {
		t.Fatalf("import: %+v %v", res, err)
	}
	if len(a.Reasons) != 1 || a.Reasons[0] != "overwrite 1 secret in default/default" {
		t.Fatalf("reasons = %q", a.Reasons)
	}
	got, err := v.Reveal(env, nil, "export")
	if err != nil {
		t.Fatal(err)
	}
	if string(got["A"]) != "a-old" || string(got["B"]) != "b-new" || string(got["C"]) != "c-old" || string(got["D"]) != "d-new" || got["E"] != nil {
		t.Fatalf("after import: %q", got)
	}

	a.Reasons = nil
	res, err = v.Import(env, entries[:2], ImportOptions{SkipKeys: []string{"A", "B"}})
	if err != nil || len(res.Skipped) != 2 || len(a.Reasons) != 0 {
		t.Fatalf("skipping every conflict without overwrite: %+v %v reasons %q", res, err, a.Reasons)
	}
	if _, err := v.Import(env, entries[:2], ImportOptions{SkipKeys: []string{"A"}}); err == nil || !strings.Contains(err.Error(), "B") {
		t.Fatalf("an unskipped conflict still aborts: %v", err)
	}
}

func TestConcurrentFirstUseKeepsOneKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.db")
	keys := &gatedKeys{Memory: keychain.NewMemory(), added: make(chan struct{}, 2), release: make(chan struct{})}
	var vs []*Vault
	for range 2 {
		s, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		vs = append(vs, &Vault{Store: s, Keys: keys, Auth: &auth.Fake{}, Service: "test"})
	}
	env, _ := vs[0].Resolve("", "")
	errs := make(chan error, 2)
	for i, v := range vs {
		go func() { errs <- v.Add(env, fmt.Sprintf("K%d", i), []byte("value"), Options{}) }()
	}
	<-keys.added
	<-keys.added // both created a key before either was recorded
	close(keys.release)
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	got, err := vs[0].Reveal(env, nil, "export")
	if err != nil || len(got) != 2 {
		t.Fatalf("both secrets must decrypt with the surviving key: %v %v", got, err)
	}
	id, _ := vs[0].KeyID()
	if _, err := keys.Get("test", id); err != nil {
		t.Fatalf("winning key missing: %v", err)
	}
	if n := keys.Len(); n != 1 {
		t.Fatalf("keychain holds %d keys, want 1 (loser not cleaned up)", n)
	}
}

func TestMutationAuthentication(t *testing.T) {
	tests := []struct {
		name   string
		action func(*Vault, store.Env) error
	}{
		{"update", func(v *Vault, e store.Env) error { return v.Update(e, "A", []byte("changed"), Options{}) }},
		{"set existing", func(v *Vault, e store.Env) error { _, err := v.Set(e, "A", []byte("changed"), Options{}); return err }},
		{"remove multiple", func(v *Vault, e store.Env) error { return v.Remove(e, "A", "B") }},
		{"rename", func(v *Vault, e store.Env) error { return v.Rename(e, "A", "C") }},
		{"remove environment", func(v *Vault, e store.Env) error { return v.RemoveEnv(e.Project, e.Name) }},
		{"remove project", func(v *Vault, e store.Env) error { return v.RemoveProject(e.Project) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, a, _ := newTest(t)
			e, _ := v.Resolve("", "")
			if err := v.Add(e, "A", []byte("first value"), Options{}); err != nil {
				t.Fatal(err)
			}
			if _, err := v.Set(e, "B", []byte("second value"), Options{}); err != nil {
				t.Fatal(err)
			}
			if len(a.Reasons) != 0 {
				t.Fatalf("new secrets prompted: %v", a.Reasons)
			}
			before, err := v.Store.ListSecrets(e, false)
			if err != nil {
				t.Fatal(err)
			}
			events, err := v.Store.ListEvents(store.EventFilter{})
			if err != nil {
				t.Fatal(err)
			}
			a.Err = auth.ErrCanceled
			if err := tt.action(v, e); !errors.Is(err, auth.ErrCanceled) {
				t.Fatalf("cancel: %v", err)
			}
			if len(a.Reasons) != 1 {
				t.Fatalf("cancel prompts: %v", a.Reasons)
			}
			after, err := v.Store.ListSecrets(e, false)
			if err != nil {
				t.Fatal(err)
			}
			nextEvents, err := v.Store.ListEvents(store.EventFilter{})
			if err != nil {
				t.Fatal(err)
			}
			// The only new event is the refused prompt itself.
			if !reflect.DeepEqual(before, after) || len(nextEvents) != len(events)+1 || !reflect.DeepEqual(events, nextEvents[:len(events)]) {
				t.Fatal("canceled operation changed data or events")
			}
			denied := nextEvents[len(events)]
			if denied.Action != store.ActionAuthDenied || denied.Auth != "denied" || denied.Project != e.Project ||
				denied.Detail != a.Reasons[0]+": "+auth.ErrCanceled.Error() {
				t.Fatalf("denied event %+v", denied)
			}
			a.Err = nil
			a.Reasons = nil
			if err := tt.action(v, e); err != nil {
				t.Fatal(err)
			}
			if len(a.Reasons) != 1 {
				t.Fatalf("success prompts: %v", a.Reasons)
			}
		})
	}
	t.Run("empty removals", func(t *testing.T) {
		v, a, _ := newTest(t)
		if err := v.RemoveEnv("default", "default"); err != nil {
			t.Fatal(err)
		}
		if err := v.RemoveProject("default"); err != nil {
			t.Fatal(err)
		}
		if len(a.Reasons) != 0 {
			t.Fatalf("empty removal prompted: %v", a.Reasons)
		}
	})
}

func TestRenameRebindsAndRecordsHistory(t *testing.T) {
	v, a, _ := newTest(t)
	e, _ := v.Resolve("", "")
	if err := v.Add(e, "OLD", []byte("secret value"), Options{}); err != nil {
		t.Fatal(err)
	}
	old, _ := v.Store.GetSecret(e, "OLD")
	if err := v.Add(e, "EXISTS", []byte("another"), Options{}); err != nil {
		t.Fatal(err)
	}
	if err := v.Rename(e, "MISSING", "NEW"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if err := v.Rename(e, "OLD", "EXISTS"); !errors.Is(err, store.ErrExists) {
		t.Fatalf("conflict: %v", err)
	}
	if err := v.Rename(e, "OLD", "NEW"); err != nil {
		t.Fatal(err)
	}
	if len(a.Reasons) != 1 {
		t.Fatalf("prompts: %v", a.Reasons)
	}
	if _, err := v.Store.GetSecret(e, "OLD"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("old: %v", err)
	}
	renamed, err := v.Store.GetSecret(e, "NEW")
	if err != nil {
		t.Fatal(err)
	}
	if renamed.ID != old.ID || !renamed.CreatedAt.Equal(old.CreatedAt) || renamed.Hint != old.Hint || renamed.UpdatedAt.Before(old.UpdatedAt) {
		t.Fatalf("metadata: before %+v after %+v", old, renamed)
	}
	got, err := v.Reveal(e, []string{"NEW"}, "show")
	if err != nil || string(got["NEW"]) != "secret value" {
		t.Fatalf("reveal: %q %v", got, err)
	}
	for name, detail := range map[string]string{"OLD": "to NEW", "NEW": "from OLD"} {
		events, err := v.Store.ListEvents(store.EventFilter{Secret: name, Actions: []string{store.ActionSecretRename}})
		if err != nil || len(events) != 1 || events[0].Detail != detail {
			t.Fatalf("events %s: %+v %v", name, events, err)
		}
	}
	if err := v.Store.UpdateSecret(e, "NEW", old.Ciphertext, old.Hint); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Reveal(e, []string{"NEW"}, "show"); err == nil {
		t.Fatal("old ciphertext decrypted under new name")
	}
}

func TestRevealAuditFailClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.db")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	v := &Vault{Store: s, Keys: keychain.NewMemory(), Auth: &auth.Fake{}, Service: "test"}
	env, err := v.Resolve("", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Add(env, "A", []byte("alpha"), Options{}); err != nil {
		t.Fatal(err)
	}
	if err := v.Add(env, "B", []byte("beta"), Options{}); err != nil {
		t.Fatal(err)
	}
	dsn := (&url.URL{Scheme: "file", Path: path, RawQuery: "_busy_timeout=5000"}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TRIGGER block_reveal BEFORE INSERT ON events
		WHEN NEW.action = 'secret.reveal'
		BEGIN SELECT RAISE(ABORT, 'reveal blocked'); END`)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	got, err := v.Reveal(env, []string{"A", "B"}, "show")
	if err == nil || got != nil {
		t.Fatalf("blocked reveal returned %q, %v", got, err)
	}
	if !strings.Contains(err.Error(), "reveal blocked") {
		t.Fatalf("err = %v", err)
	}
	evs, lerr := v.Store.ListEvents(store.EventFilter{Actions: []string{store.ActionSecretReveal}})
	if lerr != nil {
		t.Fatal(lerr)
	}
	if len(evs) != 0 {
		t.Fatalf("reveal events kept: %+v", evs)
	}
}

func TestRevealForcedAlwaysPromptsDuringTimedUnlock(t *testing.T) {
	v, a, _, _, env := unlockTest(t)
	env = policy(t, v, env, "30m")
	if _, err := v.Unlock(env, ""); err != nil {
		t.Fatal(err)
	}
	before := len(a.Reasons)
	if _, err := v.Reveal(env, []string{"A"}, "show"); err != nil {
		t.Fatal(err)
	}
	if len(a.Reasons) != before {
		t.Fatal("normal reveal prompted while unlocked")
	}
	for range 2 {
		values, err := v.RevealForced(env, []string{"A"}, "share")
		if err != nil || string(values["A"]) != "value-A" {
			t.Fatal(values, err)
		}
		before++
		if len(a.Reasons) != before || !strings.Contains(a.Reasons[before-1], "share secret") {
			t.Fatal(a.Reasons)
		}
	}
	a.Err = auth.ErrCanceled
	if values, err := v.RevealForced(env, []string{"A"}, "share"); !errors.Is(err, auth.ErrCanceled) || values != nil {
		t.Fatal("fresh auth cancellation did not fail closed", values, err)
	}
}

func TestRevealForcedMultipleAndWholeEnvironment(t *testing.T) {
	for _, tc := range []struct {
		name, purpose, reason string
		names                 []string
	}{
		{"named", "share", "share 2 secrets from default/default", []string{"A", "B"}},
		{"all", "share", "share all secrets from default/default", nil},
		{"all-ui", "ui-share", "share all secrets from default/default", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, a, _, _, env := unlockTest(t)
			env = policy(t, v, env, "30m")
			if _, err := v.Unlock(env, ""); err != nil {
				t.Fatal(err)
			}
			a.Reasons = nil
			values, err := v.RevealForced(env, tc.names, tc.purpose)
			if err != nil || len(values) != 2 || string(values["A"]) != "value-A" || string(values["B"]) != "value-B" {
				t.Fatalf("values = %q, err = %v", values, err)
			}
			if !reflect.DeepEqual(a.Reasons, []string{tc.reason}) {
				t.Fatalf("auth reasons = %q", a.Reasons)
			}
			// Fresh auth must still fail closed after a successful forced reveal.
			a.Err = auth.ErrCanceled
			if values, err := v.RevealForced(env, tc.names, tc.purpose); values != nil || !errors.Is(err, auth.ErrCanceled) {
				t.Fatalf("canceled forced reveal = %q, %v", values, err)
			}
		})
	}
}

func TestRevealForcedEmptyEnvironmentDoesNotPrompt(t *testing.T) {
	v, a, _ := newTest(t)
	env, err := v.Resolve("", "")
	if err != nil {
		t.Fatal(err)
	}
	a.Err = auth.ErrCanceled // An unnecessary prompt would fail the call.
	for _, names := range [][]string{nil, {}} {
		values, err := v.RevealForced(env, names, "share")
		if err != nil || values == nil || len(values) != 0 || len(a.Reasons) != 0 {
			t.Fatalf("empty environment = %q, %v; prompts = %q", values, err, a.Reasons)
		}
	}
}
