package store

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "nested", "secrets.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	clock := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s.Now = func() time.Time { clock = clock.Add(time.Second); return clock }
	return s
}

func actions(t *testing.T, s *Store, f EventFilter) []string {
	t.Helper()
	evs, err := s.ListEvents(f)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range evs {
		a := e.Action
		if e.Secret != "" {
			a += ":" + e.Secret
		}
		out = append(out, a)
	}
	return out
}

func TestBootstrapAndPermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetEnv(DefaultName, DefaultName); err != nil {
		t.Fatalf("default env missing: %v", err)
	}
	if v, _, _ := s.GetMeta(MetaCurrentProject); v != DefaultName {
		t.Fatalf("current project = %q", v)
	}
	// deleting the default project must not resurrect it on reopen
	if err := s.DeleteProject(DefaultName); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if ps, _ := s.ListProjects(); len(ps) != 0 {
		t.Fatalf("default project re-created: %+v", ps)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("db mode = %v, want 0600", fi.Mode().Perm())
	}
}

func TestProjectsAndEnvs(t *testing.T) {
	s := openTest(t)
	p, err := s.CreateProject("myapp", []string{"dev", "staging", "prod", "dev"})
	if err != nil {
		t.Fatal(err)
	}
	if p.EnvCount != 3 {
		t.Errorf("EnvCount = %d", p.EnvCount)
	}
	if _, err := s.CreateProject("myapp", nil); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate project: %v", err)
	}
	if _, err := s.CreateProject("bad name", nil); err == nil {
		t.Error("invalid project name accepted")
	}
	if _, err := s.CreateEnv("myapp", "dev"); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate env: %v", err)
	}
	if _, err := s.CreateEnv("nope", "dev"); !errors.Is(err, ErrNotFound) {
		t.Errorf("env in missing project: %v", err)
	}
	if _, err := s.CreateEnv("myapp", "qa"); err != nil {
		t.Fatal(err)
	}
	envs, _ := s.ListEnvs("myapp")
	var names []string
	for _, e := range envs {
		names = append(names, e.Name)
	}
	if !slices.Equal(names, []string{"dev", "prod", "qa", "staging"}) {
		t.Errorf("envs = %v", names)
	}
	if _, err := s.GetEnv("myapp", "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing env: %v", err)
	}
	if err := s.DeleteEnv("myapp", "qa"); err != nil {
		t.Fatal(err)
	}
	ps, _ := s.ListProjects()
	if len(ps) != 2 || ps[1].Name != "myapp" || ps[1].EnvCount != 3 {
		t.Errorf("projects = %+v", ps)
	}
}

func TestSecretLifecycle(t *testing.T) {
	s := openTest(t)
	s.CreateProject("myapp", []string{"dev", "prod"})
	dev, _ := s.GetEnv("myapp", "dev")
	prod, _ := s.GetEnv("myapp", "prod")

	if err := s.InsertSecret(dev, "API_KEY", []byte("ct1"), "sk-"); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertSecret(dev, "API_KEY", []byte("ct2"), "sk-"); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate insert: %v", err)
	}
	if err := s.InsertSecret(dev, "bad key", nil, ""); err == nil {
		t.Error("invalid secret name accepted")
	}
	// same name in another env is independent
	if err := s.InsertSecret(prod, "API_KEY", []byte("prod"), ""); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateSecret(dev, "MISSING", []byte("x"), ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("update missing: %v", err)
	}
	if err := s.UpdateSecret(dev, "API_KEY", []byte("ct3"), "pk-"); err != nil {
		t.Fatal(err)
	}
	sec, err := s.GetSecret(dev, "API_KEY")
	if err != nil {
		t.Fatal(err)
	}
	if string(sec.Ciphertext) != "ct3" || sec.Hint != "pk-" || !sec.UpdatedAt.After(sec.CreatedAt) || sec.DeletedAt != nil {
		t.Errorf("after update: %+v", sec)
	}

	if err := s.RemoveSecret(dev, "API_KEY"); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveSecret(dev, "API_KEY"); !errors.Is(err, ErrNotFound) {
		t.Errorf("double remove: %v", err)
	}
	if _, err := s.GetSecret(dev, "API_KEY"); !errors.Is(err, ErrNotFound) {
		t.Errorf("get removed: %v", err)
	}
	if live, _ := s.ListSecrets(dev, false); len(live) != 0 {
		t.Errorf("active secrets after remove: %+v", live)
	}
	all, _ := s.ListSecrets(dev, true)
	if len(all) != 1 || all[0].DeletedAt == nil || all[0].Ciphertext != nil || all[0].Hint != "" {
		t.Errorf("soft-deleted row should keep metadata only: %+v", all)
	}

	// re-adding after removal creates a fresh row
	if err := s.InsertSecret(dev, "API_KEY", []byte("ct4"), "new"); err != nil {
		t.Fatal(err)
	}
	all, _ = s.ListSecrets(dev, true)
	if len(all) != 2 || all[0].DeletedAt != nil || all[1].DeletedAt == nil {
		t.Errorf("active row should sort before removed one: %+v", all)
	}

	got := actions(t, s, EventFilter{Project: "myapp", Env: "dev", Secret: "API_KEY"})
	want := []string{"secret.add:API_KEY", "secret.update:API_KEY", "secret.remove:API_KEY", "secret.add:API_KEY"}
	if !slices.Equal(got, want) {
		t.Errorf("history = %v, want %v", got, want)
	}
	if n, _ := s.CountSecrets(); n != 2 {
		t.Errorf("CountSecrets = %d", n)
	}
}

func TestDeleteProjectLogsRemovals(t *testing.T) {
	s := openTest(t)
	s.CreateProject("myapp", []string{"dev"})
	dev, _ := s.GetEnv("myapp", "dev")
	s.InsertSecret(dev, "A", []byte("x"), "")
	s.InsertSecret(dev, "B", []byte("x"), "")
	if err := s.DeleteProject("myapp"); err != nil {
		t.Fatal(err)
	}
	got := actions(t, s, EventFilter{Project: "myapp"})
	want := []string{"project.create", "env.create", "secret.add:A", "secret.add:B", "secret.remove:A", "secret.remove:B", "env.remove", "project.remove"}
	if !slices.Equal(got, want) {
		t.Errorf("events = %v, want %v", got, want)
	}
	if n, _ := s.CountSecrets(); n != 0 {
		t.Errorf("secrets left after project removal: %d", n)
	}
	if got := actions(t, s, EventFilter{Project: "myapp", Limit: 2}); !slices.Equal(got, want[6:]) {
		t.Errorf("limit: %v", got)
	}
	if got := actions(t, s, EventFilter{Actions: []string{ActionSecretAdd}}); len(got) != 2 {
		t.Errorf("action filter: %v", got)
	}
}

func TestEventsAppendOnly(t *testing.T) {
	s := openTest(t)
	if _, err := s.db.Exec(`UPDATE events SET action = 'x'`); err == nil {
		t.Error("events update allowed")
	}
	if _, err := s.db.Exec(`DELETE FROM events`); err == nil {
		t.Error("events delete allowed")
	}
}

func TestMetaAndTimes(t *testing.T) {
	s := openTest(t)
	if _, ok, _ := s.GetMeta("nope"); ok {
		t.Error("missing meta reported present")
	}
	if err := s.SetMetas(map[string]string{"a": "1", "b": "2"}); err != nil {
		t.Fatal(err)
	}
	s.SetMeta("a", "3")
	if v, _, _ := s.GetMeta("a"); v != "3" {
		t.Errorf("a = %q", v)
	}
	p, _ := s.CreateProject("timed", nil)
	if p.CreatedAt.Year() != 2026 {
		t.Errorf("created at = %v", p.CreatedAt)
	}
}

func TestValidName(t *testing.T) {
	for _, ok := range []string{"a", "API_KEY", "my.app-1"} {
		if !ValidName(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "bad key", "a/b", "ü"} {
		if ValidName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSecureDeleteEnabled(t *testing.T) {
	s := openTest(t)
	var on int
	if err := s.db.QueryRow(`PRAGMA secure_delete`).Scan(&on); err != nil || on != 1 {
		t.Fatalf("secure_delete = %d, %v", on, err)
	}
}

func TestURIMetacharactersInPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "odd ?name=x#frag%41.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	env, _ := s.GetEnv(DefaultName, DefaultName)
	if err := s.InsertSecret(env, "K", []byte("ct"), ""); err != nil {
		t.Fatal(err)
	}
	// foreign keys must be on: removing the env cascades to its secrets
	if err := s.DeleteEnv(DefaultName, DefaultName); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.CountSecrets(); n != 0 {
		t.Fatalf("orphaned secrets after env removal: %d (pragmas not applied?)", n)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "odd ?name=x#frag%41.db") {
			t.Errorf("database opened at the wrong path: %s", e.Name())
		}
	}
	if fi, err := os.Stat(path); err != nil || fi.Size() == 0 {
		t.Fatalf("requested file unused: %v", err)
	}
}

func TestExistingFilePermissionsTightened(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing.db")
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		os.Chmod(p, 0o644)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v, want 0600", filepath.Base(p), fi.Mode().Perm())
		}
	}
}

func TestStaleEnvIdentityRejected(t *testing.T) {
	s := openTest(t)
	old, err := s.CreateEnv(DefaultName, "prod")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteEnv(DefaultName, "prod"); err != nil {
		t.Fatal(err)
	}
	next, _ := s.CreateEnv(DefaultName, "dev")
	if next.ID != old.ID {
		t.Logf("row id not reused (%d vs %d); check still applies", old.ID, next.ID)
	}
	if err := s.InsertSecret(old, "K", []byte("ct"), ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("write through stale env: %v", err)
	}
	if err := s.UpdateSecret(old, "K", []byte("ct"), ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update through stale env: %v", err)
	}
	if err := s.RemoveSecret(old, "K"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("remove through stale env: %v", err)
	}
	if secs, _ := s.ListSecrets(next, true); len(secs) != 0 {
		t.Fatalf("stale write landed in %s: %+v", next.Path(), secs)
	}
}

func TestImportSecretsAtomic(t *testing.T) {
	s := openTest(t)
	env, err := s.GetEnv(DefaultName, DefaultName)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InsertSecret(env, "A", []byte("old"), "old"); err != nil {
		t.Fatal(err)
	}
	err = s.ImportSecrets(env, []ImportItem{
		{Name: "A", Ciphertext: []byte("new"), Hint: "new", Update: true},
		{Name: "B", Ciphertext: []byte("b"), Hint: "b"},
	}, "via paste")
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.GetSecret(env, "A")
	if err != nil || string(got.Ciphertext) != "new" || got.Hint != "new" {
		t.Fatalf("A = %+v %v", got, err)
	}
	if got, err := s.GetSecret(env, "B"); err != nil || string(got.Ciphertext) != "b" {
		t.Fatalf("B = %+v %v", got, err)
	}
	want := []string{"secret.update:A", "secret.add:B"}
	gotActs := actions(t, s, EventFilter{Actions: []string{ActionSecretUpdate, ActionSecretAdd}})
	// bootstrap and the earlier insert also logged an add; keep the tail.
	if len(gotActs) < 2 || !slices.Equal(gotActs[len(gotActs)-2:], want) {
		t.Fatalf("events = %v", gotActs)
	}

	evs, err := s.ListEvents(EventFilter{Actions: []string{ActionSecretUpdate, ActionSecretAdd}})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range evs[len(evs)-2:] {
		if e.Detail != "via paste" {
			t.Errorf("event %s:%s detail = %q", e.Action, e.Secret, e.Detail)
		}
	}

	before, _ := s.GetSecret(env, "A")
	err = s.ImportSecrets(env, []ImportItem{
		{Name: "C", Ciphertext: []byte("c"), Hint: ""},
		{Name: "C", Ciphertext: []byte("c2"), Hint: ""},
	}, "")
	if !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate insert: %v", err)
	}
	if _, err := s.GetSecret(env, "C"); !errors.Is(err, ErrNotFound) {
		t.Fatal("rolled-back name was stored")
	}
	if got, _ := s.GetSecret(env, "A"); string(got.Ciphertext) != string(before.Ciphertext) {
		t.Fatal("failed batch changed A")
	}

	stale := env
	stale.ID = env.ID + 1000
	if err := s.ImportSecrets(stale, []ImportItem{{Name: "Z", Ciphertext: []byte("z")}}, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stale env: %v", err)
	}
	if _, err := s.GetSecret(env, "Z"); !errors.Is(err, ErrNotFound) {
		t.Fatal("stale import stored Z")
	}
}

func TestInstallMasterKeyOnce(t *testing.T) {
	s := openTest(t)
	id, ok, err := s.InstallMasterKey("first", "c1")
	if err != nil || !ok || id != "first" {
		t.Fatalf("first install: %q %v %v", id, ok, err)
	}
	id, ok, err = s.InstallMasterKey("second", "c2")
	if err != nil || ok || id != "first" {
		t.Fatalf("second install: %q %v %v", id, ok, err)
	}
	if v, _, _ := s.GetMeta(MetaKeyCheck); v != "c1" {
		t.Fatalf("key check overwritten: %q", v)
	}
}

func TestConcurrentFirstOpen(t *testing.T) {
	if os.Getenv("MAC_SECRETS_OPEN_RACE") == "1" {
		s, err := Open(os.Getenv("MAC_SECRETS_OPEN_PATH"))
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
		return
	}
	path := filepath.Join(t.TempDir(), "secrets.db")
	var wg sync.WaitGroup
	var mu sync.Mutex
	var errs []error
	record := func(err error) {
		if err != nil {
			mu.Lock()
			errs = append(errs, err)
			mu.Unlock()
		}
	}
	start := make(chan struct{})
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			s, err := Open(path)
			if err != nil {
				record(err)
				return
			}
			s.Close()
		}()
	}
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			cmd := exec.Command(os.Args[0], "-test.run=^TestConcurrentFirstOpen$", "-test.count=1")
			cmd.Env = append(os.Environ(), "MAC_SECRETS_OPEN_RACE=1", "MAC_SECRETS_OPEN_PATH="+path)
			out, err := cmd.CombinedOutput()
			if err != nil {
				record(fmt.Errorf("%w: %s", err, out))
			}
		}()
	}
	close(start)
	wg.Wait()
	for _, err := range errs {
		t.Error(err)
	}
	if t.Failed() {
		return
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var version int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != len(migrations) {
		t.Fatalf("schema version %d, err %v", version, err)
	}
	ps, err := s.ListProjects()
	if err != nil || len(ps) != 1 || ps[0].Name != DefaultName {
		t.Fatalf("projects %+v %v", ps, err)
	}
	envs, err := s.ListEnvs(DefaultName)
	if err != nil || len(envs) != 1 || envs[0].Name != DefaultName {
		t.Fatalf("envs %+v %v", envs, err)
	}
	if v, ok, err := s.GetMeta(metaBootstrapped); err != nil || !ok || v != "1" {
		t.Fatalf("bootstrapped %q ok=%v %v", v, ok, err)
	}
	evs, err := s.ListEvents(EventFilter{Actions: []string{ActionProjectCreate}})
	if err != nil || len(evs) != 1 {
		t.Fatalf("project.create events %+v %v", evs, err)
	}
}
