package store

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openAt(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	clock := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s.Now = func() time.Time { clock = clock.Add(time.Second); return clock }
	return s
}

func fileContains(t *testing.T, path string, needle []byte) bool {
	t.Helper()
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Contains(b, needle)
}

// ---- CE-2 / CE-9: ids are never reused, stale handles are rejected ----

func TestRowIDsNeverReused(t *testing.T) {
	s := openTest(t)
	projA, err := s.CreateProject("proj-a", []string{"prod"})
	if err != nil {
		t.Fatal(err)
	}
	envA, err := s.GetEnv("proj-a", "prod")
	if err != nil {
		t.Fatal(err)
	}
	// proj-a/prod holds the highest ids. Removing it frees them for plain
	// INTEGER PRIMARY KEY tables.
	if err := s.DeleteProject("proj-a"); err != nil {
		t.Fatal(err)
	}
	projB, err := s.CreateProject("proj-b", []string{"staging"})
	if err != nil {
		t.Fatal(err)
	}
	envB, err := s.GetEnv("proj-b", "staging")
	if err != nil {
		t.Fatal(err)
	}
	if projB.ID == projA.ID {
		t.Fatalf("project id %d reused", projB.ID)
	}
	if envB.ID == envA.ID {
		t.Fatalf("environment id %d reused", envB.ID)
	}
	if projB.ID <= projA.ID || envB.ID <= envA.ID {
		t.Fatalf("ids must only grow: project %d -> %d, env %d -> %d", projA.ID, projB.ID, envA.ID, envB.ID)
	}
	// Same for an environment created in an existing project.
	e1, err := s.CreateEnv("proj-b", "extra")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteEnv("proj-b", "extra"); err != nil {
		t.Fatal(err)
	}
	e2, err := s.CreateEnv("proj-b", "extra")
	if err != nil {
		t.Fatal(err)
	}
	if e2.ID <= e1.ID {
		t.Fatalf("env id %d reused or went backwards after %d", e2.ID, e1.ID)
	}
}

// A database created before the counters existed must pick up above its own
// rows, and must not hand out a deleted row's id either.
func TestRowIDsNeverReusedOnMigratedDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v1.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		migrations[0],
		`PRAGMA user_version=1`,
		`INSERT INTO meta VALUES('bootstrapped','1'),('key_id','old-key')`,
		`INSERT INTO projects VALUES(7,'old','2026-01-01T00:00:00Z')`,
		`INSERT INTO environments VALUES(9,7,'prod','2026-01-01T00:00:00Z')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	s := openAt(t, path)
	if _, ok, _ := s.GetMeta(metaNextEnvID); ok {
		t.Fatal("counter should not exist before the first create")
	}
	e, err := s.CreateEnv("old", "new")
	if err != nil {
		t.Fatal(err)
	}
	if e.ID != 10 {
		t.Fatalf("first id after migration = %d, want 10 (above the existing 9)", e.ID)
	}
	if err := s.DeleteEnv("old", "new"); err != nil {
		t.Fatal(err)
	}
	e2, err := s.CreateEnv("old", "again")
	if err != nil {
		t.Fatal(err)
	}
	if e2.ID != 11 {
		t.Fatalf("id after delete = %d, want 11 (10 must not come back)", e2.ID)
	}
	// Deleting the pre-existing highest row must not free its id either.
	if err := s.DeleteEnv("old", "again"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteEnv("old", "prod"); err != nil {
		t.Fatal(err)
	}
	e3, err := s.CreateEnv("old", "last")
	if err != nil {
		t.Fatal(err)
	}
	if e3.ID != 12 {
		t.Fatalf("id = %d, want 12", e3.ID)
	}
}

func TestStaleHandleToRecreatedSameNameEnvRejected(t *testing.T) {
	s := openTest(t)
	old, err := s.CreateEnv(DefaultName, "prod")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteEnv(DefaultName, "prod"); err != nil {
		t.Fatal(err)
	}
	fresh, err := s.CreateEnv(DefaultName, "prod") // same project, same name
	if err != nil {
		t.Fatal(err)
	}
	if fresh.ID == old.ID {
		t.Fatalf("env id %d reused", fresh.ID)
	}
	assertStaleRejected(t, s, old, fresh)
}

// With ids reused (a database from before the counter, or a lost counter) the
// creation time alone must still tell the two environments apart.
func TestStaleHandleRejectedEvenWithReusedID(t *testing.T) {
	s := openTest(t)
	old, err := s.CreateEnv(DefaultName, "prod")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteEnv(DefaultName, "prod"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DELETE FROM meta WHERE key = ?`, metaNextEnvID); err != nil {
		t.Fatal(err)
	}
	fresh, err := s.CreateEnv(DefaultName, "prod")
	if err != nil {
		t.Fatal(err)
	}
	if fresh.ID != old.ID {
		t.Fatalf("setup: wanted the id %d to be reused, got %d", old.ID, fresh.ID)
	}
	assertStaleRejected(t, s, old, fresh)
}

func assertStaleRejected(t *testing.T, s *Store, old, fresh Env) {
	t.Helper()
	if err := s.InsertSecret(old, "K", []byte("ct"), ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("insert through stale handle: %v", err)
	}
	if err := s.ImportSecrets(old, []ImportItem{{Name: "K", Ciphertext: []byte("ct")}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("import through stale handle: %v", err)
	}
	if err := s.DeleteEnvChecked(old); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete through stale handle: %v", err)
	}
	if err := s.SetUnlockPolicy(old, 3600); !errors.Is(err, ErrNotFound) {
		t.Fatalf("policy through stale handle: %v", err)
	}
	if _, err := s.UnlockedUntil(old, UnlockAuth{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unlock status through stale handle: %v", err)
	}
	if _, err := s.UnlockStates([]Env{old}, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("batch unlock status through stale handle: %v", err)
	}
	if secs, _ := s.ListSecrets(fresh, true); len(secs) != 0 {
		t.Fatalf("stale write landed in the new environment: %+v", secs)
	}
	// The live environment is untouched and still usable.
	cur, err := s.GetEnv(fresh.Project, fresh.Name)
	if err != nil || cur.ID != fresh.ID {
		t.Fatalf("live env: %+v %v", cur, err)
	}
	if err := s.InsertSecret(cur, "K", []byte("ct"), ""); err != nil {
		t.Fatalf("write through the live handle: %v", err)
	}
}

func TestStaleProjectHandleCannotDeleteNamesake(t *testing.T) {
	s := openTest(t)
	old, err := s.CreateProject("p", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteProject("p"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DELETE FROM meta WHERE key = ?`, metaNextProjectID); err != nil {
		t.Fatal(err)
	}
	fresh, err := s.CreateProject("p", nil)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.ID != old.ID {
		t.Fatalf("setup: wanted the id %d to be reused, got %d", old.ID, fresh.ID)
	}
	if err := s.DeleteProjectChecked(old, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stale project handle deleted a namesake: %v", err)
	}
	if _, err := s.GetProject("p"); err != nil {
		t.Fatal(err)
	}
}

// ---- CE-5: WAL residue ----

var marker = []byte("WAL-RESIDUE-MARKER-0123456789-abcdefghijklmnopqrstuvwxyz")

func assertNoResidue(t *testing.T, path string, what string) {
	t.Helper()
	for _, p := range []string{path + "-wal", path} {
		if fileContains(t, p, marker) {
			t.Fatalf("%s: ciphertext survives in %s", what, filepath.Base(p))
		}
	}
}

func TestWALResidueClearedAfterWipes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.db")
	s := openAt(t, path)
	env, err := s.CreateEnv(DefaultName, "work")
	if err != nil {
		t.Fatal(err)
	}
	put := func(name string) {
		t.Helper()
		if err := s.InsertSecret(env, name, append(bytes.Clone(marker), name...), "abc"); err != nil {
			t.Fatal(err)
		}
		// Sanity: a plain insert leaves the ciphertext in the log, which is the
		// state the wipes below have to clean up.
		if !fileContains(t, path+"-wal", marker) {
			t.Fatal("test setup: marker not in the WAL after insert")
		}
	}

	put("REMOVED")
	if err := s.RemoveSecrets(env, "REMOVED"); err != nil {
		t.Fatal(err)
	}
	assertNoResidue(t, path, "RemoveSecrets")

	put("UPDATED")
	if err := s.UpdateSecret(env, "UPDATED", []byte("replacement"), "xyz"); err != nil {
		t.Fatal(err)
	}
	assertNoResidue(t, path, "UpdateSecret")

	put("RENAMED")
	if err := s.RenameSecret(env, "RENAMED", "RENAMED2", func([]byte) ([]byte, error) { return []byte("rebound"), nil }); err != nil {
		t.Fatal(err)
	}
	assertNoResidue(t, path, "RenameSecret")

	// Import that replaces a value.
	put("IMPORTED")
	if err := s.ImportSecrets(env, []ImportItem{{Name: "IMPORTED", Ciphertext: []byte("new"), Update: true}}); err != nil {
		t.Fatal(err)
	}
	assertNoResidue(t, path, "ImportSecrets update")

	// Removing the environment (current handle: counts changed above).
	cur, err := s.GetEnv(env.Project, env.Name)
	if err != nil {
		t.Fatal(err)
	}
	put2 := func() {
		if err := s.InsertSecret(cur, "GONE", append(bytes.Clone(marker), "GONE"...), ""); err != nil {
			t.Fatal(err)
		}
	}
	put2()
	cur, _ = s.GetEnv(env.Project, env.Name)
	if err := s.DeleteEnvChecked(cur); err != nil {
		t.Fatal(err)
	}
	assertNoResidue(t, path, "DeleteEnvChecked")

	// And the whole project.
	if _, err := s.CreateProject("doomed", []string{"x"}); err != nil {
		t.Fatal(err)
	}
	denv, _ := s.GetEnv("doomed", "x")
	if err := s.InsertSecret(denv, "K", marker, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteProject("doomed"); err != nil {
		t.Fatal(err)
	}
	assertNoResidue(t, path, "DeleteProject")

	// The database is still fully usable on the same connection afterwards.
	if _, err := s.GetSecret(cur, "x"); !errors.Is(err, ErrNotFound) {
		// cur was deleted, so this must be not-found rather than a driver error
		t.Fatalf("after checkpoints: %v", err)
	}
	var mode string
	if err := s.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal_mode %q %v", mode, err)
	}
	var busy int
	if err := s.db.QueryRow(`PRAGMA busy_timeout`).Scan(&busy); err != nil || busy != 5000 {
		t.Fatalf("busy_timeout not restored after the checkpoint: %d %v", busy, err)
	}
}

// ---- CE-1: revoking a grant is tamper-evident ----

func timedEnv(t *testing.T, s *Store) (Env, UnlockAuth) {
	t.Helper()
	env, err := s.CreateEnv(DefaultName, "timed")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetUnlockPolicy(env, 3600); err != nil {
		t.Fatal(err)
	}
	env, err = s.GetEnv(env.Project, env.Name)
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{7}, 32)
	return env, UnlockAuth{KeyID: "kid", Key: key}
}

func TestRevokedGrantCannotBeRevivedByEditingRevokedAt(t *testing.T) {
	for name, revoke := range map[string]func(*Store, Env, UnlockAuth) error{
		"Lock": func(s *Store, e Env, a UnlockAuth) error { _, err := s.Lock(&e, a); return err },
		"LockAll": func(s *Store, e Env, a UnlockAuth) error {
			_, err := s.Lock(nil, a)
			return err
		},
		"SetUnlockPolicy": func(s *Store, e Env, a UnlockAuth) error { return s.SetUnlockPolicy(e, 1800) },
		"replaced by a newer grant": func(s *Store, e Env, a UnlockAuth) error {
			_, err := s.GrantUnlock(e, a, 600, "test")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := openTest(t)
			env, a := timedEnv(t, s)
			if _, err := s.GrantUnlock(env, a, 3600, "test"); err != nil {
				t.Fatal(err)
			}
			if until, err := s.UnlockedUntil(env, a); err != nil || until == nil {
				t.Fatalf("setup: not unlocked: %v %v", until, err)
			}
			if err := revoke(s, env, a); err != nil {
				t.Fatal(err)
			}
			cur, err := s.GetEnv(env.Project, env.Name)
			if err != nil {
				t.Fatal(err)
			}
			if name == "replaced by a newer grant" {
				// The new grant is valid; only the replaced one must be dead.
				if _, err := s.db.Exec(`UPDATE unlocks SET revoked_at = NULL WHERE revoked_at IS NOT NULL`); err != nil {
					t.Fatal(err)
				}
				grants, err := s.ActiveGrantsByEnv([]int64{cur.ID})
				if err != nil || len(grants[cur.ID]) != 2 {
					t.Fatalf("setup: %v %v", grants, err)
				}
				until, err := s.UnlockedUntil(cur, a)
				if err != nil || until == nil || until.After(s.Now().Add(11*time.Minute)) {
					t.Fatalf("the revived 1h grant must not count: until %v %v", until, err)
				}
				return
			}
			if until, _ := s.UnlockedUntil(cur, a); until != nil {
				t.Fatalf("still unlocked after %s: %v", name, until)
			}
			// The attack: clear revoked_at directly in the database.
			if _, err := s.db.Exec(`UPDATE unlocks SET revoked_at = NULL`); err != nil {
				t.Fatal(err)
			}
			if until, err := s.UnlockedUntil(cur, a); err != nil || until != nil {
				t.Fatalf("grant revived by UPDATE unlocks SET revoked_at = NULL after %s: %v %v", name, until, err)
			}
			states, err := s.UnlockStates([]Env{cur}, func() (UnlockAuth, error) { return a, nil })
			if err != nil || states[cur.ID].Until != nil {
				t.Fatalf("batch status revived: %+v %v", states[cur.ID], err)
			}
			var n int
			if err := s.db.QueryRow(`SELECT COUNT(*) FROM unlocks WHERE length(mac) > 0 AND id IN (SELECT id FROM unlocks WHERE environment_id = ?) AND granted_at < ?`, cur.ID, formatTime(s.Now())).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 0 {
				t.Fatalf("%d revoked grants keep their MAC", n)
			}
		})
	}
}

func TestRevokedMACIsWipedFromDatabaseAndWAL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.db")
	s := openAt(t, path)
	env, a := timedEnv(t, s)
	if _, err := s.GrantUnlock(env, a, 3600, "test"); err != nil {
		t.Fatal(err)
	}
	var mac []byte
	if err := s.db.QueryRow(`SELECT mac FROM unlocks WHERE environment_id = ?`, env.ID).Scan(&mac); err != nil || len(mac) != 32 {
		t.Fatalf("mac %x %v", mac, err)
	}
	if !fileContains(t, path+"-wal", mac) && !fileContains(t, path, mac) {
		t.Fatal("test setup: the grant MAC is in neither the WAL nor the database file")
	}
	if _, err := s.Lock(&env, a); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path + "-wal", path} {
		if fileContains(t, p, mac) {
			t.Fatalf("revoked grant MAC still present in %s", filepath.Base(p))
		}
	}
}

// ---- migration 3 ----

func TestMigration3PartialIndex(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v2.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range migrations[:2] {
		if _, err := db.Exec(m); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`PRAGMA user_version=2`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	s := openAt(t, path) // applies migration 3
	has := func() bool {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='unlocks_active_env_idx'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	if !has() {
		t.Fatal("index missing after migrating a v2 database")
	}
	var version int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != 3 {
		t.Fatalf("version %d %v", version, err)
	}
	// Re-running the migration SQL, or reopening, is a no-op.
	if _, err := s.db.Exec(migrations[2]); err != nil {
		t.Fatalf("migration 3 is not idempotent: %v", err)
	}
	s.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	// The grant lookup must be served by the partial index.
	rows, err := s2.db.Query(`EXPLAIN QUERY PLAN SELECT id, granted_at, expires_at, revoked_at, mac FROM unlocks WHERE environment_id=? AND revoked_at IS NULL`, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	if !strings.Contains(strings.Join(plan, "; "), "unlocks_active_env_idx") {
		t.Fatalf("active grant lookup does not use the partial index: %v", plan)
	}
}

// ---- new read paths ----

func seedSecrets(t *testing.T, s *Store, env Env, n int) {
	t.Helper()
	items := make([]ImportItem, n)
	for i := range items {
		items[i] = ImportItem{Name: fmt.Sprintf("KEY_%04d", i), Ciphertext: bytes.Repeat([]byte{byte(i)}, 64), Hint: "hnt"}
	}
	if err := s.ImportSecrets(env, items); err != nil {
		t.Fatal(err)
	}
}

func TestListSecretMetasOmitsCiphertext(t *testing.T) {
	s := openTest(t)
	env, _ := s.GetEnv(DefaultName, DefaultName)
	seedSecrets(t, s, env, 3)
	if err := s.RemoveSecret(env, "KEY_0001"); err != nil {
		t.Fatal(err)
	}
	for _, removed := range []bool{false, true} {
		full, err := s.ListSecrets(env, removed)
		if err != nil {
			t.Fatal(err)
		}
		metas, err := s.ListSecretMetas(env, removed)
		if err != nil {
			t.Fatal(err)
		}
		if len(full) != len(metas) || (removed && len(metas) != 3) || (!removed && len(metas) != 2) {
			t.Fatalf("removed=%v: %d full vs %d metas", removed, len(full), len(metas))
		}
		for i := range full {
			m := metas[i]
			want := full[i]
			want.Ciphertext = nil
			if m.Ciphertext != nil {
				t.Fatalf("meta carries ciphertext: %+v", m)
			}
			if fmt.Sprint(m) != fmt.Sprint(want) {
				t.Fatalf("meta %d differs from the full row:\n%+v\n%+v", i, m, want)
			}
		}
	}
}

func TestGetActiveSecretsByNames(t *testing.T) {
	s := openTest(t)
	env, _ := s.GetEnv(DefaultName, DefaultName)
	const n = 1300 // spans three 500-name chunks
	seedSecrets(t, s, env, n)
	if err := s.RemoveSecret(env, "KEY_0007"); err != nil {
		t.Fatal(err)
	}
	var names []string
	for i := 0; i < n; i++ {
		names = append(names, fmt.Sprintf("KEY_%04d", i))
	}
	names = append(names, "MISSING", "KEY_0001") // a missing and a repeated name
	got, err := s.GetActiveSecretsByNames(env, names)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != n-1 {
		t.Fatalf("got %d secrets, want %d", len(got), n-1)
	}
	if _, ok := got["KEY_0007"]; ok {
		t.Fatal("removed secret returned")
	}
	if _, ok := got["MISSING"]; ok {
		t.Fatal("phantom secret")
	}
	one, err := s.GetSecret(env, "KEY_1234")
	if err != nil {
		t.Fatal(err)
	}
	if g := got["KEY_1234"]; g.ID != one.ID || !bytes.Equal(g.Ciphertext, one.Ciphertext) || g.Hint != one.Hint {
		t.Fatalf("bulk row differs from GetSecret: %+v vs %+v", g, one)
	}
	metas, err := s.ActiveSecretMetasByNames(env, names)
	if err != nil || len(metas) != n-1 || metas["KEY_1234"].Ciphertext != nil {
		t.Fatalf("metas: %d %v", len(metas), err)
	}
	if none, err := s.GetActiveSecretsByNames(env, nil); err != nil || len(none) != 0 {
		t.Fatalf("empty: %v %v", none, err)
	}
	other, _ := s.CreateEnv(DefaultName, "other")
	if cross, err := s.GetActiveSecretsByNames(other, names); err != nil || len(cross) != 0 {
		t.Fatalf("names leaked across environments: %d %v", len(cross), err)
	}
}

func TestListAllEnvsAndUnlockStates(t *testing.T) {
	s := openTest(t)
	for _, p := range []string{"alpha", "beta"} {
		if _, err := s.CreateProject(p, []string{"dev", "prod"}); err != nil {
			t.Fatal(err)
		}
	}
	all, err := s.ListAllEnvs()
	if err != nil {
		t.Fatal(err)
	}
	want, _ := s.ListEnvs("")
	if fmt.Sprint(all) != fmt.Sprint(want) || len(all) != 5 { // default/default + 4
		t.Fatalf("ListAllEnvs differs from ListEnvs(\"\"): %+v vs %+v", all, want)
	}
	byProject, err := s.ListAllEnvsByProject()
	if err != nil {
		t.Fatal(err)
	}
	alpha, _ := s.GetProject("alpha")
	if envs := byProject[alpha.ID]; len(envs) != 2 || envs[0].Name != "dev" || envs[1].Name != "prod" {
		t.Fatalf("alpha: %+v", envs)
	}

	// Timed environments get grants; one of them is unlocked.
	a := UnlockAuth{KeyID: "kid", Key: bytes.Repeat([]byte{9}, 32)}
	devA, _ := s.GetEnv("alpha", "dev")
	prodB, _ := s.GetEnv("beta", "prod")
	for _, e := range []Env{devA, prodB} {
		if err := s.SetUnlockPolicy(e, 3600); err != nil {
			t.Fatal(err)
		}
	}
	devA, _ = s.GetEnv("alpha", "dev")
	prodB, _ = s.GetEnv("beta", "prod")
	until, err := s.GrantUnlock(devA, a, 1800, "test")
	if err != nil {
		t.Fatal(err)
	}
	grants, err := s.ActiveGrantsByEnv([]int64{devA.ID, prodB.ID})
	if err != nil || len(grants[devA.ID]) != 1 || len(grants[prodB.ID]) != 0 {
		t.Fatalf("grants: %+v %v", grants, err)
	}

	calls := 0
	all, _ = s.ListAllEnvs()
	states, err := s.UnlockStates(all, func() (UnlockAuth, error) { calls++; return a, nil })
	if err != nil || calls != 1 || len(states) != len(all) {
		t.Fatalf("states: %d calls %d %v", len(states), calls, err)
	}
	for _, e := range all {
		single, err := s.UnlockedUntil(e, a)
		if err != nil {
			t.Fatal(err)
		}
		got := states[e.ID].Until
		if (single == nil) != (got == nil) || (single != nil && !single.Equal(*got)) {
			t.Fatalf("%s: batch %v vs single %v", e.Path(), got, single)
		}
	}
	if got := states[devA.ID].Until; got == nil || !got.Equal(until) {
		t.Fatalf("alpha/dev: %v want %v", got, until)
	}
	if states[prodB.ID].Until != nil || states[prodB.ID].Env.UnlockTTLSeconds != 3600 {
		t.Fatalf("beta/prod: %+v", states[prodB.ID])
	}

	// No timed environment: auth is never asked for.
	calls = 0
	d, _ := s.GetEnv(DefaultName, DefaultName)
	if _, err := s.UnlockStates([]Env{d}, func() (UnlockAuth, error) { calls++; return a, nil }); err != nil || calls != 0 {
		t.Fatalf("auth called %d times for an always-prompt environment: %v", calls, err)
	}
	// A wrong key leaves everything locked.
	bad := UnlockAuth{KeyID: "kid", Key: bytes.Repeat([]byte{1}, 32)}
	states, err = s.UnlockStates(all, func() (UnlockAuth, error) { return bad, nil })
	if err != nil || states[devA.ID].Until != nil {
		t.Fatalf("grant verified with the wrong key: %+v %v", states[devA.ID], err)
	}
	// Auth errors propagate.
	boom := errors.New("keychain down")
	if _, err := s.UnlockStates(all, func() (UnlockAuth, error) { return UnlockAuth{}, boom }); !errors.Is(err, boom) {
		t.Fatalf("auth error: %v", err)
	}
}

func TestBatchedAuditEvents(t *testing.T) {
	s := openTest(t)
	env, _ := s.GetEnv(DefaultName, DefaultName)
	seedSecrets(t, s, env, 50)
	var names []string
	for i := 0; i < 50; i++ {
		names = append(names, fmt.Sprintf("KEY_%04d", i))
	}
	if err := s.RemoveSecrets(env, names...); err != nil {
		t.Fatal(err)
	}
	evs, err := s.ListEvents(EventFilter{Actions: []string{ActionSecretAdd, ActionSecretRemove}})
	if err != nil || len(evs) != 100 {
		t.Fatalf("%d events %v", len(evs), err)
	}
	for i, ev := range evs {
		want := ActionSecretAdd
		if i >= 50 {
			want = ActionSecretRemove
		}
		if ev.Action != want || ev.Secret != names[i%50] {
			t.Fatalf("event %d: %+v", i, ev)
		}
	}
	// A failure part way rolls every event back.
	seedSecretsNamed := func() {
		if err := s.ImportSecrets(env, []ImportItem{{Name: "A", Ciphertext: []byte("x")}, {Name: "B", Ciphertext: []byte("x")}}); err != nil {
			t.Fatal(err)
		}
	}
	seedSecretsNamed()
	before, _ := s.ListEvents(EventFilter{})
	if err := s.RemoveSecrets(env, "A", "MISSING", "B"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	after, _ := s.ListEvents(EventFilter{})
	if len(after) != len(before) {
		t.Fatalf("partial removal logged %d events", len(after)-len(before))
	}
	if _, err := s.GetSecret(env, "A"); err != nil {
		t.Fatalf("A removed by a rolled-back batch: %v", err)
	}
}
