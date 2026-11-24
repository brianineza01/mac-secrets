package vault

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/keychain"
	"github.com/brianineza/mac-secrets/internal/store"
)

func unlockTest(t *testing.T) (*Vault, *auth.Fake, *sql.DB, *time.Time, store.Env) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secrets.db")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	a := &auth.Fake{}
	v := &Vault{Store: s, Keys: keychain.NewMemory(), Auth: a, Service: "test"}
	e, err := v.Resolve("", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"A", "B"} {
		if err := v.Add(e, name, []byte("value-"+name), Options{}); err != nil {
			t.Fatal(err)
		}
	}
	dsn := (&url.URL{Scheme: "file", Path: path, RawQuery: "_busy_timeout=5000"}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return v, a, db, &now, e
}

func policy(t *testing.T, v *Vault, e store.Env, raw string) store.Env {
	t.Helper()
	e, err := v.SetUnlockPolicy(e, raw)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func reveal(t *testing.T, v *Vault, e store.Env, purpose string) {
	t.Helper()
	got, err := v.Reveal(e, []string{"A"}, purpose)
	if err != nil || string(got["A"]) != "value-A" {
		t.Fatalf("%s: %q %v", purpose, got, err)
	}
}

func sqlExec(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatal(err)
	}
}

func grantCount(t *testing.T, db *sql.DB, active bool) int {
	t.Helper()
	q := `SELECT COUNT(*) FROM unlocks`
	if active {
		q += ` WHERE revoked_at IS NULL`
	}
	var n int
	if err := db.QueryRow(q).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestReadUnlockLifecycle(t *testing.T) {
	v, a, db, now, e := unlockTest(t)
	for _, purpose := range []string{"show", "copy", "export", "run", "shell", "inject", "ui-show", "ui-copy", "ui-export"} {
		reveal(t, v, e, purpose)
	}
	if len(a.Reasons) != 9 || grantCount(t, db, false) != 0 {
		t.Fatalf("always: %v", a.Reasons)
	}
	e = policy(t, v, e, "1h30m")
	a.Reasons = nil
	reveal(t, v, e, "show")
	if !reflect.DeepEqual(a.Reasons, []string{"unlock default/default for 1h30m (reads only)"}) {
		t.Fatal(a.Reasons)
	}
	for _, purpose := range []string{"show", "copy", "export", "run", "shell", "inject", "ui-show", "ui-copy", "ui-export"} {
		reveal(t, v, e, purpose)
	}
	if len(a.Reasons) != 1 || grantCount(t, db, false) != 1 {
		t.Fatalf("timed: %v", a.Reasons)
	}
	until, err := v.UnlockedUntil(e)
	if err != nil || until == nil || !until.Equal(now.Add(90*time.Minute)) {
		t.Fatalf("until %v %v", until, err)
	}
	events, err := v.Store.ListEvents(store.EventFilter{Actions: []string{store.ActionSecretReveal}, Limit: 9})
	if err != nil || len(events) != 9 {
		t.Fatalf("events: %+v %v", events, err)
	}
	for _, event := range events {
		if !strings.HasSuffix(event.Detail, " (unlocked)") {
			t.Fatal(event)
		}
	}
	unlocks, _ := v.Store.ListEvents(store.EventFilter{Actions: []string{store.ActionEnvUnlock}})
	if len(unlocks) != 1 || unlocks[0].Detail != "until "+until.Local().Format(time.RFC3339)+", requested by show" {
		t.Fatal(unlocks)
	}
	*now = *until // expiry is exclusive
	if until, err := v.UnlockedUntil(e); err != nil || until != nil {
		t.Fatalf("expired: %v %v", until, err)
	}
	reveal(t, v, e, "export")
	if len(a.Reasons) != 2 || grantCount(t, db, true) != 1 {
		t.Fatalf("expiry: %v", a.Reasons)
	}
}

func TestRefusedUnlockCreatesNothing(t *testing.T) {
	v, a, db, _, e := unlockTest(t)
	e = policy(t, v, e, "1h")
	a.Reasons = nil
	a.Err = auth.ErrCanceled
	for _, manual := range []bool{false, true} {
		if manual {
			if _, err := v.Unlock(e, ""); !errors.Is(err, auth.ErrCanceled) {
				t.Fatal(err)
			}
		} else {
			got, err := v.Reveal(e, nil, "show")
			if got != nil || !errors.Is(err, auth.ErrCanceled) {
				t.Fatalf("%q %v", got, err)
			}
		}
	}
	if grantCount(t, db, false) != 0 {
		t.Fatal("grant after refused authentication")
	}
	events, _ := v.Store.ListEvents(store.EventFilter{Actions: []string{store.ActionEnvUnlock, store.ActionSecretReveal}})
	if len(events) != 0 || len(a.Reasons) != 2 {
		t.Fatalf("events %+v, prompts %v", events, a.Reasons)
	}
}

func TestMutationsStillAuthenticateWhileUnlocked(t *testing.T) {
	mutations := map[string]func(*Vault, store.Env) error{
		"update":       func(v *Vault, e store.Env) error { return v.Update(e, "A", []byte("new"), Options{}) },
		"set-existing": func(v *Vault, e store.Env) error { _, err := v.Set(e, "A", []byte("new"), Options{}); return err },
		"remove":       func(v *Vault, e store.Env) error { return v.Remove(e, "A", "B") },
		"rename":       func(v *Vault, e store.Env) error { return v.Rename(e, "A", "NEW") },
		"overwrite": func(v *Vault, e store.Env) error {
			_, err := v.Import(e, []ImportEntry{{Name: "A", Value: []byte("new")}}, ImportOptions{Overwrite: true})
			return err
		},
		"environment": func(v *Vault, e store.Env) error { return v.RemoveEnv(e.Project, e.Name) },
		"project":     func(v *Vault, e store.Env) error { return v.RemoveProject(e.Project) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			v, a, _, _, e := unlockTest(t)
			e = policy(t, v, e, "1h")
			reveal(t, v, e, "show")
			a.Reasons = nil
			a.Err = auth.ErrCanceled
			if err := mutate(v, e); !errors.Is(err, auth.ErrCanceled) {
				t.Fatalf("refused mutation: %v", err)
			}
			sec, err := v.Store.GetSecret(e, "A")
			if err != nil || sec.Name != "A" {
				t.Fatalf("mutation landed: %+v %v", sec, err)
			}
			a.Err = nil
			if err := mutate(v, e); err != nil {
				t.Fatal(err)
			}
			if len(a.Reasons) != 2 {
				t.Fatal(a.Reasons)
			}
		})
	}
}

func TestManualUnlockPolicyAndLock(t *testing.T) {
	v, a, db, now, e := unlockTest(t)
	if _, err := v.Unlock(e, "1m"); err == nil || !strings.Contains(err.Error(), "asks for Touch ID on every read") || len(a.Reasons) != 0 {
		t.Fatalf("always: %v %v", err, a.Reasons)
	}
	old := e // callers can hold an environment resolved before the policy change
	e = policy(t, v, e, "1h")
	for _, duration := range []string{"2h", "always", "59s", "0", "1.5s"} {
		before := len(a.Reasons)
		if _, err := v.Unlock(e, duration); err == nil || len(a.Reasons) != before {
			t.Fatalf("invalid duration %s: %v", duration, err)
		}
	}
	end, err := v.Unlock(old, "30m")
	if err != nil || !end.Equal(now.Add(30*time.Minute)) {
		t.Fatalf("manual %v %v", end, err)
	}
	if _, err := v.Unlock(e, ""); err != nil {
		t.Fatal(err)
	}
	if len(a.Reasons) != 3 || grantCount(t, db, true) != 1 || grantCount(t, db, false) != 2 {
		t.Fatalf("manual %v", a.Reasons)
	}
	unlocks, _ := v.Store.ListEvents(store.EventFilter{Actions: []string{store.ActionEnvUnlock}})
	if len(unlocks) != 2 || !strings.HasSuffix(unlocks[1].Detail, "requested by manual") {
		t.Fatal(unlocks)
	}
	a.Reasons = nil
	locked, err := v.Lock(&e)
	if err != nil || !reflect.DeepEqual(locked, []string{e.Path()}) || len(a.Reasons) != 0 {
		t.Fatalf("lock %v %v %v", locked, err, a.Reasons)
	}
	if locked, err = v.Lock(&e); err != nil || len(locked) != 0 {
		t.Fatalf("second lock %v %v", locked, err)
	}
	reveal(t, v, e, "show")
	other, err := v.Store.CreateEnv(e.Project, "other")
	if err != nil {
		t.Fatal(err)
	}
	other = policy(t, v, other, "1h")
	if _, err := v.Unlock(other, ""); err != nil {
		t.Fatal(err)
	}
	a.Reasons = nil
	locked, err = v.Lock(nil)
	if err != nil || !reflect.DeepEqual(locked, []string{e.Path(), other.Path()}) || len(a.Reasons) != 0 || grantCount(t, db, true) != 0 {
		t.Fatalf("lock all %v %v %v", locked, err, a.Reasons)
	}
	reveal(t, v, e, "show")
	a.Reasons = nil
	a.Err = auth.ErrCanceled
	if _, err := v.SetUnlockPolicy(e, "always"); !errors.Is(err, auth.ErrCanceled) {
		t.Fatal(err)
	}
	if until, _ := v.UnlockedUntil(e); until == nil {
		t.Fatal("refused policy revoked grant")
	}
	a.Err = nil
	e = policy(t, v, e, "30m")
	if len(a.Reasons) != 2 || a.Reasons[1] != "change unlock policy of default/default to 30m" {
		t.Fatal(a.Reasons)
	}
	if until, _ := v.UnlockedUntil(e); until != nil {
		t.Fatal("policy did not revoke")
	}
	events, _ := v.Store.ListEvents(store.EventFilter{Actions: []string{store.ActionEnvPolicy}, Env: e.Name})
	if len(events) != 2 || events[1].Detail != "1h -> 30m" {
		t.Fatal(events)
	}
}

func TestForgedOrInvalidUnlockRequiresPrompt(t *testing.T) {
	for _, name := range []string{"wrong MAC", "edited expiry", "edited start", "edited id", "edited environment", "foreign database", "shorter policy", "clock rollback"} {
		t.Run(name, func(t *testing.T) {
			v, a, db, now, e := unlockTest(t)
			e = policy(t, v, e, "1h")
			if _, err := v.Unlock(e, "30m"); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "wrong MAC":
				sqlExec(t, db, `UPDATE unlocks SET mac=zeroblob(32)`)
			case "edited expiry":
				sqlExec(t, db, `UPDATE unlocks SET expires_at=?`, now.Add(45*time.Minute).Format(time.RFC3339))
			case "edited start":
				sqlExec(t, db, `UPDATE unlocks SET granted_at=?`, now.Add(-time.Minute).Format(time.RFC3339))
			case "edited id":
				sqlExec(t, db, `UPDATE unlocks SET id=id+20`)
			case "edited environment":
				other, err := v.Store.CreateEnv(e.Project, "other")
				if err != nil {
					t.Fatal(err)
				}
				other = policy(t, v, other, "1h")
				if err := v.Add(other, "A", []byte("value-A"), Options{}); err != nil {
					t.Fatal(err)
				}
				sqlExec(t, db, `UPDATE unlocks SET environment_id=?`, other.ID)
				e = other
			case "foreign database":
				foreign, _, otherDB, _, other := unlockTest(t)
				other = policy(t, foreign, other, "1h")
				if _, err := foreign.Unlock(other, "30m"); err != nil {
					t.Fatal(err)
				}
				var id, envID int64
				var start, end string
				var mac []byte
				if err := otherDB.QueryRow(`SELECT id, environment_id, granted_at, expires_at, mac FROM unlocks`).Scan(&id, &envID, &start, &end, &mac); err != nil {
					t.Fatal(err)
				}
				sqlExec(t, db, `DELETE FROM unlocks`)
				sqlExec(t, db, `INSERT INTO unlocks(id, environment_id, granted_at, expires_at, mac) VALUES(?,?,?,?,?)`, id, envID, start, end, mac)
			case "shorter policy":
				sqlExec(t, db, `UPDATE environments SET unlock_ttl_seconds=60 WHERE id=?`, e.ID)
			case "clock rollback":
				*now = now.Add(-time.Second)
			}
			a.Reasons = nil
			if until, err := v.UnlockedUntil(e); err != nil || until != nil {
				t.Fatalf("invalid grant active: %v %v", until, err)
			}
			a.Err = auth.ErrCanceled
			if got, err := v.Reveal(e, nil, "show"); got != nil || !errors.Is(err, auth.ErrCanceled) || len(a.Reasons) != 1 {
				t.Fatalf("forged reveal %q %v %v", got, err, a.Reasons)
			}
			a.Err = nil
			reveal(t, v, e, "show")
			if len(a.Reasons) != 2 {
				t.Fatal(a.Reasons)
			}
		})
	}
}

func TestTimedRevealAuditIsAtomic(t *testing.T) {
	for _, blocked := range []string{store.ActionEnvUnlock, store.ActionSecretReveal} {
		t.Run(blocked, func(t *testing.T) {
			v, _, db, _, e := unlockTest(t)
			e = policy(t, v, e, "1h")
			sqlExec(t, db, fmt.Sprintf(`CREATE TRIGGER block_read BEFORE INSERT ON events WHEN NEW.action='%s' BEGIN SELECT RAISE(ABORT, 'blocked'); END`, blocked))
			got, err := v.Reveal(e, nil, "export")
			if got != nil || err == nil {
				t.Fatalf("audit failure %q %v", got, err)
			}
			if grantCount(t, db, false) != 0 {
				t.Fatal("grant committed without reveal audit")
			}
			events, err := v.Store.ListEvents(store.EventFilter{Actions: []string{store.ActionEnvUnlock, store.ActionSecretReveal}})
			if err != nil || len(events) != 0 {
				t.Fatalf("partial audit %+v %v", events, err)
			}
		})
	}
}

type unlockBarrier struct {
	entered chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

func (a *unlockBarrier) Authenticate(string) error {
	a.calls.Add(1)
	a.entered <- struct{}{}
	<-a.release
	return nil
}
func (a *unlockBarrier) Status() (auth.Status, error) { return auth.Status{Available: true}, nil }

func TestConcurrentTimedReads(t *testing.T) {
	v, _, db, _, e := unlockTest(t)
	e = policy(t, v, e, "1h")
	a := &unlockBarrier{entered: make(chan struct{}, 2), release: make(chan struct{})}
	v.Auth = a
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			got, err := v.Reveal(e, nil, "run")
			if err == nil && len(got) != 2 {
				err = fmt.Errorf("wrong values: %q", got)
			}
			errs <- err
		}()
	}
	for range 2 {
		select {
		case <-a.entered:
		case <-time.After(5 * time.Second):
			close(a.release)
			t.Fatal("reads did not both reach authentication")
		}
	}
	close(a.release)
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if a.calls.Load() != 2 || grantCount(t, db, true) != 1 {
		t.Fatal("concurrent grants corrupted")
	}
	if until, err := v.UnlockedUntil(e); err != nil || until == nil {
		t.Fatalf("grant invalid after race %v %v", until, err)
	}
}

type authFunc func(string) error

func (f authFunc) Authenticate(reason string) error { return f(reason) }
func (f authFunc) Status() (auth.Status, error)     { return auth.Status{Available: true}, nil }

func TestPolicyRaceDuringUnlockFailsClosed(t *testing.T) {
	v, _, db, _, e := unlockTest(t)
	e = policy(t, v, e, "1h")
	v.Auth = authFunc(func(string) error {
		sqlExec(t, db, `UPDATE environments SET unlock_ttl_seconds=60 WHERE id=?`, e.ID)
		return nil
	})
	got, err := v.Reveal(e, nil, "show")
	if got != nil || err == nil || !strings.Contains(err.Error(), "policy changed") || grantCount(t, db, false) != 0 {
		t.Fatalf("race: %q %v", got, err)
	}
}

func TestGrantRecheckedAtRevealCommit(t *testing.T) {
	for _, change := range []string{"expiry", "lock", "policy", "MAC"} {
		t.Run(change, func(t *testing.T) {
			v, _, db, now, e := unlockTest(t)
			e = policy(t, v, e, "1h")
			if _, err := v.Unlock(e, ""); err != nil {
				t.Fatal(err)
			}
			access, err := v.unlockAuth(false)
			if err != nil {
				t.Fatal(err)
			}
			if until, err := v.Store.UnlockedUntil(e, access); err != nil || until == nil {
				t.Fatalf("precheck %v %v", until, err)
			}
			switch change {
			case "expiry":
				*now = now.Add(time.Hour)
			case "lock":
				if _, err := v.Lock(&e); err != nil {
					t.Fatal(err)
				}
			case "policy":
				sqlExec(t, db, `UPDATE environments SET unlock_ttl_seconds=60 WHERE id=?`, e.ID)
			case "MAC":
				sqlExec(t, db, `UPDATE unlocks SET mac=zeroblob(32)`)
			}
			if err := v.Store.RecordReveal(e, access, []string{"A"}, "show", false, 0); err == nil {
				t.Fatal("stale authorization committed")
			}
			events, err := v.Store.ListEvents(store.EventFilter{Actions: []string{store.ActionSecretReveal}})
			if err != nil || len(events) != 0 {
				t.Fatalf("unauthorized reveal events: %+v %v", events, err)
			}
		})
	}
}

func TestSilentReadStillFailsClosedOnAuditFailure(t *testing.T) {
	v, a, db, _, e := unlockTest(t)
	e = policy(t, v, e, "1h")
	if _, err := v.Unlock(e, ""); err != nil {
		t.Fatal(err)
	}
	a.Reasons = nil
	sqlExec(t, db, `CREATE TRIGGER block_silent_read BEFORE INSERT ON events WHEN NEW.action='secret.reveal' BEGIN SELECT RAISE(ABORT, 'blocked'); END`)
	got, err := v.Reveal(e, nil, "export")
	if got != nil || err == nil || len(a.Reasons) != 0 {
		t.Fatalf("audit: %q %v %v", got, err, a.Reasons)
	}
}
