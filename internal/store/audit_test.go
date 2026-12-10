package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func testAudit() *Audit {
	return &Audit{
		Channel: "cli", User: "alice", UID: "501", Host: "mac", Command: "run", Flags: "--env=dev",
		ExecPath: "/usr/bin/env", ExecArgv: []string{"env", "-0"}, Output: "environment of /usr/bin/env",
		Cwd: "/tmp/work", PID: 42, PPID: 41, Parents: []Process{{41, "/bin/zsh"}, {40, "/Applications/Terminal.app"}},
		TTY: "/dev/ttys001", SSHClient: "10.0.0.2 5555", Executable: "/usr/local/bin/mac-secrets", Version: "1.2.3",
	}
}

func countRows(t *testing.T, s *Store, table string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestAuditRecordedOncePerInvocation(t *testing.T) {
	s := openTest(t)
	base := countRows(t, s, "invocations")
	if base != 0 {
		t.Fatalf("bootstrap wrote %d invocations without an audit context", base)
	}
	env, err := s.GetEnv(DefaultName, DefaultName)
	if err != nil {
		t.Fatal(err)
	}
	a := testAudit()
	s.SetAudit(a)
	a.Command = "mutated after SetAudit" // SetAudit must copy
	for _, n := range []string{"A", "B"} {
		if err := s.InsertSecret(env, n, []byte{1}, ""); err != nil {
			t.Fatal(err)
		}
	}
	if got := countRows(t, s, "invocations"); got != 1 {
		t.Fatalf("invocations = %d, want 1 shared by both events", got)
	}
	events, err := s.ListEvents(EventFilter{Actions: []string{ActionSecretAdd}})
	if err != nil || len(events) != 2 {
		t.Fatalf("%+v %v", events, err)
	}
	want := testAudit()
	for _, e := range events {
		if e.Invocation == nil || !reflect.DeepEqual(e.Invocation.Audit, *want) {
			t.Fatalf("invocation %+v, want %+v", e.Invocation, want)
		}
	}
	if events[0].Invocation.ID != events[1].Invocation.ID {
		t.Fatal("events of one invocation got different rows")
	}

	// A new context is a new invocation; nil stops recording one.
	s.SetAudit(&Audit{Channel: "web", Endpoint: "POST /api/secrets"})
	if err := s.InsertSecret(env, "C", []byte{1}, ""); err != nil {
		t.Fatal(err)
	}
	s.SetAudit(nil)
	if err := s.InsertSecret(env, "D", []byte{1}, ""); err != nil {
		t.Fatal(err)
	}
	events, _ = s.ListEvents(EventFilter{Actions: []string{ActionSecretAdd}})
	if events[2].Invocation == nil || events[2].Invocation.Channel != "web" || events[2].Invocation.ID == events[0].Invocation.ID {
		t.Fatalf("web invocation %+v", events[2].Invocation)
	}
	if events[3].Invocation != nil {
		t.Fatalf("event without context got %+v", events[3].Invocation)
	}
}

func TestAuditRowRolledBackWithItsEvent(t *testing.T) {
	s := openTest(t)
	env, _ := s.GetEnv(DefaultName, DefaultName)
	s.SetAudit(testAudit())
	if err := s.InsertSecret(env, "A", []byte{1}, ""); err != nil {
		t.Fatal(err)
	}
	// Fail a transaction after it inserted a new invocation row.
	s.SetAudit(&Audit{Channel: "cli", Command: "rm"})
	err := s.tx(func(tx *sql.Tx) error {
		if err := s.logEvent(tx, ActionSecretRemove, env.Project, env.Name, "A", ""); err != nil {
			return err
		}
		return errors.New("boom")
	})
	if err == nil {
		t.Fatal("expected failure")
	}
	if got := countRows(t, s, "invocations"); got != 1 {
		t.Fatalf("invocations = %d after rollback, want 1", got)
	}
	// The next event must insert its own row, not point at the rolled-back id.
	if err := s.RemoveSecrets(env, "A"); err != nil {
		t.Fatal(err)
	}
	events, _ := s.ListEvents(EventFilter{Actions: []string{ActionSecretRemove}})
	if len(events) != 1 || events[0].Invocation == nil || events[0].Invocation.Command != "rm" {
		t.Fatalf("%+v", events)
	}
}

func TestInvocationsAreAppendOnly(t *testing.T) {
	s := openTest(t)
	env, _ := s.GetEnv(DefaultName, DefaultName)
	s.SetAudit(testAudit())
	if err := s.InsertSecret(env, "A", []byte{1}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE invocations SET os_user = 'mallory'`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("update: %v", err)
	}
	if _, err := s.db.Exec(`DELETE FROM invocations`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("delete: %v", err)
	}
}

func TestEventAuthValues(t *testing.T) {
	s := openTest(t)
	env, _ := s.GetEnv(DefaultName, DefaultName)
	if err := s.InsertSecret(env, "A", []byte{1}, ""); err != nil {
		t.Fatal(err)
	}
	s.SetEventAuth("prompt")
	if err := s.UpdateSecret(env, "A", []byte{2}, ""); err != nil {
		t.Fatal(err)
	}
	s.SetEventAuth("")
	if err := s.RecordReveal(env, UnlockAuth{}, []string{"A"}, "show", true, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.LogAuthDenied(env.Project, env.Name, "reveal secret \"A\": authentication canceled"); err != nil {
		t.Fatal(err)
	}
	events, err := s.ListEvents(EventFilter{Secret: "A"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, e := range events {
		got[e.Action] = e.Auth
	}
	want := map[string]string{ActionSecretAdd: "", ActionSecretUpdate: "prompt", ActionSecretReveal: "prompt"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("auth by action %v, want %v", got, want)
	}
	denied, _ := s.ListEvents(EventFilter{Actions: []string{NormalizeAction("denied")}})
	if len(denied) != 1 || denied[0].Auth != "denied" || denied[0].Env != env.Name || !strings.Contains(denied[0].Detail, "canceled") {
		t.Fatalf("%+v", denied)
	}
}

func TestNormalizeAction(t *testing.T) {
	for in, want := range map[string]string{"reveal": "secret.reveal", "unlock": "env.unlock", "policy": "env.policy",
		"denied": "auth.denied", "env.create": "env.create", "auth.denied": "auth.denied"} {
		if got := NormalizeAction(in); got != want {
			t.Errorf("%s -> %s, want %s", in, got, want)
		}
	}
}

func TestMigration3KeepsOldEvents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v2.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{migrations[0], migrations[1], `PRAGMA user_version=2`,
		`INSERT INTO events(at,action,project,environment,secret,detail) VALUES('2026-01-01T00:00:00Z','secret.reveal','p','e','K','show')`,
		`INSERT INTO meta VALUES('bootstrapped','1')`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	events, err := s.ListEvents(EventFilter{})
	if err != nil || len(events) != 1 {
		t.Fatalf("%+v %v", events, err)
	}
	if e := events[0]; e.Detail != "show" || e.Auth != "" || e.Invocation != nil {
		t.Fatalf("old event changed: %+v", e)
	}
}
