package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestMigration2PreservesV1Data(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v1.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	// Build the OLD schema explicitly; do not create a current DB and downgrade.
	if _, err := db.Exec(migrations[0]); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`PRAGMA user_version=1`,
		`INSERT INTO meta VALUES('bootstrapped','1'),('key_id','old-key'),('current_project','old'),('current_env','prod')`,
		`INSERT INTO projects VALUES(7,'old','2026-01-01T00:00:00Z')`,
		`INSERT INTO environments VALUES(9,7,'prod','2026-01-01T00:00:00Z')`,
		`INSERT INTO secrets VALUES(11,9,'TOKEN',X'010203','abc','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z',NULL)`,
		`INSERT INTO events(at,action,project,environment,secret) VALUES('2026-01-01T00:00:00Z','secret.add','old','prod','TOKEN')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	e, err := s.GetEnv("old", "prod")
	if err != nil || e.ID != 9 || e.UnlockTTLSeconds != 0 || e.SecretCount != 1 {
		t.Fatalf("env %+v %v", e, err)
	}
	sec, err := s.GetSecret(e, "TOKEN")
	if err != nil || sec.ID != 11 || string(sec.Ciphertext) != "\x01\x02\x03" || sec.Hint != "abc" {
		t.Fatalf("secret %+v %v", sec, err)
	}
	if id, ok, err := s.GetMeta(MetaKeyID); err != nil || !ok || id != "old-key" {
		t.Fatalf("key %q %v %v", id, ok, err)
	}
	events, err := s.ListEvents(EventFilter{})
	if err != nil || len(events) != 1 || events[0].Action != ActionSecretAdd {
		t.Fatalf("history %+v %v", events, err)
	}
	var version, grants int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != len(migrations) {
		t.Fatalf("version %d %v (want %d)", version, err, len(migrations))
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM unlocks`).Scan(&grants); err != nil || grants != 0 {
		t.Fatalf("grants %d %v", grants, err)
	}
}

func TestUnlockPolicyDurations(t *testing.T) {
	for raw, want := range map[string]string{"always": "always", "60s": "1m", "30m": "30m", "1h": "1h", "90m": "1h30m", "24h": "24h", "61s": "1m1s", "timed": "4h"} {
		seconds, err := ParseUnlockPolicy(raw)
		if err != nil || FormatUnlockPolicy(seconds) != want {
			t.Fatalf("%s: %d %s %v", raw, seconds, FormatUnlockPolicy(seconds), err)
		}
	}
	for _, raw := range []string{"", "0", "-1h", "59s", "24h1s", "1m0.5s", "never"} {
		if _, err := ParseUnlockPolicy(raw); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
}
