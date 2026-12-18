package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestMigration5PreservesV4SyncAndSecretsData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v4.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	// Build a real v4 schema (initial + unlocks + invocations + sync).
	for i := 0; i < 4; i++ {
		if _, err := db.Exec(migrations[i]); err != nil {
			t.Fatalf("v%d migration: %v", i+1, err)
		}
	}
	for _, q := range []string{
		`PRAGMA user_version=4`,
		`INSERT INTO meta(key,value) VALUES('bootstrapped','1'),('key_id','k-v4'),('current_project','hc'),('current_env','dev'),('sync_enabled','1') ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
		`INSERT INTO projects VALUES(3,'hc','2026-12-10T00:00:00Z')`,
		`INSERT INTO environments VALUES(5,3,'dev','2026-12-10T00:00:00Z',3600)`,
		`INSERT INTO secrets VALUES(8,5,'AWS_ACCESS_KEY_ID',X'0102','AKI','2026-12-10T00:00:00Z','2026-12-10T00:00:00Z',NULL)`,
		`INSERT INTO sync_peers VALUES('peer-mbp','MacBook Pro',12,'abc123','2026-12-10T01:00:00Z','etag1')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open(v4): %v", err)
	}
	defer s.Close()

	var version int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != len(migrations) {
		t.Fatalf("user_version = %d (err=%v), want %d", version, err, len(migrations))
	}

	// Verify existing v4 data survived intact.
	e, err := s.GetEnv("hc", "dev")
	if err != nil || e.ID != 5 || e.UnlockTTLSeconds != 3600 || e.SecretCount != 1 {
		t.Fatalf("env = %+v, err=%v", e, err)
	}
	sec, err := s.GetSecret(e, "AWS_ACCESS_KEY_ID")
	if err != nil || sec.ID != 8 || sec.Hint != "AKI" {
		t.Fatalf("secret = %+v, err=%v", sec, err)
	}
	var peerName string
	if err := s.db.QueryRow(`SELECT name FROM sync_peers WHERE device='peer-mbp'`).Scan(&peerName); err != nil || peerName != "MacBook Pro" {
		t.Fatalf("sync_peer = %q, err=%v", peerName, err)
	}

	// Verify v5 AWS SSO tables work immediately on the upgraded vault.
	now := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	if err := s.SaveLocalAWSSSOSession(LocalAWSSSOSession{
		SessionName:           "work",
		StartURL:              "https://identitycenter.amazonaws.com/ssoins-123",
		SSORegion:             "us-east-1",
		ClientSecretExpiresAt: now.Add(90 * 24 * time.Hour),
		AccessExpiresAt:       now.Add(time.Hour),
		Ciphertext:            []byte("enc-sess"),
	}, true, true); err != nil {
		t.Fatalf("SaveLocalAWSSSOSession: %v", err)
	}
	if err := s.SetAWSSSOBinding(e, AWSSSOBinding{
		SessionName: "work",
		StartURL:    "https://identitycenter.amazonaws.com/ssoins-123",
		SSORegion:   "us-east-1",
		AccountID:   "860574615520",
		RoleName:    "DevEcrAppAccess",
		Region:      "eu-north-1",
	}); err != nil {
		t.Fatalf("SetAWSSSOBinding: %v", err)
	}
	if err := s.SaveLocalAWSSSOSTSCache(LocalAWSSSOSTSCache{
		SessionName: "work",
		AccountID:   "860574615520",
		RoleName:    "DevEcrAppAccess",
		ExpiresAt:   now.Add(8 * time.Hour),
		Ciphertext:  []byte("enc-sts"),
	}); err != nil {
		t.Fatalf("SaveLocalAWSSSOSTSCache: %v", err)
	}
}

func TestAWSSSOLocalTablesExcludedFromSync(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "sync-sso.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	e, err := s.CreateEnv("default", "dev")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetMeta("sync_enabled", "1"); err != nil {
		t.Fatal(err)
	}
	// Clear any earlier sync state so we only observe writes below.
	if _, err := s.db.Exec(`DELETE FROM sync_state`); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	if err := s.SaveLocalAWSSSOSession(LocalAWSSSOSession{
		SessionName:           "work",
		StartURL:              "https://identitycenter.amazonaws.com/ssoins-123",
		SSORegion:             "us-east-1",
		ClientSecretExpiresAt: now.Add(90 * 24 * time.Hour),
		AccessExpiresAt:       now.Add(time.Hour),
		Ciphertext:            []byte("enc-rotating-refresh-token"),
	}, true, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveLocalAWSSSOSTSCache(LocalAWSSSOSTSCache{
		SessionName: "work",
		AccountID:   "860574615520",
		RoleName:    "DevEcrAppAccess",
		ExpiresAt:   now.Add(8 * time.Hour),
		Ciphertext:  []byte("enc-sts-token"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAWSSSOBinding(e, AWSSSOBinding{
		SessionName: "work",
		StartURL:    "https://identitycenter.amazonaws.com/ssoins-123",
		SSORegion:   "us-east-1",
		AccountID:   "860574615520",
		RoleName:    "DevEcrAppAccess",
		Region:      "eu-north-1",
	}); err != nil {
		t.Fatal(err)
	}

	var pendingItems int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sync_state WHERE pending = 1`).Scan(&pendingItems); err != nil {
		t.Fatal(err)
	}
	if pendingItems != 0 {
		t.Fatalf("expected 0 pending sync_state items from AWS SSO tables, got %d", pendingItems)
	}
}
