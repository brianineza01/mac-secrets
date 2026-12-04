package store

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// Run with:
//
//	go test -run '^$' -bench . -benchmem ./internal/store
//
// Each benchmark that has an older, slower equivalent (still available, as it
// is the API other callers use) is paired with it so one run shows both.

func benchStore(b *testing.B) *Store {
	b.Helper()
	s, err := Open(filepath.Join(b.TempDir(), "secrets.db"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { s.Close() })
	fixed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s.Now = func() time.Time { return fixed }
	return s
}

// benchSecrets stores n secrets named KEY_0000... with size-byte ciphertexts.
func benchSecrets(b *testing.B, s *Store, env Env, n, size int) []string {
	b.Helper()
	items := make([]ImportItem, n)
	names := make([]string, n)
	for i := range items {
		ct := make([]byte, size)
		rand.Read(ct)
		names[i] = fmt.Sprintf("KEY_%04d", i)
		items[i] = ImportItem{Name: names[i], Ciphertext: ct, Hint: "abc"}
	}
	if err := s.ImportSecrets(env, items); err != nil {
		b.Fatal(err)
	}
	return names
}

func benchEnv(b *testing.B, s *Store) Env {
	b.Helper()
	env, err := s.GetEnv(DefaultName, DefaultName)
	if err != nil {
		b.Fatal(err)
	}
	return env
}

// BenchmarkListSecrets lists 500 secrets of 4 KiB each without touching their
// ciphertext (ListSecretMetas, what a name/hint listing needs).
func BenchmarkListSecrets(b *testing.B) {
	s := benchStore(b)
	env := benchEnv(b, s)
	benchSecrets(b, s, env, 500, 4096)
	b.ReportAllocs()
	for b.Loop() {
		secs, err := s.ListSecretMetas(env, false)
		if err != nil || len(secs) != 500 {
			b.Fatal(len(secs), err)
		}
	}
}

// BenchmarkListSecretsWithCiphertext is the same listing through ListSecrets,
// which reads and copies every blob.
func BenchmarkListSecretsWithCiphertext(b *testing.B) {
	s := benchStore(b)
	env := benchEnv(b, s)
	benchSecrets(b, s, env, 500, 4096)
	b.ReportAllocs()
	for b.Loop() {
		secs, err := s.ListSecrets(env, false)
		if err != nil || len(secs) != 500 {
			b.Fatal(len(secs), err)
		}
	}
}

// BenchmarkGetActiveSecretsByNames fetches 500 named secrets in bulk.
func BenchmarkGetActiveSecretsByNames(b *testing.B) {
	s := benchStore(b)
	env := benchEnv(b, s)
	names := benchSecrets(b, s, env, 500, 256)
	b.ReportAllocs()
	for b.Loop() {
		got, err := s.GetActiveSecretsByNames(env, names)
		if err != nil || len(got) != 500 {
			b.Fatal(len(got), err)
		}
	}
}

// BenchmarkGetSecretLoop fetches the same 500 secrets one query at a time.
func BenchmarkGetSecretLoop(b *testing.B) {
	s := benchStore(b)
	env := benchEnv(b, s)
	names := benchSecrets(b, s, env, 500, 256)
	b.ReportAllocs()
	for b.Loop() {
		for _, n := range names {
			if _, err := s.GetSecret(env, n); err != nil {
				b.Fatal(err)
			}
		}
	}
}

// BenchmarkActiveGrantWithRevokedHistory checks an unlock with 10,000 revoked
// grants on record next to the single active one.
func BenchmarkActiveGrantWithRevokedHistory(b *testing.B) {
	s := benchStore(b)
	env, err := s.CreateEnv(DefaultName, "timed")
	if err != nil {
		b.Fatal(err)
	}
	if err := s.SetUnlockPolicy(env, 3600); err != nil {
		b.Fatal(err)
	}
	env, _ = s.GetEnv(env.Project, env.Name)
	auth := UnlockAuth{KeyID: "kid", Key: bytes.Repeat([]byte{7}, 32)}
	// Revoked history, written straight into the table in one transaction.
	tx, err := s.db.Begin()
	if err != nil {
		b.Fatal(err)
	}
	ins, err := tx.Prepare(`INSERT INTO unlocks (environment_id, granted_at, expires_at, revoked_at, reason, mac) VALUES (?, ?, ?, ?, 'manual', ?)`)
	if err != nil {
		b.Fatal(err)
	}
	mac := make([]byte, 32)
	granted := time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 10000; i++ {
		rand.Read(mac)
		at := formatTime(granted.Add(time.Duration(i) * time.Minute))
		if _, err := ins.Exec(env.ID, at, formatTime(granted.Add(time.Duration(i)*time.Minute+time.Hour)), at, mac); err != nil {
			b.Fatal(err)
		}
	}
	ins.Close()
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}
	if _, err := s.GrantUnlock(env, auth, 3600, "bench"); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		until, err := s.UnlockedUntil(env, auth)
		if err != nil || until == nil {
			b.Fatal(until, err)
		}
	}
}

// BenchmarkImportSecrets writes 1,000 items per call: fresh inserts into a new
// environment, and replacement of the same 1,000 values.
func BenchmarkImportSecrets(b *testing.B) {
	const n = 1000
	items := make([]ImportItem, n)
	for i := range items {
		items[i] = ImportItem{Name: fmt.Sprintf("KEY_%04d", i), Ciphertext: bytes.Repeat([]byte{byte(i)}, 128), Hint: "abc"}
	}
	b.Run("Insert", func(b *testing.B) {
		s := benchStore(b)
		b.ReportAllocs()
		i := 0
		for b.Loop() {
			b.StopTimer()
			i++
			env, err := s.CreateEnv(DefaultName, fmt.Sprintf("e%d", i))
			if err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
			if err := s.ImportSecrets(env, items); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Update", func(b *testing.B) {
		s := benchStore(b)
		env := benchEnv(b, s)
		if err := s.ImportSecrets(env, items); err != nil {
			b.Fatal(err)
		}
		upd := make([]ImportItem, n)
		for i, it := range items {
			it.Update = true
			upd[i] = it
		}
		b.ReportAllocs()
		for b.Loop() {
			if err := s.ImportSecrets(env, upd); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// BenchmarkRecordReveal audits a reveal of 500 secrets.
func BenchmarkRecordReveal(b *testing.B) {
	s := benchStore(b)
	env := benchEnv(b, s)
	names := benchSecrets(b, s, env, 500, 64)
	b.ReportAllocs()
	for b.Loop() {
		if err := s.RecordReveal(env, UnlockAuth{}, names, "export", true, 0); err != nil {
			b.Fatal(err)
		}
	}
}

// benchManyEnvs builds 100 projects x 5 environments (plus default/default).
func benchManyEnvs(b *testing.B) *Store {
	s := benchStore(b)
	for p := 0; p < 100; p++ {
		if _, err := s.CreateProject(fmt.Sprintf("proj-%03d", p), []string{"dev", "stage", "prod", "qa", "demo"}); err != nil {
			b.Fatal(err)
		}
	}
	return s
}

// BenchmarkListAllEnvs loads every environment the way a UI listing needs
// them: one query.
func BenchmarkListAllEnvs(b *testing.B) {
	s := benchManyEnvs(b)
	b.ReportAllocs()
	for b.Loop() {
		by, err := s.ListAllEnvsByProject()
		if err != nil || len(by) != 101 { // 100 projects + default
			b.Fatal(len(by), err)
		}
	}
}

// BenchmarkListEnvsPerProject loads the same data project by project.
func BenchmarkListEnvsPerProject(b *testing.B) {
	s := benchManyEnvs(b)
	b.ReportAllocs()
	for b.Loop() {
		ps, err := s.ListProjects()
		if err != nil {
			b.Fatal(err)
		}
		total := 0
		for _, p := range ps {
			es, err := s.ListEnvs(p.Name)
			if err != nil {
				b.Fatal(err)
			}
			total += len(es)
		}
		if total != 500+1 { // plus default/default
			b.Fatal(total)
		}
	}
}
