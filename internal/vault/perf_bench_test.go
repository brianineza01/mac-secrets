package vault

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/keychain"
	"github.com/brianineza/mac-secrets/internal/store"
)

// Run with:
//
//	go test -run '^$' -bench . -benchmem ./internal/vault
//
// The Keychain here is in memory, so the numbers do not include the cost of a
// real Keychain read (SecItemCopyMatching); every Keychain read the code
// avoids saves that much more in practice.

func benchVault(b *testing.B) (*Vault, store.Env) {
	b.Helper()
	s, err := store.Open(filepath.Join(b.TempDir(), "secrets.db"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { s.Close() })
	fixed := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return fixed }
	v := &Vault{Store: s, Keys: keychain.NewMemory(), Auth: &auth.Fake{}, Service: "bench"}
	env, err := v.Resolve("", "")
	if err != nil {
		b.Fatal(err)
	}
	return v, env
}

func benchEntries(prefix string, n int, valueSize int) []ImportEntry {
	value := make([]byte, valueSize)
	for i := range value {
		value[i] = 'x'
	}
	out := make([]ImportEntry, n)
	for i := range out {
		out[i] = ImportEntry{Name: fmt.Sprintf("%s_%05d", prefix, i), Value: value}
	}
	return out
}

// BenchmarkImportSkipKeys plans an import of 10,000 entries against 10,000
// skip keys: 9,000 entries are skipped by key and the other 1,000 are checked
// against the environment (half already stored, half new). DryRun keeps every
// iteration identical.
func BenchmarkImportSkipKeys(b *testing.B) {
	v, env := benchVault(b)
	entries := benchEntries("K", 10000, 32)
	if _, err := v.Import(env, entries[9000:9500], ImportOptions{}); err != nil {
		b.Fatal(err)
	}
	skip := make([]string, 0, 10000)
	for _, e := range entries[:9000] {
		skip = append(skip, e.Name)
	}
	for i := 0; i < 1000; i++ { // keys that match nothing
		skip = append(skip, fmt.Sprintf("DECOY_%04d", i))
	}
	opt := ImportOptions{Overwrite: true, SkipKeys: skip, DryRun: true}
	b.ReportAllocs()
	for b.Loop() {
		res, err := v.Import(env, entries, opt)
		if err != nil || len(res.Skipped) != 9000 || len(res.Updated) != 500 || len(res.Added) != 500 {
			b.Fatal(len(res.Skipped), len(res.Updated), len(res.Added), err)
		}
	}
}

// BenchmarkImportWrite writes 1,000 new secrets per call (one Cipher, bulk
// existence check, prepared statements).
func BenchmarkImportWrite(b *testing.B) {
	v, _ := benchVault(b)
	entries := benchEntries("W", 1000, 64)
	i := 0
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		i++
		env, err := v.Store.CreateEnv("default", fmt.Sprintf("e%d", i))
		if err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
		if _, err := v.Import(env, entries, ImportOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

// benchLayers makes four environments holding 500 secrets between them.
func benchLayers(b *testing.B) (*Vault, []store.Env, []string) {
	v, def := benchVault(b)
	envs := []store.Env{def}
	for i := 1; i < 4; i++ {
		e, err := v.Store.CreateEnv("default", fmt.Sprintf("layer%d", i))
		if err != nil {
			b.Fatal(err)
		}
		envs = append(envs, e)
	}
	var names []string
	for i, e := range envs {
		entries := benchEntries(fmt.Sprintf("E%d", i), 125, 48)
		if _, err := v.Import(e, entries, ImportOptions{}); err != nil {
			b.Fatal(err)
		}
		for _, en := range entries {
			names = append(names, en.Name)
		}
	}
	return v, envs, names
}

// BenchmarkRevealMany reveals 500 named secrets spread across four
// environments (each name lives in one of them), then all of them by
// environment.
func BenchmarkRevealMany(b *testing.B) {
	// Each sub-benchmark gets its own vault: every reveal appends to the audit
	// log, and sharing one would make the later run slower for that reason alone.
	b.Run("Named", func(b *testing.B) {
		v, envs, names := benchLayers(b)
		b.ReportAllocs()
		for b.Loop() {
			sets, err := v.RevealMany(envs, names, "export")
			if err != nil {
				b.Fatal(err)
			}
			total := 0
			for _, s := range sets {
				total += len(s.Values)
			}
			if total != 500 {
				b.Fatal(total)
			}
		}
	})
	b.Run("All", func(b *testing.B) {
		v, envs, _ := benchLayers(b)
		b.ReportAllocs()
		for b.Loop() {
			sets, err := v.RevealMany(envs, nil, "export")
			if err != nil || len(sets) != 4 {
				b.Fatal(len(sets), err)
			}
		}
	})
}

// BenchmarkListSecrets lists 500 secrets of 4 KiB each through the vault,
// which reads names and hints only.
func BenchmarkListSecrets(b *testing.B) {
	v, env := benchVault(b)
	if _, err := v.Import(env, benchEntries("L", 500, 4096), ImportOptions{}); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		secs, err := v.List(env, false)
		if err != nil || len(secs) != 500 {
			b.Fatal(len(secs), err)
		}
	}
}

// BenchmarkListSecretsWithCiphertext is the same listing through
// Store.ListSecrets, which also reads and copies every blob.
func BenchmarkListSecretsWithCiphertext(b *testing.B) {
	v, env := benchVault(b)
	if _, err := v.Import(env, benchEntries("L", 500, 4096), ImportOptions{}); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		secs, err := v.Store.ListSecrets(env, false)
		if err != nil || len(secs) != 500 {
			b.Fatal(len(secs), err)
		}
	}
}

// benchTimed makes 20 environments with a timed policy, a third of them unlocked.
func benchTimed(b *testing.B) (*Vault, []store.Env) {
	v, _ := benchVault(b)
	var envs []store.Env
	for i := 0; i < 20; i++ {
		e, err := v.Store.CreateEnv("default", fmt.Sprintf("timed%02d", i))
		if err != nil {
			b.Fatal(err)
		}
		if e, err = v.SetUnlockPolicy(e, "4h"); err != nil {
			b.Fatal(err)
		}
		envs = append(envs, e)
	}
	for i := 0; i < len(envs); i += 3 {
		if _, err := v.Unlock(envs[i], ""); err != nil {
			b.Fatal(err)
		}
	}
	return v, envs
}

// BenchmarkUnlockStatuses is the unlock state of 20 timed environments in one
// batch: one master-key read and HKDF, two queries.
func BenchmarkUnlockStatuses(b *testing.B) {
	v, envs := benchTimed(b)
	b.ReportAllocs()
	for b.Loop() {
		st, err := v.UnlockStatuses(envs)
		if err != nil || len(st) != 20 {
			b.Fatal(len(st), err)
		}
	}
}

// BenchmarkUnlockStatusesLoop asks UnlockedUntil for each of the 20
// environments: a Keychain read, key check, HKDF and queries every time.
func BenchmarkUnlockStatusesLoop(b *testing.B) {
	v, envs := benchTimed(b)
	b.ReportAllocs()
	for b.Loop() {
		unlocked := 0
		for _, e := range envs {
			until, err := v.UnlockedUntil(e)
			if err != nil {
				b.Fatal(err)
			}
			if until != nil {
				unlocked++
			}
		}
		if unlocked != 7 {
			b.Fatal(unlocked)
		}
	}
}
