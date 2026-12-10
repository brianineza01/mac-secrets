package vaultsync

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/keychain"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
)

type mac struct {
	v    *vault.Vault
	keys *keychain.Memory
	e    *Engine
}

func newMac(t *testing.T, bucket Bucket) *mac {
	t.Helper()
	dir := t.TempDir()
	s, err := store.Open(filepath.Join(dir, "secrets.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	k := keychain.NewMemory()
	v := &vault.Vault{Store: s, Keys: k, Auth: &auth.Fake{}, Service: "test"}
	return &mac{v: v, keys: k, e: &Engine{Vault: v, LockPath: filepath.Join(dir, "sync.lock"),
		NewBucket: func(Connection) (Bucket, error) { return bucket, nil }}}
}

func (m *mac) env(t *testing.T, project, env string) store.Env {
	t.Helper()
	e, err := m.v.Store.GetEnv(project, env)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (m *mac) reveal(t *testing.T, project, env, name string) string {
	t.Helper()
	vals, err := m.v.Reveal(m.env(t, project, env), []string{name}, "show")
	if err != nil {
		t.Fatal(err)
	}
	return string(vals[name])
}

func (m *mac) sync(t *testing.T) SyncResult {
	t.Helper()
	res, err := m.e.Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return res
}

var setupOpts = SetupOptions{Endpoint: "https://acct.r2.cloudflarestorage.com", Bucket: "b", AccessKeyID: "id", SecretAccessKey: "secret", DeviceName: "MacBook Pro"}

func TestSetupJoinAndSync(t *testing.T) {
	ctx := context.Background()
	bucket := NewMemory()
	a, b := newMac(t, bucket), newMac(t, bucket)

	if _, err := a.v.Store.CreateProject("app", []string{"dev"}); err != nil {
		t.Fatal(err)
	}
	if err := a.v.Add(a.env(t, "app", "dev"), "API_KEY", []byte("sk-live-123456"), vault.Options{}); err != nil {
		t.Fatal(err)
	}
	conn, err := a.e.Setup(ctx, setupOpts)
	if err != nil {
		t.Fatal(err)
	}
	// Nothing readable reaches the bucket: no names, no values, no hints.
	for _, k := range must(bucket.Keys(ctx, "")) {
		data, _, _ := bucket.Get(ctx, k, "")
		for _, leak := range []string{"API_KEY", "sk-live", "app", "MacBook"} {
			if bytes.Contains(data, []byte(leak)) || strings.Contains(k, leak) {
				t.Fatalf("%s leaks %q", k, leak)
			}
		}
		if len(data)%padTo > 32 {
			t.Errorf("%s is %d bytes, not padded", k, len(data))
		}
	}

	// The code round-trips.
	parsed, err := ParseCode(strings.ToLower(conn.Code()[:8]) + " " + conn.Code()[8:])
	if err != nil {
		t.Fatal(err)
	}
	if parsed.VaultID != conn.VaultID || !bytes.Equal(parsed.SyncKey, conn.SyncKey) || parsed.SecretAccessKey != "secret" {
		t.Fatalf("parsed %+v", parsed)
	}

	// b joins with the master key; its own secret is re-encrypted and uploaded.
	if err := b.v.Add(b.env(t, "default", "default"), "B_ONLY", []byte("from-b-value"), vault.Options{}); err != nil {
		t.Fatal(err)
	}
	mk, err := a.v.ExportMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	parsedKey, err := ParseMasterKeyCode(MasterKeyCode(mk))
	if err != nil {
		t.Fatal(err)
	}
	res, err := b.e.Join(ctx, parsed, &parsedKey, "Mac Studio")
	if err != nil {
		t.Fatal(err)
	}
	if res.Reencrypted != 1 || res.NeedsKey || res.Pulled.Conflicts != 0 {
		t.Fatalf("join = %+v", res)
	}
	if got := b.reveal(t, "app", "dev", "API_KEY"); got != "sk-live-123456" {
		t.Fatalf("b reads %q", got)
	}
	a.sync(t)
	if got := a.reveal(t, "default", "default", "B_ONLY"); got != "from-b-value" {
		t.Fatalf("a reads %q", got)
	}

	// Ongoing changes flow both ways, including policies and renames.
	if err := b.v.Update(b.env(t, "app", "dev"), "API_KEY", []byte("sk-rotated-999"), vault.Options{}); err != nil {
		t.Fatal(err)
	}
	if err := b.v.Store.SetUnlockPolicy(b.env(t, "app", "dev"), 3600); err != nil {
		t.Fatal(err)
	}
	b.sync(t)
	a.sync(t)
	if got := a.reveal(t, "app", "dev", "API_KEY"); got != "sk-rotated-999" {
		t.Fatalf("a after update reads %q", got)
	}
	if a.env(t, "app", "dev").UnlockTTLSeconds != 3600 {
		t.Fatal("policy did not sync")
	}
	if err := a.v.Rename(a.env(t, "app", "dev"), "API_KEY", "SERVICE_KEY"); err != nil {
		t.Fatal(err)
	}
	a.sync(t)
	b.sync(t)
	if got := b.reveal(t, "app", "dev", "SERVICE_KEY"); got != "sk-rotated-999" {
		t.Fatalf("b after rename reads %q", got)
	}

	// History from a shows up on b, tagged with a's name.
	evs, _ := b.v.Store.ListEvents(store.EventFilter{Secret: "SERVICE_KEY", Actions: []string{store.ActionSecretRename}})
	if len(evs) == 0 || evs[0].Device != "MacBook Pro" {
		t.Fatalf("rename events on b = %+v", evs)
	}

	// Concurrent edits: both keep the loser, and restoring it syncs.
	if err := a.v.Update(a.env(t, "app", "dev"), "SERVICE_KEY", []byte("value-from-a"), vault.Options{}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Millisecond) // versions have millisecond resolution
	if err := b.v.Update(b.env(t, "app", "dev"), "SERVICE_KEY", []byte("value-from-b"), vault.Options{}); err != nil {
		t.Fatal(err)
	}
	a.sync(t)
	b.sync(t)
	a.sync(t)
	if x, y := a.reveal(t, "app", "dev", "SERVICE_KEY"), b.reveal(t, "app", "dev", "SERVICE_KEY"); x != "value-from-b" || y != "value-from-b" {
		t.Fatalf("after conflict a=%q b=%q", x, y)
	}
	cs, _ := b.v.Store.ListConflicts()
	if len(cs) != 1 || cs[0].DeviceName != "MacBook Pro" {
		t.Fatalf("b conflicts = %+v", cs)
	}
	if _, err := b.v.RestoreConflict(cs[0].ID); err != nil {
		t.Fatal(err)
	}
	b.sync(t)
	a.sync(t)
	if got := a.reveal(t, "app", "dev", "SERVICE_KEY"); got != "value-from-a" {
		t.Fatalf("restored value on a = %q", got)
	}

	st, err := a.e.Status()
	if err != nil {
		t.Fatal(err)
	}
	if !st.Enabled || len(st.Devices) != 2 || st.Pending.Items != 0 || st.Pending.Records != 0 || st.Devices[1].Name != "Mac Studio" {
		t.Fatalf("status = %+v", st)
	}
}

func TestJoinWithoutKeyThenImport(t *testing.T) {
	ctx := context.Background()
	bucket := NewMemory()
	a, b := newMac(t, bucket), newMac(t, bucket)
	a.v.Add(a.env(t, "default", "default"), "TOKEN", []byte("token-value-1"), vault.Options{})
	conn, err := a.e.Setup(ctx, setupOpts)
	if err != nil {
		t.Fatal(err)
	}
	res, err := b.e.Join(ctx, conn, nil, "Mac Studio")
	if err != nil {
		t.Fatal(err)
	}
	if !res.NeedsKey {
		t.Fatal("join without a key should report it")
	}
	_, err = b.v.Reveal(b.env(t, "default", "default"), []string{"TOKEN"}, "show")
	if err == nil || !strings.Contains(err.Error(), "key import") {
		t.Fatalf("reveal without key: %v", err)
	}
	// Adding a new secret can't create a second key.
	if err := b.v.Add(b.env(t, "default", "default"), "NEW", []byte("x"), vault.Options{}); err == nil {
		t.Fatal("add without the shared key succeeded")
	}
	mk, _ := a.v.ExportMasterKey()
	if err := b.v.ImportMasterKey(mk); err != nil {
		t.Fatal(err)
	}
	if got := b.reveal(t, "default", "default", "TOKEN"); got != "token-value-1" {
		t.Fatalf("after import %q", got)
	}
	wrong := mk
	wrong.Key = bytes.Repeat([]byte{1}, 32)
	if err := b.v.ImportMasterKey(wrong); err == nil {
		t.Fatal("imported a wrong key")
	}
}

func TestJoinRefusesLocalSecretsWithoutKey(t *testing.T) {
	ctx := context.Background()
	bucket := NewMemory()
	a, b := newMac(t, bucket), newMac(t, bucket)
	conn, err := a.e.Setup(ctx, setupOpts)
	if err != nil {
		t.Fatal(err)
	}
	b.v.Add(b.env(t, "default", "default"), "MINE", []byte("mine-value-1"), vault.Options{})
	if _, err := b.e.Join(ctx, conn, nil, "B"); err == nil || !strings.Contains(err.Error(), "key export") {
		t.Fatalf("join = %v", err)
	}
	if on, _ := b.e.Enabled(); on {
		t.Fatal("failed join left sync on")
	}
	// A wrong sync key can't open the header.
	bad := conn
	bad.SyncKey = bytes.Repeat([]byte{7}, 32)
	if _, err := newMac(t, bucket).e.Join(ctx, bad, nil, "C"); err == nil {
		t.Fatal("joined with a wrong key")
	}
}

func TestTamperedRecordIsRejected(t *testing.T) {
	ctx := context.Background()
	bucket := NewMemory()
	a, b := newMac(t, bucket), newMac(t, bucket)
	conn, _ := a.e.Setup(ctx, setupOpts)
	if _, err := b.e.Join(ctx, conn, nil, "B"); err != nil {
		t.Fatal(err)
	}
	a.v.Store.CreateProject("later", nil)
	a.sync(t)
	k, _ := deriveKeys(conn)
	dev, _ := a.v.Store.DeviceID()
	seq, _ := a.v.Store.LocalSeq()
	bucket.Tamper(k.recordAt(dev, seq), func(b []byte) []byte { b[len(b)-1] ^= 1; return b })
	if _, err := b.e.Sync(ctx); err == nil {
		t.Fatal("applied a tampered record")
	}
	st, _ := b.e.Status()
	if st.LastError == "" {
		t.Fatal("status does not show the error")
	}
}

func TestRotateAndLeave(t *testing.T) {
	ctx := context.Background()
	bucket := NewMemory()
	a, b := newMac(t, bucket), newMac(t, bucket)
	a.v.Add(a.env(t, "default", "default"), "K", []byte("value-k-123"), vault.Options{})
	old, _ := a.e.Setup(ctx, setupOpts)
	mk, _ := a.v.ExportMasterKey()
	if _, err := b.e.Join(ctx, old, &mk, "B"); err != nil {
		t.Fatal(err)
	}
	fresh, err := a.e.Rotate(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}
	oldKeys, _ := deriveKeys(old)
	if left, _ := bucket.Keys(ctx, oldKeys.prefix); len(left) != 0 {
		t.Fatalf("old prefix still has %v", left)
	}
	// b rejoins with the new code: identical values are not conflicts.
	res, err := b.e.Join(ctx, fresh, nil, "B")
	if err != nil {
		t.Fatal(err)
	}
	if res.Pulled.Conflicts != 0 {
		t.Fatalf("rejoin conflicts = %d", res.Pulled.Conflicts)
	}
	if got := b.reveal(t, "default", "default", "K"); got != "value-k-123" {
		t.Fatalf("after rejoin %q", got)
	}
	if err := b.e.Leave(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.e.Connection(); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("after leave: %v", err)
	}
	if b.keys.Len() != 1 { // only the master key is left
		t.Fatalf("keychain items after leave = %d", b.keys.Len())
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
