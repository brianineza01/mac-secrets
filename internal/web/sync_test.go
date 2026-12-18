package web

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/keychain"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
	"github.com/brianineza/mac-secrets/internal/vaultsync"
)

func TestSyncEndpoints(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	if r := h.request("GET", "/api/sync", "", true, nil); r.Code != 404 {
		t.Fatalf("sync without an engine: %d", r.Code)
	}
	bucket := vaultsync.NewMemory()
	open := func(vaultsync.Connection) (vaultsync.Bucket, error) { return bucket, nil }
	engine := &vaultsync.Engine{Vault: h.v, NewBucket: open}
	h.server.config.Sync = engine

	var info struct {
		Enabled      bool             `json:"enabled"`
		Devices      []map[string]any `json:"devices"`
		ConflictList []map[string]any `json:"conflict_list"`
	}
	h.get("/api/sync", &info)
	if info.Enabled || info.ConflictList == nil {
		t.Fatalf("before setup: %+v", info)
	}

	h.add("TOKEN", "value-from-ui-1")
	conn, err := engine.Setup(ctx, vaultsync.SetupOptions{Endpoint: "https://x.r2.cloudflarestorage.com", Bucket: "b", AccessKeyID: "a", SecretAccessKey: "s", DeviceName: "UI Mac"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := store.Open(filepath.Join(t.TempDir(), "other.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	ov := &vault.Vault{Store: other, Keys: keychain.NewMemory(), Auth: &auth.Fake{}}
	oe := &vaultsync.Engine{Vault: ov, NewBucket: open}
	mk, _ := h.v.LoadMasterKey(false)
	if _, err := oe.Join(ctx, conn, &mk, "Other Mac"); err != nil {
		t.Fatal(err)
	}

	// A change made in the page is uploaded shortly after the request.
	puts := bucket.PutCount()
	h.add("FROM_PAGE", "page-value-123")
	deadline := time.Now().Add(5 * time.Second)
	for bucket.PutCount() == puts && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if bucket.PutCount() == puts {
		t.Fatal("page change was not uploaded")
	}

	// A concurrent edit on the other Mac becomes a conflict here.
	env, _ := ov.Store.GetEnv("default", "default")
	if _, err := oe.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"project": "default", "env": "default", "name": "TOKEN", "value": "edit-in-page"})
	h.ok("PUT", "/api/secrets", string(body))
	time.Sleep(10 * time.Millisecond)
	if err := ov.Update(env, "TOKEN", []byte("edit-on-other"), vault.Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err := oe.Push(ctx); err != nil {
		t.Fatal(err)
	}
	var res struct {
		Pulled struct {
			Conflicts int `json:"conflicts"`
		} `json:"pulled"`
	}
	if err := json.Unmarshal(h.ok("POST", "/api/sync/now", "{}").Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	h.get("/api/sync", &info)
	if !info.Enabled || len(info.Devices) != 2 || len(info.ConflictList) != 1 || res.Pulled.Conflicts != 1 {
		t.Fatalf("after sync: %+v (result %+v)", info, res)
	}
	if _, leaked := info.ConflictList[0]["ciphertext"]; leaked {
		t.Fatal("conflict list exposes ciphertext")
	}
	id := info.ConflictList[0]["id"]
	prompts := len(h.auth.Reasons)
	h.ok("POST", "/api/sync/resolve", `{"id": `+jsonNumber(id)+`, "keep": "other"}`)
	if len(h.auth.Reasons) != prompts+1 {
		t.Fatal("restoring a conflict did not prompt")
	}
	vals, err := h.v.Reveal(mustEnv(t, h.v), []string{"TOKEN"}, "show")
	if err != nil || string(vals["TOKEN"]) != "edit-in-page" {
		t.Fatalf("restored %q %v", vals["TOKEN"], err)
	}
	if r := h.request("POST", "/api/sync/resolve", `{"id": 1, "keep": "nope"}`, true, nil); r.Code != 400 {
		t.Fatalf("bad keep: %d", r.Code)
	}
}

func jsonNumber(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func mustEnv(t *testing.T, v *vault.Vault) store.Env {
	e, err := v.Store.GetEnv("default", "default")
	if err != nil {
		t.Fatal(err)
	}
	return e
}
