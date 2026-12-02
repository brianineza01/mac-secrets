package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/brianineza/mac-secrets/internal/oneshot"
	"github.com/brianineza/mac-secrets/internal/vault"
)

func withShares(t *testing.T, h *harness) *oneshot.Manager {
	t.Helper()
	m := &oneshot.Manager{Options: oneshot.Options{Page: fstest.MapFS{"index.html": {Data: []byte("page")}}}}
	t.Cleanup(m.Close)
	h.server.config.Shares = m
	return m
}

func waitShare(t *testing.T, h *harness, id, state string) oneshot.Status {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var list []oneshot.Status
		h.get("/api/shares", &list)
		for _, s := range list {
			if s.ID == id && s.State == state {
				return s
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("share %s never became %s: %+v", id, state, list)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSharesAPI(t *testing.T) {
	h := newHarness(t)
	if res := h.request("GET", "/api/shares", "", true, nil); res.Code != 501 {
		t.Fatalf("without a manager: %d %s", res.Code, res.Body)
	}
	withShares(t, h)
	h.ok("POST", "/api/secrets", `{"project":"default","env":"default","name":"API_KEY","value":"sk-live-123"}`)
	for _, bad := range []string{
		`{"project":"default","env":"default","name":"API_KEY","expires":"25h"}`,
		`{"project":"default","env":"default","name":"API_KEY","expires":"500ms"}`,
		`{"project":"default","env":"default","name":"API_KEY","expires":"soon"}`,
		`{"project":"default","env":"default","name":"API_KEY","note":"` + strings.Repeat("x", 501) + `"}`,
		`{"project":"default","env":"default","name":"API_KEY","attempts":21}`,
		`{"project":"default","env":"default","name":"API_KEY","attempts":-1}`,
	} {
		if res := h.request("POST", "/api/shares", bad, true, nil); res.Code != 400 {
			t.Fatalf("%s: %d %s", bad, res.Code, res.Body)
		}
	}
	if res := h.request("POST", "/api/shares", `{"project":"default","env":"default","name":"NOPE"}`, true, nil); res.Code != 404 {
		t.Fatalf("missing secret: %d %s", res.Code, res.Body)
	}
	if len(h.auth.Reasons) != 0 {
		t.Fatalf("invalid requests prompted: %v", h.auth.Reasons)
	}

	res := h.request("POST", "/api/shares", `{"project":"default","env":"default","name":"API_KEY","expires":"5m","note":"for the deploy"}`, true, nil)
	if res.Code != 200 {
		t.Fatalf("share: %d %s", res.Code, res.Body)
	}
	if len(h.auth.Reasons) != 1 || h.auth.Reasons[0] != `share secret "API_KEY" from default/default` {
		t.Fatalf("prompt: %v", h.auth.Reasons)
	}
	var created oneshot.Status
	json.Unmarshal(res.Body.Bytes(), &created)
	if strings.Contains(res.Body.String(), "sk-live-123") {
		t.Fatal("response contains the plaintext")
	}
	live := waitShare(t, h, created.ID, oneshot.StateLive)
	if live.Password == "" || live.Attempts != 5 || !strings.Contains(live.URL, "#") || live.Name != "API_KEY" || live.Project != "default" {
		t.Fatalf("live share: %+v", live)
	}
	if d := time.Until(live.ExpiresAt); d < 4*time.Minute || d > 5*time.Minute {
		t.Fatalf("expires in %s", d)
	}
	p, err := (oneshot.Receiver{AllowLoopback: true}).Receive(context.Background(), live.URL, live.Password)
	if err != nil || string(p.Value) != "sk-live-123" || p.Note != "for the deploy" {
		t.Fatalf("receive: %+v %v", p, err)
	}
	closed := waitShare(t, h, created.ID, oneshot.StateClosed)
	if closed.Reason != oneshot.ReasonDelivered || closed.URL != "" || closed.Password != "" || !closed.Claimed {
		t.Fatalf("closed share: %+v", closed)
	}

	// Revoke a second one; no password this time.
	res = h.request("POST", "/api/shares", `{"project":"default","env":"default","name":"API_KEY","no_password":true,"attempts":2}`, true, nil)
	json.Unmarshal(res.Body.Bytes(), &created)
	live = waitShare(t, h, created.ID, oneshot.StateLive)
	if live.Attempts != 2 {
		t.Fatalf("attempts: %+v", live)
	}
	if live.Password != "" {
		t.Fatalf("no_password share has one: %+v", live)
	}
	h.ok("DELETE", "/api/shares", `{"id":"`+created.ID+`"}`)
	if closed := waitShare(t, h, created.ID, oneshot.StateClosed); closed.Reason != oneshot.ReasonRevoked {
		t.Fatalf("revoked share: %+v", closed)
	}
	if res := h.request("DELETE", "/api/shares", `{"id":"nope"}`, true, nil); res.Code != 404 {
		t.Fatalf("unknown share: %d %s", res.Code, res.Body)
	}
}

func TestLiveShareKeepsUIFromIdling(t *testing.T) {
	h := newHarness(t)
	m := withShares(t, h)
	h.ok("POST", "/api/secrets", `{"project":"default","env":"default","name":"K","value":"v"}`)
	var created oneshot.Status
	res := h.request("POST", "/api/shares", `{"project":"default","env":"default","name":"K"}`, true, nil)
	json.Unmarshal(res.Body.Bytes(), &created)
	waitShare(t, h, created.ID, oneshot.StateLive)

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- h.server.Run(context.Background(), listener, 50*time.Millisecond) }()
	select {
	case <-done:
		t.Fatal("UI stopped on idle while a share was live")
	case <-time.After(400 * time.Millisecond):
	}
	m.Revoke(created.ID)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("UI did not stop on idle after the share closed")
	}
}

func TestShareForcedAuthRuneLimitAndCapacity(t *testing.T) {
	h := newHarness(t)
	m := withShares(t, h)
	m.MaxActiveShares = 1
	h.add("TOKEN", "private")
	e, err := h.v.Store.GetEnv("default", "default")
	if err != nil {
		t.Fatal(err)
	}
	e, err = h.v.SetUnlockPolicy(e, "1h")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.v.Unlock(e, ""); err != nil {
		t.Fatal(err)
	}
	h.auth.Reasons = nil
	res := h.ok("POST", "/api/shares", receiveBody(map[string]any{"project": "default", "env": "default", "name": "TOKEN", "note": strings.Repeat("界", 500), "expires": "1s"}))
	var created oneshot.Status
	json.Unmarshal(res.Body.Bytes(), &created)
	if len(h.auth.Reasons) != 1 || h.auth.Reasons[0] != `share secret "TOKEN" from default/default` {
		t.Fatalf("fresh auth: %v", h.auth.Reasons)
	}
	res = h.request("POST", "/api/shares", `{"project":"default","env":"default","name":"TOKEN"}`, true, nil)
	if res.Code != 429 {
		t.Fatalf("capacity: %d %s", res.Code, res.Body)
	}
	m.Revoke(created.ID)
}

func TestShareRejectsOversizedSecret(t *testing.T) {
	h := newHarness(t)
	withShares(t, h)
	h.add("TOKEN", "private")
	e, err := h.v.Store.GetEnv("default", "default")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.v.Add(e, "LARGE", []byte(strings.Repeat("x", oneshot.MaxSecretSize+1)), vault.Options{}); err != nil {
		t.Fatal(err)
	}
	res := h.request("POST", "/api/shares", `{"project":"default","env":"default","name":"LARGE"}`, true, nil)
	if res.Code != 413 {
		t.Fatalf("oversized: %d %s", res.Code, res.Body)
	}
}

func TestSessionShareTunnel(t *testing.T) {
	h := newHarness(t)
	for _, kind := range []string{"none", "cloudflared"} {
		h.server.config.ShareTunnel = kind
		var session map[string]any
		h.get("/api/session", &session)
		if session["share_tunnel"] != kind {
			t.Fatalf("session: %+v", session)
		}
	}
}

func TestShareBundleSelectorsAndEmptyEnvironment(t *testing.T) {
	h := newHarness(t)
	withShares(t, h)
	h.ok("POST", "/api/init", `{}`)
	for _, selector := range []map[string]any{
		{}, {"names": []string{}}, {"all": true, "name": "A"}, {"all": true, "names": []string{"A"}},
		{"name": "A", "names": []string{"B"}}, {"names": []string{"A", "A"}}, {"names": []string{"A", "bad name"}}, {"all": true},
	} {
		selector["project"], selector["env"] = "default", "default"
		res := h.request("POST", "/api/shares", receiveBody(selector), true, nil)
		if res.Code != 400 {
			t.Fatalf("selector %+v: %d %s", selector, res.Code, res.Body)
		}
		if selector["all"] == true && len(selector) == 3 && !strings.Contains(res.Body.String(), "no secrets in default/default") {
			t.Fatalf("empty: %s", res.Body)
		}
	}
	names := make([]string, oneshot.MaxBundleSecrets+1)
	for i := range names {
		names[i] = fmt.Sprintf("K%d", i)
	}
	res := h.request("POST", "/api/shares", receiveBody(map[string]any{"project": "default", "env": "default", "names": names}), true, nil)
	if res.Code != 400 {
		t.Fatalf("too many: %d %s", res.Code, res.Body)
	}
	if len(h.auth.Reasons) != 0 {
		t.Fatalf("invalid selectors prompted: %v", h.auth.Reasons)
	}
}

func TestShareBundlesAndWholeEnvironment(t *testing.T) {
	for _, mode := range []string{"names", "all", "all-one"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t)
			withShares(t, h)
			h.add("Z", "last")
			if mode != "all-one" {
				h.add("A", "first")
			}
			e, err := h.v.Store.GetEnv("default", "default")
			if err != nil {
				t.Fatal(err)
			}
			e, err = h.v.SetUnlockPolicy(e, "1h")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.v.Unlock(e, ""); err != nil {
				t.Fatal(err)
			}
			h.auth.Reasons = nil
			req := map[string]any{"project": "default", "env": "default", "no_password": true, "note": "bundle note"}
			want := []string{"Z", "A"}
			if mode == "names" {
				req["names"] = want
			} else {
				req["all"] = true
				want = []string{"A", "Z"}
				if mode == "all-one" {
					want = []string{"Z"}
				}
			}
			res := h.ok("POST", "/api/shares", receiveBody(req))
			var created oneshot.Status
			if err := json.Unmarshal(res.Body.Bytes(), &created); err != nil {
				t.Fatal(err)
			}
			if created.Count != len(want) || !slices.Equal(created.Names, want) || created.AllEnv != (mode != "names") {
				t.Fatalf("metadata: %s", res.Body)
			}
			if len(h.auth.Reasons) != 1 {
				t.Fatalf("fresh auth: %v", h.auth.Reasons)
			}
			live := waitShare(t, h, created.ID, oneshot.StateLive)
			p, err := (oneshot.Receiver{AllowLoopback: true}).Receive(context.Background(), live.URL, "")
			if err != nil {
				t.Fatal(err)
			}
			defer p.Clear()
			if p.V != 2 || !p.IsBundle() || len(p.Items()) != len(want) || p.Note != "bundle note" {
				t.Fatalf("payload: %+v", p)
			}
			for i, item := range p.Items() {
				if item.Name != want[i] || len(item.Value) == 0 {
					t.Fatalf("items: %+v", p.Items())
				}
			}
			if mode != "names" && p.Title != "default/default" {
				t.Fatalf("title: %q", p.Title)
			}
		})
	}
}

func TestShareRejectsOversizedBundle(t *testing.T) {
	h := newHarness(t)
	withShares(t, h)
	h.ok("POST", "/api/init", `{}`)
	env, err := h.v.Store.GetEnv("default", "default")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"A", "B", "C", "D", "E"} {
		if err := h.v.Add(env, name, []byte(strings.Repeat("x", oneshot.MaxSecretSize)), vault.Options{NoHint: true}); err != nil {
			t.Fatal(err)
		}
	}
	res := h.request("POST", "/api/shares", `{"project":"default","env":"default","all":true}`, true, nil)
	if res.Code != 413 {
		t.Fatalf("oversized bundle: %d %s", res.Code, res.Body)
	}
}
