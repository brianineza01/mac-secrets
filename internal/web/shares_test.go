package web

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/brianineza/mac-secrets/internal/oneshot"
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
	p, err := (oneshot.Receiver{}).Receive(context.Background(), live.URL, live.Password)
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
