package web

import (
	"strings"
	"testing"

	"github.com/brianineza/mac-secrets/internal/store"
)

func TestRequestsRecordWhoAndWhere(t *testing.T) {
	h := newHarness(t)
	h.server.config.Audit = store.Audit{Channel: "cli", Command: "ui", Flags: "--port=8123", User: "alice", UID: "501", PID: 77,
		Parents: []store.Process{{PID: 76, Path: "/bin/zsh"}}}
	h.add("A", "sentinel-secret-12345")
	ua := map[string]string{"User-Agent": "TestBrowser/1.0\x1b[31m"}
	for _, req := range []struct{ path, body string }{
		{"/api/reveal", `{"project":"default","env":"default","names":["A"]}`},
		{"/api/copy", `{"project":"default","env":"default","name":"A"}`},
		{"/api/export", `{"project":"default","env":"default","format":"json","clipboard":true}`},
		{"/api/export", `{"project":"default","env":"default","format":"dotenv"}`},
	} {
		if res := h.request("POST", req.path, req.body, true, ua); res.Code != 200 {
			t.Fatalf("%s: %d %s", req.path, res.Code, res.Body)
		}
	}

	var events []store.Event
	h.get("/api/history?project=default&env=default&action=reveal", &events)
	wantOutput := []string{"browser", "clipboard (cleared after 45s)", "clipboard (cleared after 45s) as json", "browser as dotenv"}
	if len(events) != len(wantOutput) {
		t.Fatalf("events %+v", events)
	}
	seen := map[int64]bool{}
	for i, e := range events {
		inv := e.Invocation
		if inv == nil {
			t.Fatalf("event %d has no context", i)
		}
		if e.Auth != "prompt" || inv.Channel != "web" || inv.Command != "ui" || inv.Flags != "" ||
			inv.User != "alice" || inv.PID != 77 || len(inv.Parents) != 1 || inv.WebSession != h.server.webSession ||
			!strings.HasPrefix(inv.Endpoint, "POST /api/") || inv.UserAgent != "TestBrowser/1.0?[31m" || inv.Output != wantOutput[i] {
			t.Fatalf("event %d: %+v context %+v", i, e, inv)
		}
		if seen[inv.ID] {
			t.Fatal("two requests shared one invocation")
		}
		seen[inv.ID] = true
	}
	if len(h.server.webSession) != 16 || strings.Contains(h.cookie.Value, h.server.webSession) {
		t.Fatalf("web session id %q must be separate from the cookie", h.server.webSession)
	}

	// The add before had its own context, and nothing leaks past a request.
	var adds []store.Event
	h.get("/api/history?project=default&env=default&action=add", &adds)
	if len(adds) != 1 || adds[0].Invocation == nil || adds[0].Invocation.Endpoint != "POST /api/secrets" || adds[0].Invocation.Output != "" {
		t.Fatalf("add %+v", adds)
	}
	if h.server.reqAudit != nil {
		t.Fatal("request context outlived its request")
	}
}
