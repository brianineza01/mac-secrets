package web

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/brianineza/mac-secrets/internal/oneshot"
)

// startShare serves a share on loopback, as `share --tunnel none` would.
func startShare(t *testing.T, p oneshot.Payload, password bool, attempts int) *oneshot.Share {
	t.Helper()
	sealed, err := oneshot.Seal(p, password)
	if err != nil {
		t.Fatal(err)
	}
	sh, err := oneshot.Start(context.Background(), sealed, oneshot.Options{MaxAttempts: attempts, Page: fstest.MapFS{"index.html": {Data: []byte("page")}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sh.Revoke(); <-sh.Done() })
	return sh
}

func receiveBody(fields map[string]any) string {
	b, _ := json.Marshal(fields)
	return string(b)
}

func (h *harness) value(name string) string {
	h.t.Helper()
	env, err := h.v.Store.GetEnv("default", "default")
	if err != nil {
		h.t.Fatal(err)
	}
	vals, err := h.v.Reveal(env, []string{name}, "test")
	if err != nil {
		h.t.Fatal(err)
	}
	return string(vals[name])
}

func TestReceiveInspectAndSave(t *testing.T) {
	h := newHarness(t)
	h.add("EXISTING", "old")
	sh := startShare(t, oneshot.Payload{Name: "API_KEY", Value: []byte("sk-live-123"), Note: "rotate friday"}, true, 3)

	var info receiveInfo
	json.Unmarshal(h.ok("POST", "/api/receive/inspect", receiveBody(map[string]any{"link": sh.URL})).Body.Bytes(), &info)
	if !info.Password || info.AttemptsLeft != 3 || info.ExpiresAt.IsZero() {
		t.Fatalf("inspect: %+v", info)
	}

	for _, c := range []struct {
		body string
		code int
	}{
		{receiveBody(map[string]any{"link": "https://example.com/abc"}), 400},
		{receiveBody(map[string]any{"link": strings.Split(sh.URL, "#")[0]}), 400},
		{receiveBody(map[string]any{"link": sh.URL, "name": "X"}), 400},                                                                // name without save
		{receiveBody(map[string]any{"link": sh.URL, "password": sh.Password, "save": true, "project": "default", "env": "nope"}), 404}, // unknown env
		{receiveBody(map[string]any{"link": sh.URL, "password": sh.Password, "save": true, "project": "default", "env": "default", "name": "EXISTING"}), 409},
		{receiveBody(map[string]any{"link": sh.URL, "password": sh.Password, "save": true, "project": "default", "env": "default", "name": "bad name"}), 400},
		{receiveBody(map[string]any{"link": sh.URL}), 400}, // password required, no attempt used
		{receiveBody(map[string]any{"link": sh.URL, "password": "AAAA-AAAA-AAAA"}), 422},
	} {
		if res := h.request("POST", "/api/receive", c.body, true, nil); res.Code != c.code {
			t.Fatalf("%s: %d %s", c.body, res.Code, res.Body)
		}
	}
	// Only the wrong password used an attempt; the pre-claim checks didn't.
	json.Unmarshal(h.ok("POST", "/api/receive/inspect", receiveBody(map[string]any{"link": sh.URL})).Body.Bytes(), &info)
	if info.AttemptsLeft != 2 {
		t.Fatalf("attempts left after one wrong password: %d", info.AttemptsLeft)
	}

	res := h.ok("POST", "/api/receive", receiveBody(map[string]any{"link": sh.URL, "password": strings.ToLower(sh.Password), "save": true, "project": "default", "env": "default", "name": "PROD_KEY"}))
	var out receiveResult
	json.Unmarshal(res.Body.Bytes(), &out)
	if !out.Saved || out.Name != "PROD_KEY" || out.Note != "rotate friday" || out.Value != "" || out.Project != "default" || out.Env != "default" {
		t.Fatalf("receive: %s", res.Body)
	}
	if len(h.auth.Reasons) != 0 {
		t.Fatalf("receive prompted: %v", h.auth.Reasons)
	}
	if got := h.value("PROD_KEY"); got != "sk-live-123" {
		t.Fatalf("saved value %q", got)
	}
	<-sh.Done()
	if reason, _ := sh.Result(); reason != oneshot.ReasonDelivered {
		t.Fatalf("share closed as %s", reason)
	}
	if res := h.request("POST", "/api/receive/inspect", receiveBody(map[string]any{"link": sh.URL}), true, nil); res.Code != 502 && res.Code != 410 {
		t.Fatalf("closed share inspect: %d %s", res.Code, res.Body)
	}
}

func TestReceiveWithoutSavingAndSaveFailure(t *testing.T) {
	h := newHarness(t)
	sh := startShare(t, oneshot.Payload{Name: "TOKEN", Value: []byte("t0k3n")}, false, 0)
	var out receiveResult
	json.Unmarshal(h.ok("POST", "/api/receive", receiveBody(map[string]any{"link": sh.URL})).Body.Bytes(), &out)
	if out.Saved || out.Value != "t0k3n" || out.Name != "TOKEN" {
		t.Fatalf("show only: %+v", out)
	}
	if res := h.request("POST", "/api/receive", receiveBody(map[string]any{"link": sh.URL}), true, nil); res.Code != 410 && res.Code != 502 {
		t.Fatalf("second receive: %d %s", res.Code, res.Body)
	}

	// The sender's name already exists here: the link is used up by the time
	// that's known, so the value comes back instead of being lost.
	h.add("TOKEN", "mine")
	sh = startShare(t, oneshot.Payload{Name: "TOKEN", Value: []byte("theirs")}, false, 0)
	json.Unmarshal(h.ok("POST", "/api/receive", receiveBody(map[string]any{"link": sh.URL, "save": true, "project": "default", "env": "default"})).Body.Bytes(), &out)
	if out.Saved || out.Value != "theirs" || !strings.Contains(out.SaveError, "exists") {
		t.Fatalf("save failure: %+v", out)
	}
	if got := h.value("TOKEN"); got != "mine" {
		t.Fatalf("existing secret changed to %q", got)
	}
}
