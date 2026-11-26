package web

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/brianineza/mac-secrets/internal/auth"
)

func TestEnvironmentUnlockAPI(t *testing.T) {
	h := newHarness(t)
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	h.v.Store.Now = func() time.Time { return now }
	h.add("TOKEN", "secret-value")
	var es []envInfo
	h.get("/api/environments", &es)
	if len(es) != 1 || es[0].UnlockTTLSeconds != 0 || es[0].UnlockedUntil != nil {
		t.Fatal(es)
	}
	res := h.request("POST", "/api/environments/unlock", `{"project":"default","env":"default"}`, true, nil)
	if res.Code != 400 || !strings.Contains(res.Body.String(), "asks for Touch ID on every read") || len(h.auth.Reasons) != 0 {
		t.Fatalf("always: %d %s %v", res.Code, res.Body, h.auth.Reasons)
	}
	res = h.ok("POST", "/api/environments/policy", `{"project":"default","env":"default","unlock":"1h"}`)
	var updated envInfo
	if err := json.Unmarshal(res.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Project != "default" || updated.Name != "default" || updated.UnlockTTLSeconds != 3600 || updated.UnlockedUntil != nil || len(h.auth.Reasons) != 1 {
		t.Fatalf("policy: %+v %v", updated, h.auth.Reasons)
	}
	h.auth.Reasons = nil
	h.ok("POST", "/api/reveal", `{"project":"default","env":"default","names":["TOKEN"]}`)
	for _, test := range []struct{ path, body string }{
		{"/api/reveal", `{"project":"default","env":"default","names":["TOKEN"]}`},
		{"/api/copy", `{"project":"default","env":"default","name":"TOKEN","clear_after":"0"}`},
		{"/api/export", `{"project":"default","env":"default","format":"dotenv"}`},
	} {
		h.ok("POST", test.path, test.body)
	}
	if len(h.auth.Reasons) != 1 || h.auth.Reasons[0] != "unlock default/default for 1h (reads only)" || string(h.clipboard) != "secret-value" {
		t.Fatal(h.auth.Reasons)
	}
	h.get("/api/environments", &es)
	if es[0].UnlockedUntil == nil || !es[0].UnlockedUntil.Equal(now.Add(time.Hour)) {
		t.Fatal(es)
	}
	var ps []projectInfo
	h.get("/api/projects", &ps)
	if ps[0].Environments[0].UnlockedUntil == nil || ps[0].Environments[0].UnlockTTLSeconds != 3600 {
		t.Fatal(ps)
	}
	now = now.Add(time.Hour)
	h.ok("POST", "/api/reveal", `{"project":"default","env":"default"}`)
	if len(h.auth.Reasons) != 2 {
		t.Fatal("expiry did not prompt", h.auth.Reasons)
	}
	h.ok("PUT", "/api/secrets", `{"project":"default","env":"default","name":"TOKEN","value":"new-value"}`)
	if len(h.auth.Reasons) != 3 {
		t.Fatal("write bypassed auth", h.auth.Reasons)
	}
	h.auth.Reasons = nil
	res = h.ok("POST", "/api/environments/lock", `{"project":"default","env":"default"}`)
	assertJSON(t, res.Body.String(), `{"locked":["default/default"]}`)
	if len(h.auth.Reasons) != 0 {
		t.Fatal("lock prompted")
	}
	h.get("/api/environments", &es)
	if es[0].UnlockedUntil != nil {
		t.Fatal("still unlocked")
	}
	for _, body := range []string{`{"for":"2h"}`, `{"for":"always"}`, `{"for":""}`} {
		if res := h.request("POST", "/api/environments/unlock", body, true, nil); res.Code != 400 {
			t.Fatalf("bad duration: %d %s", res.Code, res.Body)
		}
	}
	if len(h.auth.Reasons) != 0 {
		t.Fatal("invalid duration prompted")
	}
	res = h.ok("POST", "/api/environments/unlock", `{"project":"default","env":"default","for":"30m"}`)
	var grant struct {
		Until time.Time `json:"unlocked_until"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &grant); err != nil || !grant.Until.Equal(now.Add(30*time.Minute)) {
		t.Fatalf("grant %+v %v", grant, err)
	}
	h.ok("POST", "/api/environments/unlock", `{"project":"default","env":"default"}`)
	if len(h.auth.Reasons) != 2 {
		t.Fatal("manual unlock must prompt even unlocked", h.auth.Reasons)
	}
	if res := h.ok("POST", "/api/environments/policy", `{"project":"default","env":"default","unlock":"timed"}`); !strings.Contains(res.Body.String(), `"unlock_ttl_seconds":14400`) {
		t.Fatalf("timed should be 4h: %s", res.Body.String())
	}
	h.ok("POST", "/api/environments/policy", `{"project":"default","env":"default","unlock":"30m"}`)
	if len(h.auth.Reasons) != 4 { // two policy changes, each prompting once
		t.Fatal(h.auth.Reasons)
	}
	h.get("/api/environments", &es)
	if es[0].UnlockTTLSeconds != 1800 || es[0].UnlockedUntil != nil {
		t.Fatal("policy did not revoke", es)
	}
	for _, action := range []string{"unlock", "lock", "policy"} {
		var events []map[string]any
		h.get("/api/history?project=default&env=default&action="+action, &events)
		if len(events) == 0 {
			t.Fatalf("missing %s events", action)
		}
		for _, event := range events {
			if event["action"] != "env."+action {
				t.Fatal(event)
			}
		}
	}
	h.ok("POST", "/api/environments", `{"project":"default","name":"ai"}`)
	h.ok("POST", "/api/environments/policy", `{"project":"default","env":"ai","unlock":"1h"}`)
	h.ok("POST", "/api/environments/unlock", `{"project":"default","env":"ai"}`)
	h.ok("POST", "/api/environments/unlock", `{"project":"default","env":"default"}`)
	h.auth.Reasons = nil
	res = h.ok("POST", "/api/environments/lock", `{"all":true}`)
	assertJSON(t, res.Body.String(), `{"locked":["default/ai","default/default"]}`)
	res = h.ok("POST", "/api/environments/lock", `{"all":true}`)
	assertJSON(t, res.Body.String(), `{"locked":[]}`)
	if len(h.auth.Reasons) != 0 {
		t.Fatal("lock all prompted")
	}
}

func TestUnlockEndpointsSecurityAndCancellation(t *testing.T) {
	h := newHarness(t)
	h.add("TOKEN", "private")
	for _, test := range []struct{ path, body string }{
		{"/api/environments/policy", `{"project":"default","env":"default","unlock":"1h"}`},
		{"/api/environments/unlock", `{"project":"default","env":"default"}`},
		{"/api/environments/lock", `{"all":true}`},
	} {
		for _, headers := range []map[string]string{{"Origin": "https://evil.example"}, {"X-CSRF-Token": "wrong"}, {"Content-Type": "text/plain"}} {
			res := h.request("POST", test.path, test.body, true, headers)
			if res.Code != 403 && res.Code != 415 {
				t.Fatalf("security %s: %d %s", test.path, res.Code, res.Body)
			}
		}
		if res := h.request("POST", test.path, test.body, false, nil); res.Code != 401 {
			t.Fatalf("cookie %s: %d", test.path, res.Code)
		}
	}
	if len(h.auth.Reasons) != 0 {
		t.Fatal("rejected HTTP request reached vault")
	}
	h.auth.Err = auth.ErrCanceled
	if res := h.request("POST", "/api/environments/policy", `{"project":"default","env":"default","unlock":"1h"}`, true, nil); res.Code != 403 {
		t.Fatal(res.Code)
	}
	var es []envInfo
	h.get("/api/environments", &es)
	if es[0].UnlockTTLSeconds != 0 {
		t.Fatal("canceled policy stored")
	}
	h.auth.Err = nil
	h.ok("POST", "/api/environments/policy", `{"project":"default","env":"default","unlock":"1h"}`)
	h.auth.Err = auth.ErrCanceled
	for _, path := range []string{"/api/environments/unlock", "/api/reveal"} {
		res := h.request("POST", path, `{"project":"default","env":"default"}`, true, nil)
		if res.Code != 403 || strings.Contains(res.Body.String(), "private") {
			t.Fatalf("cancellation %s: %d %s", path, res.Code, res.Body)
		}
	}
	h.get("/api/environments", &es)
	if es[0].UnlockedUntil != nil {
		t.Fatal("refused unlock created a grant")
	}
	if res := h.request("POST", "/api/environments/lock", `{"all":true,"env":"default"}`, true, nil); res.Code != 400 {
		t.Fatal(res.Code)
	}
	if res := h.request("POST", "/api/environments/policy", `{"project":"default","env":"default","environment":"default","unlock":"1h"}`, true, nil); res.Code != 400 {
		t.Fatal("unknown field accepted")
	}
}
