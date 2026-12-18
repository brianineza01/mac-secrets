package web

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/keychain"
	"github.com/brianineza/mac-secrets/internal/oneshot"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
)

type harness struct {
	t         *testing.T
	server    *Server
	v         *vault.Vault
	auth      *auth.Fake
	cookie    *http.Cookie
	csrf      string
	clipboard []byte
	clears    int
	delay     time.Duration
	count     int64
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	db := filepath.Join(t.TempDir(), "secrets.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	h := &harness{t: t, auth: &auth.Fake{}}
	h.v = &vault.Vault{Store: st, Keys: keychain.NewMemory(), Auth: h.auth}
	h.server, err = New(h.v, Config{DBPath: db, ClearAfter: 45 * time.Second, LookupEnv: func(name string) (string, bool) { return "expanded", name == "EXTERNAL" }, Clipboard: func(b []byte) (int64, error) { h.clipboard = bytes.Clone(b); return 42, nil }, LaunchClipboardClear: func(count int64, after time.Duration) error { h.clears++; h.delay = after; h.count = count; return nil }}, "http://127.0.0.1:8123")
	if err != nil {
		t.Fatal(err)
	}
	res := h.request("GET", h.server.LoginURL(), "", false, nil)
	if res.Code != 303 {
		t.Fatalf("login: %d %s", res.Code, res.Body)
	}
	h.cookie = res.Result().Cookies()[0]
	var session struct {
		CSRF string `json:"csrf_token"`
	}
	h.get("/api/session", &session)
	h.csrf = session.CSRF
	return h
}
func (h *harness) request(method, path, body string, cookie bool, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = h.server.host
	if cookie {
		r.AddCookie(h.cookie)
	}
	if method != "GET" {
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", h.server.origin)
		r.Header.Set("X-CSRF-Token", h.csrf)
	}
	for k, v := range headers {
		if k == "Host" {
			r.Host = v
		} else {
			r.Header.Set(k, v)
		}
	}
	res := httptest.NewRecorder()
	h.server.ServeHTTP(res, r)
	return res
}
func (h *harness) get(path string, dst any) {
	h.t.Helper()
	res := h.request("GET", path, "", true, nil)
	if res.Code != 200 {
		h.t.Fatalf("GET %s: %d %s", path, res.Code, res.Body)
	}
	if err := json.Unmarshal(res.Body.Bytes(), dst); err != nil {
		h.t.Fatal(err)
	}
}
func (h *harness) ok(method, path, body string) *httptest.ResponseRecorder {
	h.t.Helper()
	res := h.request(method, path, body, true, nil)
	if res.Code != 200 {
		h.t.Fatalf("%s %s: %d %s", method, path, res.Code, res.Body)
	}
	return res
}
func (h *harness) add(name, value string) {
	h.t.Helper()
	body, _ := json.Marshal(map[string]any{"project": "default", "env": "default", "name": name, "value": value, "no_hint": true})
	h.ok("POST", "/api/secrets", string(body))
}

func TestLoginAndSession(t *testing.T) {
	h := newHarness(t)
	raw, err := hex.DecodeString(h.server.token)
	if err != nil || len(raw) != 32 {
		t.Fatalf("token entropy: %d %v", len(raw), err)
	}
	if h.cookie.Name != "mac-secrets-session-8123" || !h.cookie.HttpOnly || h.cookie.SameSite != http.SameSiteStrictMode || h.cookie.Path != "/" || h.cookie.Secure {
		t.Fatalf("cookie flags: %+v", h.cookie)
	}
	for _, path := range []string{h.server.LoginURL(), "/login?token=wrong", "/login"} {
		if res := h.request("GET", path, "", false, nil); res.Code != 401 {
			t.Fatalf("reused/invalid link: %d", res.Code)
		}
	}
	if h.server.session == h.server.token || h.server.csrf == h.server.token || h.server.csrf == h.server.session {
		t.Fatal("credentials must be distinct")
	}
	// A bad attempt before a good one must not consume the real login token.
	s, err := New(h.v, h.server.config, h.server.origin)
	if err != nil {
		t.Fatal(err)
	}
	h.server = s
	bad := h.request("GET", "/login?token=invalid", "", false, nil)
	if bad.Code != 401 {
		t.Fatal(bad.Code)
	}
	good := h.request("GET", s.LoginURL(), "", false, nil)
	if good.Code != 303 || good.Header().Get("Location") != "/" || strings.Contains(good.Header().Get("Location"), s.token) {
		t.Fatalf("redirect: %d %v", good.Code, good.Header())
	}
	// Even knowing the generated cookie before login is insufficient.
	s2, _ := New(h.v, h.server.config, h.server.origin)
	h.server = s2
	h.cookie = &http.Cookie{Name: s2.cookie, Value: s2.session}
	if got := h.request("GET", "/api/session", "", true, nil); got.Code != 401 {
		t.Fatal("pre-login cookie accepted")
	}
}

func TestSecurityBoundary(t *testing.T) {
	h := newHarness(t)
	for _, path := range append([]string{"/api/session", "/api/status", "/"}, uiAssets(t)...) {
		res := h.request("GET", path, "", false, nil)
		if res.Code != 401 {
			t.Errorf("anonymous %s: %d", path, res.Code)
		}
		if path == "/" && !strings.Contains(res.Body.String(), "link printed in your terminal") {
			t.Fatal("missing login instructions")
		}
	}
	h.cookie = &http.Cookie{Name: h.server.cookie, Value: "wrong"}
	if res := h.request("GET", "/api/status", "", true, nil); res.Code != 401 {
		t.Fatal("wrong cookie accepted")
	}
	h.cookie = &http.Cookie{Name: h.server.cookie, Value: h.server.session}
	for _, host := range []string{"evil.test:8123", "127.0.0.1:8124", "127.0.0.1", "localhost", "LOCALHOST:8123", "127.0.0.1:08123", "localhost:8123.evil"} {
		if res := h.request("GET", "/api/status", "", true, map[string]string{"Host": host}); res.Code != 421 {
			t.Errorf("host %q: %d", host, res.Code)
		}
	}
	if res := h.request("GET", "/api/status", "", true, map[string]string{"Host": "localhost:8123"}); res.Code != 200 {
		t.Fatal(res.Code)
	}
	tests := []struct {
		name    string
		headers map[string]string
		status  int
	}{
		{"missing origin", map[string]string{"Origin": ""}, 403},
		{"foreign origin", map[string]string{"Origin": "https://evil.test"}, 403},
		{"different port", map[string]string{"Origin": "http://127.0.0.1:8124"}, 403},
		{"null origin", map[string]string{"Origin": "null"}, 403},
		{"missing csrf", map[string]string{"X-CSRF-Token": ""}, 403},
		{"wrong csrf", map[string]string{"X-CSRF-Token": "wrong"}, 403},
		{"missing type", map[string]string{"Content-Type": ""}, 415},
		{"text type", map[string]string{"Content-Type": "text/plain"}, 415},
		{"form type", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, 415},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			res := h.request("POST", "/api/secrets", `{"project":"default","env":"default","name":"NEVER","value":"secret"}`, true, test.headers)
			if res.Code != test.status {
				t.Fatalf("status %d, want %d: %s", res.Code, test.status, res.Body)
			}
		})
	}
	// An allowed Host alias does not broaden the configured trusted Origin.
	res := h.request("POST", "/api/generate", `{}`, true, map[string]string{"Host": "localhost:8123", "Origin": "http://localhost:8123"})
	if res.Code != 403 {
		t.Fatal(res.Code, res.Body)
	}
	if res := h.request("POST", "/api/generate", `{}`, true, map[string]string{"Host": "localhost:8123"}); res.Code != 200 {
		t.Fatal("configured server Origin rejected")
	}
	var secrets []secretInfo
	h.get("/api/secrets?project=default&env=default", &secrets)
	if len(secrets) != 0 {
		t.Fatal("rejected request wrote data")
	}
	if len(h.auth.Reasons) != 0 {
		t.Fatal("rejected request prompted")
	}
}

func assertHeaders(t *testing.T, res *httptest.ResponseRecorder) {
	t.Helper()
	for key, want := range map[string]string{"Content-Security-Policy": CSP, "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"} {
		if got := res.Header().Get(key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	for key := range res.Header() {
		if strings.HasPrefix(strings.ToLower(key), "access-control-") {
			t.Errorf("CORS header: %s", key)
		}
	}
}
func TestHeadersAndEmbeddedAssets(t *testing.T) {
	h := newHarness(t)
	for _, path := range append([]string{"/", "/api/status", "/missing", "/assets/../index.html", "/assets/", "/index.html", "/login?token=invalid"}, uiAssets(t)...) {
		res := h.request("GET", path, "", true, map[string]string{"Origin": "https://evil.test"})
		assertHeaders(t, res)
	}
	for _, path := range []string{"/api/status", "/"} {
		assertHeaders(t, h.request("GET", path, "", false, nil))
	}
	assertHeaders(t, h.request("GET", "/", "", true, map[string]string{"Host": "evil.test"}))
	assertHeaders(t, h.request("OPTIONS", "/api/secrets", "", true, map[string]string{"Origin": "https://evil.test"}))
	html, err := assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if regexp.MustCompile(`(?is)<style\b|\sstyle\s*=|\son[a-z]+\s*=`).Match(html) {
		t.Fatal("inline style or event handler")
	}
	scripts := regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`).FindAllSubmatch(html, -1)
	if len(scripts) != 1 || !regexp.MustCompile(`\ssrc="/assets/[^"/]+\.js"`).Match(scripts[0][1]) || len(bytes.TrimSpace(scripts[0][2])) != 0 {
		t.Fatal("expected one external module script, no inline scripts")
	}
	if !bytes.Contains(html, []byte(`<meta property="csp-nonce"`)) {
		t.Fatal("ui-sdk needs the csp-nonce meta tag to use constructed style sheets under the CSP")
	}
	for _, path := range uiAssets(t) {
		res := h.request("GET", path, "", true, nil)
		if res.Code != 200 || res.Body.Len() == 0 {
			t.Errorf("asset %s: %d", path, res.Code)
		}
	}
	for _, path := range []string{"/index.html", "/assets/", "/assets/../index.html", "/assets/x.map", "/dist/index.html"} {
		if res := h.request("GET", path, "", true, nil); res.Code != 404 {
			t.Errorf("%s: %d, want 404", path, res.Code)
		}
	}
}

func TestBodyLimitsAndJSON(t *testing.T) {
	h := newHarness(t)
	for _, test := range []struct{ path, body string }{
		{"/api/secrets", `{"project":"default","env":"default","name":"HUGE","value":"` + strings.Repeat("x", bodyLimit) + `"}`},
		{"/api/import", `{"project":"default","env":"default","text":"BIG=` + strings.Repeat("x", importLimit) + `"}`},
		{"/api/generate", `{}` + strings.Repeat(" ", bodyLimit)},
	} {
		res := h.request("POST", test.path, test.body, true, nil)
		if res.Code != 413 {
			t.Errorf("%s: %d %s", test.path, res.Code, res.Body)
		}
	}
	for _, body := range []string{`{}`, `{"name":"BAD","value":"x"} {}`, `{"name":"BAD","value":"x","extra":true}`, `null`, ``} {
		res := h.request("POST", "/api/secrets", body, true, nil)
		if res.Code != 400 {
			t.Errorf("malformed %q: %d %s", body, res.Code, res.Body)
		}
	}
	// Imports have a distinct 5 MiB budget; a dry run larger than 1 MiB works.
	h.ok("POST", "/api/import", `{"project":"default","env":"default","text":"BIG=`+strings.Repeat("x", bodyLimit+1)+`","dry_run":true}`)
	var secrets []secretInfo
	h.get("/api/secrets?project=default&env=default", &secrets)
	if len(secrets) != 0 {
		t.Fatal("oversized/dry-run wrote data")
	}
	if len(h.auth.Reasons) != 0 {
		t.Fatal("oversized/dry-run prompted")
	}
}

// snapshot includes ciphertext, metadata, contexts and audit history, so a
// canceled auth cannot quietly modify any of them.
func (h *harness) snapshot() string { return h.snapshotExcept("") }

// snapshotExcept is snapshot without events of one action.
func (h *harness) snapshotExcept(action string) string {
	h.t.Helper()
	projects, err := h.v.Store.ListProjects()
	if err != nil {
		h.t.Fatal(err)
	}
	envs, err := h.v.Store.ListEnvs("")
	if err != nil {
		h.t.Fatal(err)
	}
	values := map[string][]store.Secret{}
	for _, e := range envs {
		secrets, err := h.v.Store.ListSecrets(e, true)
		if err != nil {
			h.t.Fatal(err)
		}
		values[e.Path()] = secrets
	}
	all, err := h.v.Store.ListEvents(store.EventFilter{})
	if err != nil {
		h.t.Fatal(err)
	}
	events := []store.Event{}
	for _, e := range all {
		if e.Action != action {
			events = append(events, e)
		}
	}
	cur, err := h.v.Current()
	if err != nil {
		h.t.Fatal(err)
	}
	b, err := json.Marshal([]any{projects, envs, values, events, cur})
	if err != nil {
		h.t.Fatal(err)
	}
	return string(b)
}
func TestSensitiveEndpointsPromptOnceAndRefusalChangesNothing(t *testing.T) {
	tests := []struct{ name, method, path, body, verb string }{
		{"update", "PUT", "/api/secrets", `{"project":"default","env":"default","name":"A","value":"replacement"}`, "update"},
		{"set existing", "POST", "/api/secrets/set", `{"project":"default","env":"default","name":"A","value":"replacement"}`, "update"},
		{"rename", "POST", "/api/secrets/rename", `{"project":"default","env":"default","name":"A","new_name":"RENAMED"}`, "rename"},
		{"remove single", "POST", "/api/secrets/remove", `{"project":"default","env":"default","names":["A"]}`, "remove"},
		{"remove multiple", "POST", "/api/secrets/remove", `{"project":"default","env":"default","names":["A","B"]}`, "remove"},
		{"reveal", "POST", "/api/reveal", `{"project":"default","env":"default","names":["A","B"]}`, "reveal"},
		{"copy", "POST", "/api/copy", `{"project":"default","env":"default","name":"A"}`, "copy"},
		{"export", "POST", "/api/export", `{"project":"default","env":"default","format":"dotenv"}`, "export"},
		{"export clipboard", "POST", "/api/export", `{"project":"default","env":"default","format":"dotenv","clipboard":true}`, "export"},
		{"overwrite import", "POST", "/api/import", `{"project":"default","env":"default","text":"A=replacement\nNEW=never\n","overwrite":true}`, "overwrite"},
		{"remove environment", "DELETE", "/api/environments", `{"project":"default","env":"default","force":true}`, "remove"},
		{"remove project", "DELETE", "/api/projects", `{"name":"default","force":true}`, "remove"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			h := newHarness(t)
			h.add("A", "sentinel-secret-12345")
			h.add("B", "second-secret-value")
			before := h.snapshotExcept(store.ActionAuthDenied)
			h.auth.Err = auth.ErrCanceled
			rejected := h.request(test.method, test.path, test.body, true, nil)
			if rejected.Code != 403 || strings.TrimSpace(rejected.Body.String()) != `{"error":"authentication canceled"}` {
				t.Fatalf("refusal: %d %s", rejected.Code, rejected.Body)
			}
			if len(h.auth.Reasons) != 1 {
				t.Fatalf("refused prompts: %v", h.auth.Reasons)
			}
			if h.snapshotExcept(store.ActionAuthDenied) != before {
				t.Fatal("refused authentication changed vault or audit")
			}
			// The refusal itself is recorded, with the request that caused it.
			denied, err := h.v.Store.ListEvents(store.EventFilter{Actions: []string{store.ActionAuthDenied}})
			if err != nil || len(denied) != 1 {
				t.Fatalf("denied events %+v %v", denied, err)
			}
			if inv := denied[0].Invocation; denied[0].Auth != "denied" || inv == nil || inv.Channel != "web" ||
				inv.Endpoint != test.method+" "+test.path || inv.WebSession == "" {
				t.Fatalf("denied event %+v invocation %+v", denied[0], inv)
			}
			if h.clipboard != nil || h.clears != 0 {
				t.Fatal("refused authentication wrote clipboard")
			}
			h.auth.Err = nil
			h.auth.Reasons = nil
			h.ok(test.method, test.path, test.body)
			if len(h.auth.Reasons) != 1 || !strings.HasPrefix(h.auth.Reasons[0], test.verb+" ") {
				t.Fatalf("allowed prompts: %v", h.auth.Reasons)
			}
			if strings.Contains(test.name, "clipboard") || test.name == "copy" {
				if h.clears != 1 || h.delay != 45*time.Second || h.count != 42 || !bytes.Contains(h.clipboard, []byte("sentinel-secret-12345")) {
					t.Fatal("clipboard / detached helper not wired")
				}
			}
		})
	}
}

func TestNoRevealedValuesInGETs(t *testing.T) {
	h := newHarness(t)
	h.add("A", "sentinel-secret-12345")
	h.ok("POST", "/api/reveal", `{"project":"default","env":"default","names":["A"]}`)
	for _, path := range append(uiAssets(t), "/", "/api/status", "/api/session", "/api/projects", "/api/environments", "/api/secrets", "/api/secrets?project=default&env=default&removed=true", "/api/history?all=true", "/api/reveal?names=A", "/api/copy?name=A", "/api/export?format=json", "/api/generate", "/api/secrets/set", "/api/import") {
		res := h.request("GET", path, "", true, nil)
		if strings.Contains(res.Body.String(), "sentinel-secret-12345") || strings.Contains(res.Body.String(), "ciphertext") {
			t.Fatalf("GET %s returned secret material", path)
		}
	}
	if len(h.auth.Reasons) != 1 {
		t.Fatal("GET decrypted or prompted")
	}
	var events []map[string]any
	h.get("/api/history?project=default&env=default&action=reveal", &events)
	if len(events) != 1 || events[0]["detail"] != "ui-show" {
		t.Fatalf("UI audit purpose: %+v", events)
	}
	h.ok("POST", "/api/copy", `{"project":"default","env":"default","name":"A","clear_after":"0"}`)
	h.ok("POST", "/api/export", `{"project":"default","env":"default","format":"json"}`)
	h.get("/api/history?project=default&env=default&action=reveal", &events)
	if len(events) != 3 || events[1]["detail"] != "ui-copy" || events[2]["detail"] != "ui-export" {
		t.Fatalf("UI audit purposes: %+v", events)
	}
	if h.clears != 0 {
		t.Fatal("disabled clearing launched helper")
	}
}

type blockingAuth struct{ entered, release chan struct{} }

func (b *blockingAuth) Authenticate(string) error    { b.entered <- struct{}{}; <-b.release; return nil }
func (b *blockingAuth) Status() (auth.Status, error) { return auth.Status{Available: true}, nil }
func TestVaultOperationsSerialized(t *testing.T) {
	h := newHarness(t)
	h.add("A", "secret-12345678")
	blocker := &blockingAuth{make(chan struct{}, 1), make(chan struct{})}
	h.v.Auth = blocker
	first := make(chan *httptest.ResponseRecorder, 1)
	second := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		first <- h.request("POST", "/api/reveal", `{"project":"default","env":"default","names":["A"]}`, true, nil)
	}()
	select {
	case <-blocker.entered:
	case <-time.After(time.Second):
		t.Fatal("auth did not start")
	}
	go func() { second <- h.request("GET", "/api/status", "", true, nil) }()
	select {
	case <-second:
		t.Fatal("status accessed vault during authentication")
	case <-time.After(30 * time.Millisecond):
	}
	close(blocker.release)
	if res := <-first; res.Code != 200 {
		t.Fatal(res.Code)
	}
	if res := <-second; res.Code != 200 {
		t.Fatal(res.Code)
	}
	// Concurrent reveals exercise the same gate under the race detector.
	h.v.Auth = h.auth
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Go(func() {
			res := h.request("POST", "/api/reveal", `{"project":"default","env":"default","names":["A"]}`, true, nil)
			if res.Code != 200 {
				t.Errorf("concurrent reveal: %d", res.Code)
			}
		})
	}
	wg.Wait()
	if len(h.auth.Reasons) != 10 {
		t.Fatalf("prompts: %v", h.auth.Reasons)
	}
}

func TestIdleShutdownAndCancellation(t *testing.T) {
	for _, idle := range []time.Duration{70 * time.Millisecond, 0} {
		t.Run(idle.String(), func(t *testing.T) {
			h := newHarness(t)
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- h.server.Run(ctx, listener, idle) }()
			if idle == 0 {
				select {
				case err := <-done:
					t.Fatalf("disabled idle stopped: %v", err)
				case <-time.After(100 * time.Millisecond):
				}
				cancel()
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("server did not shut down")
			}
			if conn, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second); err == nil {
				conn.Close()
				t.Fatal("listener still open")
			}
		})
	}
}
func TestRequestsResetIdleAndActivePromptPreventsShutdown(t *testing.T) {
	h := newHarness(t)
	h.add("A", "secret-12345678")
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	blocker := &blockingAuth{make(chan struct{}, 1), make(chan struct{})}
	h.v.Auth = blocker
	done := make(chan error, 1)
	go func() { done <- h.server.Run(ctx, listener, 100*time.Millisecond) }()
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		first <- h.request("POST", "/api/reveal", `{"project":"default","env":"default","names":["A"]}`, true, nil)
	}()
	<-blocker.entered
	select {
	case err := <-done:
		t.Fatalf("active authentication counted as idle: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	close(blocker.release)
	if res := <-first; res.Code != 200 {
		t.Fatal(res.Code)
	}
	time.Sleep(60 * time.Millisecond)
	h.ok("GET", "/api/status", "")
	select {
	case err := <-done:
		t.Fatalf("request did not reset idle: %v", err)
	case <-time.After(60 * time.Millisecond):
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("no idle shutdown after request")
	}
}

func TestOriginValidation(t *testing.T) {
	h := newHarness(t)
	for _, origin := range []string{"http://localhost:8123", "https://127.0.0.1:8123", "http://0.0.0.0:8123", "http://127.0.0.1", "http://127.0.0.1:0", "http://127.0.0.1:99999", "http://user@127.0.0.1:8123", "http://127.0.0.1:8123/path"} {
		if _, err := New(h.v, h.server.config, origin); err == nil {
			t.Errorf("accepted origin %s", origin)
		}
	}
}

// Keep transport behavior in coverage as well as direct middleware tests.
func TestHTTPTransport(t *testing.T) {
	h := newHarness(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(h.v, h.server.config, "http://"+listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(s)
	ts.Listener.Close()
	ts.Listener = listener
	ts.Start()
	defer ts.Close()
	client := ts.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Get(s.LoginURL())
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 303 {
		t.Fatal(res.StatusCode)
	}
	req, _ := http.NewRequest("GET", s.origin+"/api/session", nil)
	req.AddCookie(res.Cookies()[0])
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 200 || !strings.Contains(string(body), s.csrf) {
		t.Fatalf("session: %d %s", res.StatusCode, body)
	}
	if location, err := url.Parse(s.LoginURL()); err != nil || location.Query().Get("token") != s.token {
		t.Fatal("bad login URL")
	}
}

func TestClipboardFailuresAreReturned(t *testing.T) {
	h := newHarness(t)
	h.add("A", "secret-12345678")
	h.server.config.LaunchClipboardClear = func(int64, time.Duration) error { return errors.New("launcher failed") }
	res := h.request("POST", "/api/copy", `{"project":"default","env":"default","name":"A"}`, true, nil)
	if res.Code != 400 || !strings.Contains(res.Body.String(), "launcher failed") {
		t.Fatal(res.Code, res.Body)
	}
	h.server.config.Clipboard = func([]byte) (int64, error) { return 0, errors.New("clipboard failed") }
	res = h.request("POST", "/api/copy", `{"project":"default","env":"default","name":"A"}`, true, nil)
	if res.Code != 400 || !strings.Contains(res.Body.String(), "clipboard failed") {
		t.Fatal(res.Code, res.Body)
	}
	before := len(h.auth.Reasons)
	for _, body := range []string{`{"name":"A","clear_after":"-1s"}`, `{"name":"A","clear_after":"invalid"}`} {
		if res := h.request("POST", "/api/copy", body, true, nil); res.Code != 400 {
			t.Fatal(res.Code)
		}
	}
	if len(h.auth.Reasons) != before {
		t.Fatal("invalid copy configuration prompted")
	}
}

// Used by format tests as well, to compare JSON without field order concerns.
func assertJSON(t *testing.T, got, want string) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal([]byte(got), &g); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestConcurrentLoginSingleUse(t *testing.T) {
	h := newHarness(t)
	s, err := New(h.v, h.server.config, h.server.origin)
	if err != nil {
		t.Fatal(err)
	}
	h.server = s
	results := make(chan int, 12)
	for i := 0; i < 12; i++ {
		go func() { results <- h.request("GET", s.LoginURL(), "", false, nil).Code }()
	}
	successes := 0
	for i := 0; i < 12; i++ {
		switch status := <-results; status {
		case 303:
			successes++
		case 401:
		default:
			t.Fatalf("unexpected status %d", status)
		}
	}
	if successes != 1 {
		t.Fatalf("single-use token accepted %d times", successes)
	}
}

// uiAssets lists the files the built index.html references.
func uiAssets(t *testing.T) []string {
	t.Helper()
	html, err := assets.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range regexp.MustCompile(`(?:src|href)="(/[^"]+)"`).FindAllSubmatch(html, -1) {
		out = append(out, string(m[1]))
	}
	if len(out) < 3 {
		t.Fatalf("expected script, stylesheet and icon references, got %v", out)
	}
	return out
}

func TestPassiveSharePollsDoNotKeepIdleServerAlive(t *testing.T) {
	h := newHarness(t)
	h.server.config.Shares = &oneshot.Manager{}
	defer h.server.config.Shares.Close()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.server.Run(ctx, listener, 100*time.Millisecond) }()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.NewTimer(2 * time.Second)
	defer timeout.Stop()
	polls := 0
	for {
		select {
		case err := <-done:
			if err != nil || polls < 2 {
				t.Fatalf("idle shutdown: polls=%d, error=%v", polls, err)
			}
			return
		case <-ticker.C:
			res := h.request("GET", "/api/shares?poll=1", "", true, nil)
			if res.Code != http.StatusOK {
				t.Fatalf("poll: %d %s", res.Code, res.Body)
			}
			polls++
		case <-timeout.C:
			t.Fatal("passive polls prevented idle shutdown with no active shares")
		}
	}
}

func TestShareListUserRequestUpdatesIdleActivity(t *testing.T) {
	h := newHarness(t)
	h.server.config.Shares = &oneshot.Manager{}
	defer h.server.config.Shares.Close()
	old := time.Now().Add(-time.Hour)
	h.server.activityMu.Lock()
	h.server.lastActivity = old
	h.server.activityMu.Unlock()
	h.ok("GET", "/api/shares?poll=1", "")
	if !h.server.lastActivity.Equal(old) {
		t.Fatal("passive poll changed activity")
	}
	h.ok("GET", "/api/shares", "")
	if !h.server.lastActivity.After(old) {
		t.Fatal("user share-list request did not update activity")
	}
}

func TestHeartbeatIsAuthenticatedAndPassive(t *testing.T) {
	h := newHarness(t)
	if res := h.request("GET", "/api/heartbeat", "", false, nil); res.Code != http.StatusUnauthorized {
		t.Fatalf("heartbeat without session: %d %s", res.Code, res.Body)
	}
	if res := h.request("POST", "/api/heartbeat", "{}", true, nil); res.Code != http.StatusMethodNotAllowed {
		t.Fatalf("heartbeat POST: %d %s", res.Code, res.Body)
	}
	old := time.Now().Add(-time.Hour)
	h.server.activityMu.Lock()
	h.server.lastActivity = old
	h.server.activityMu.Unlock()
	// A held vault lock (a pending Touch ID prompt) must not delay it.
	h.server.vaultMu.Lock()
	res := h.request("GET", "/api/heartbeat", "", true, nil)
	h.server.vaultMu.Unlock()
	if res.Code != http.StatusOK {
		t.Fatalf("heartbeat: %d %s", res.Code, res.Body)
	}
	if !h.server.lastActivity.Equal(old) {
		t.Fatal("heartbeat changed idle activity")
	}
}

func TestSessionReportsTabTimeout(t *testing.T) {
	h := newHarness(t)
	var session struct {
		TabTimeout *int64 `json:"tab_timeout_seconds"`
	}
	h.get("/api/session", &session)
	if session.TabTimeout == nil || *session.TabTimeout != 0 {
		t.Fatalf("unset tab timeout: %v", session.TabTimeout)
	}
	h.server.config.TabTimeout = 2 * time.Minute
	h.get("/api/session", &session)
	if *session.TabTimeout != 120 {
		t.Fatalf("tab timeout: %d", *session.TabTimeout)
	}
}

// Browsers send every 127.0.0.1 cookie to every port, so two UIs running at
// once must keep separate sessions.
func TestSessionCookiesOfTwoUIsDoNotCollide(t *testing.T) {
	a := newHarness(t)
	b, err := New(a.v, a.server.config, "http://127.0.0.1:8124")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", b.LoginURL(), nil)
	r.Host = b.host
	res := httptest.NewRecorder()
	b.ServeHTTP(res, r)
	bCookie := res.Result().Cookies()[0]
	if bCookie.Name == a.cookie.Name {
		t.Fatalf("both UIs use cookie %q", bCookie.Name)
	}
	for _, s := range []*Server{a.server, b} {
		r := httptest.NewRequest("GET", "/api/heartbeat", nil)
		r.Host = s.host
		r.AddCookie(a.cookie)
		r.AddCookie(bCookie)
		res := httptest.NewRecorder()
		s.ServeHTTP(res, r)
		if res.Code != http.StatusOK {
			t.Fatalf("%s with both cookies: %d", s.origin, res.Code)
		}
	}
	r = httptest.NewRequest("GET", "/api/heartbeat", nil)
	r.Host = b.host
	r.AddCookie(&http.Cookie{Name: b.cookie, Value: a.server.session})
	res = httptest.NewRecorder()
	b.ServeHTTP(res, r)
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("another UI's session accepted: %d", res.Code)
	}
}
