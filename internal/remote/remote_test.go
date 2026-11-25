package remote

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/keychain"
	"github.com/brianineza/mac-secrets/internal/public"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
)

type fixture struct {
	t      *testing.T
	v      *vault.Vault
	fake   *auth.Fake
	svc    *Service
	origin string
	dev    store.Env // always policy, remote on
	ai     store.Env // timed policy, remote on
	off    store.Env // remote off
	dbPath string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "secrets.db")
	s, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	fake := &auth.Fake{}
	v := &vault.Vault{Store: s, Keys: keychain.NewMemory(), Auth: fake, Service: "test"}
	if _, err := s.CreateProject("myapp", []string{"dev", "ai", "off"}); err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, v: v, fake: fake, dbPath: dbPath}
	for _, name := range []string{"dev", "ai", "off"} {
		e, err := v.Resolve("myapp", name)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.Add(e, "API_KEY", []byte("value-"+name), vault.Options{}); err != nil {
			t.Fatal(err)
		}
		if err := v.Add(e, "DB_URL", []byte("postgres://"+name), vault.Options{}); err != nil {
			t.Fatal(err)
		}
	}
	f.dev, _ = v.Resolve("myapp", "dev")
	f.ai, _ = v.Resolve("myapp", "ai")
	f.off, _ = v.Resolve("myapp", "off")
	if f.ai, err = v.SetUnlockPolicy(f.ai, "1h"); err != nil {
		t.Fatal(err)
	}
	for _, e := range []store.Env{f.dev, f.ai} {
		if err := v.SetRemoteAccess(e, true); err != nil {
			t.Fatal(err)
		}
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.origin = "http://localhost:" + strings.Split(l.Addr().String(), ":")[1]
	srv, err := public.New(public.Config{PublicURL: f.origin})
	if err != nil {
		t.Fatal(err)
	}
	if f.svc, err = Register(v, srv, nil); err != nil {
		t.Fatal(err)
	}
	hs := &httptest.Server{Listener: l, Config: &http.Server{Handler: srv}}
	hs.Start()
	t.Cleanup(hs.Close)
	fake.Reasons = nil
	return f
}

// browser is a cookie-carrying client that sends the page's Origin.
type browser struct {
	f    *fixture
	c    *http.Client
	csrf string
	auth *softAuth
}

func (f *fixture) browser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{f: f, c: &http.Client{Jar: jar}, auth: newSoftAuth(f.t, "localhost", f.origin)}
}

type reply struct {
	status int
	body   map[string]json.RawMessage
	raw    []byte
}

func (r reply) str(key string) string {
	var s string
	json.Unmarshal(r.body[key], &s)
	return s
}

func (b *browser) do(method, path string, body any, hdr ...string) reply {
	b.f.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, b.f.origin+path, rd)
	req.Header.Set("Origin", b.f.origin)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if b.csrf != "" {
		req.Header.Set("X-CSRF-Token", b.csrf)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := b.c.Do(req)
	if err != nil {
		b.f.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	r := reply{status: resp.StatusCode, raw: raw}
	json.Unmarshal(raw, &r.body)
	return r
}

func (b *browser) enroll(name string) reply {
	b.f.t.Helper()
	b.f.v.Auth = b.f.fake
	token, _, err := b.f.v.InvitePasskey(name)
	if err != nil {
		b.f.t.Fatal(err)
	}
	opts := b.do("POST", "/r/api/enroll/options", map[string]string{"token": token})
	if opts.status != 200 {
		b.f.t.Fatalf("enroll options: %d %s", opts.status, opts.raw)
	}
	r := b.do("POST", "/r/api/enroll/finish", map[string]any{"ceremony": opts.str("ceremony"), "credential": b.auth.create(b.f.t, opts.body["options"])})
	if r.status == 200 {
		b.csrf = r.str("csrf")
	}
	b.f.fake.Reasons = nil // the invite's sheet was on the Mac, as intended
	return r
}

// withPasskey retries a 401 passkey_required reply with an assertion.
func (b *browser) withPasskey(path string, body map[string]any) reply {
	b.f.t.Helper()
	r := b.do("POST", path, body)
	if r.status != 401 || string(r.body["passkey_required"]) != "true" {
		return r
	}
	body["ceremony"] = r.str("ceremony")
	body["credential"] = b.auth.get(b.f.t, r.body["options"])
	return b.do("POST", path, body)
}

func TestPasskeyEnrollLoginAndReveal(t *testing.T) {
	f := newFixture(t)
	b := f.browser()

	// Page and session before sign-in.
	if r := b.do("GET", "/r/enroll", nil); r.status != 200 || !bytes.Contains(r.raw, []byte(`id="root"`)) {
		t.Fatalf("page = %d", r.status)
	}
	if r := b.do("GET", "/r/api/session", nil); r.status != 401 {
		t.Fatalf("session before login = %d", r.status)
	}
	if r := b.do("POST", "/r/api/enroll/options", map[string]string{"token": "nope"}); r.status != 403 {
		t.Fatalf("bad token = %d %s", r.status, r.raw)
	}

	r := b.enroll("laptop")
	if r.status != 200 || r.str("passkey") != "laptop" {
		t.Fatalf("enroll finish = %d %s", r.status, r.raw)
	}
	ra, _ := f.v.RemoteAuth()
	keys, _ := f.v.Store.ListPasskeys(ra)
	if len(keys) != 1 || !keys[0].Valid || !keys[0].PRF || keys[0].RPID != "localhost" {
		t.Fatalf("passkeys = %+v", keys)
	}

	// Only remote-enabled environments are listed or readable.
	r = b.do("GET", "/r/api/envs", nil)
	var envs []envJSON
	json.Unmarshal(r.raw, &envs)
	if r.status != 200 || len(envs) != 2 || envs[0].Name != "ai" || envs[1].Name != "dev" {
		t.Fatalf("envs = %d %s", r.status, r.raw)
	}
	if r := b.do("GET", "/r/api/secrets?project=myapp&env=off", nil); r.status != 404 {
		t.Fatalf("remote-off secrets = %d", r.status)
	}
	if r := b.do("GET", "/r/api/secrets?project=myapp&env=dev", nil); r.status != 200 || !bytes.Contains(r.raw, []byte(`"API_KEY"`)) || bytes.Contains(r.raw, []byte("value-dev")) {
		t.Fatalf("secrets = %d %s", r.status, r.raw)
	}

	// An always environment needs a fresh passkey assertion per reveal, and
	// never opens a Touch ID sheet.
	r = b.do("POST", "/r/api/reveal", map[string]any{"project": "myapp", "env": "dev", "names": []string{"API_KEY"}})
	if r.status != 401 || string(r.body["passkey_required"]) != "true" {
		t.Fatalf("reveal without passkey = %d %s", r.status, r.raw)
	}
	// The challenge is bound to the request: it cannot reveal other names.
	other := map[string]any{"project": "myapp", "env": "dev", "names": []string{"DB_URL"}, "ceremony": r.str("ceremony"), "credential": b.auth.get(t, r.body["options"])}
	if r := b.do("POST", "/r/api/reveal", other); r.status != 400 {
		t.Fatalf("re-bound step-up = %d %s", r.status, r.raw)
	}
	r = b.withPasskey("/r/api/reveal", map[string]any{"project": "myapp", "env": "dev", "names": []string{"API_KEY"}})
	if r.status != 200 || !bytes.Contains(r.raw, []byte(`"API_KEY":"value-dev"`)) {
		t.Fatalf("reveal = %d %s", r.status, r.raw)
	}
	if len(f.fake.Reasons) != 0 {
		t.Fatalf("Touch ID sheets opened: %v", f.fake.Reasons)
	}
	events, _ := f.v.Store.ListEvents(store.EventFilter{Actions: []string{store.ActionSecretReveal}})
	if len(events) != 1 || !strings.HasPrefix(events[0].Detail, "remote-show (passkey laptop") {
		t.Fatalf("audit = %+v", events)
	}

	// Timed environment: locked until a passkey unlock, then silent reads.
	r = b.do("POST", "/r/api/unlock", map[string]any{"project": "myapp", "env": "ai", "duration": "30m"})
	if r.status != 401 {
		t.Fatalf("unlock without passkey = %d", r.status)
	}
	r = b.withPasskey("/r/api/unlock", map[string]any{"project": "myapp", "env": "ai", "duration": "30m"})
	if r.status != 200 || string(r.body["unlocked_until"]) == "null" {
		t.Fatalf("unlock = %d %s", r.status, r.raw)
	}
	r = b.do("POST", "/r/api/reveal", map[string]any{"project": "myapp", "env": "ai", "names": []string{"API_KEY", "DB_URL"}})
	if r.status != 200 || !bytes.Contains(r.raw, []byte(`"DB_URL":"postgres://ai"`)) {
		t.Fatalf("unlocked reveal = %d %s", r.status, r.raw)
	}
	if r := b.do("POST", "/r/api/lock", map[string]any{"project": "myapp", "env": "ai"}); r.status != 200 || string(r.body["unlocked_until"]) != "null" {
		t.Fatalf("lock = %d %s", r.status, r.raw)
	}
	if r := b.do("POST", "/r/api/reveal", map[string]any{"project": "myapp", "env": "ai", "names": []string{"API_KEY"}}); r.status != 401 {
		t.Fatalf("reveal after lock = %d", r.status)
	}
	if r := b.do("POST", "/r/api/unlock", map[string]any{"project": "myapp", "env": "dev", "duration": "30m"}); r.status != 409 {
		t.Fatalf("unlock always env = %d", r.status)
	}

	// CSRF and Origin are enforced on signed-in POSTs.
	csrf := b.csrf
	b.csrf = ""
	if r := b.do("POST", "/r/api/lock", map[string]any{"project": "myapp", "env": "ai"}); r.status != 403 {
		t.Fatalf("missing csrf = %d", r.status)
	}
	b.csrf = csrf
	if r := b.do("POST", "/r/api/lock", map[string]any{"project": "myapp", "env": "ai"}, "Origin", "https://evil.example"); r.status != 403 {
		t.Fatalf("cross-origin = %d", r.status)
	}

	// A new browser signs in with the same passkey (discoverable login).
	b2 := f.browser()
	b2.auth = b.auth
	opts := b2.do("POST", "/r/api/login/options", map[string]any{})
	r = b2.do("POST", "/r/api/login/finish", map[string]any{"ceremony": opts.str("ceremony"), "credential": b2.auth.get(t, opts.body["options"])})
	if r.status != 200 || r.str("passkey") != "laptop" {
		t.Fatalf("login = %d %s", r.status, r.raw)
	}
	// A ceremony answers once.
	if r := b2.do("POST", "/r/api/login/finish", map[string]any{"ceremony": opts.str("ceremony"), "credential": b2.auth.get(t, opts.body["options"])}); r.status != 400 {
		t.Fatalf("replayed login = %d", r.status)
	}

	// Revoking the passkey ends its sessions.
	if err := f.v.Store.RevokePasskey(keys[0].ID); err != nil {
		t.Fatal(err)
	}
	if r := b.do("GET", "/r/api/session", nil); r.status != 401 {
		t.Fatalf("session after revoke = %d", r.status)
	}
	opts = b2.do("POST", "/r/api/login/options", map[string]any{})
	if r := b2.do("POST", "/r/api/login/finish", map[string]any{"ceremony": opts.str("ceremony"), "credential": b2.auth.get(t, opts.body["options"])}); r.status != 403 {
		t.Fatalf("login with revoked passkey = %d %s", r.status, r.raw)
	}
}

func TestPasskeyRequiresUserVerificationAndValidLink(t *testing.T) {
	f := newFixture(t)
	b := f.browser()
	b.auth.noUV = true
	if r := b.enroll("nouv"); r.status != 403 {
		t.Fatalf("enroll without UV = %d %s", r.status, r.raw)
	}
	// The link is single-use; a failed finish does not spend it, but a
	// successful one does.
	b.auth.noUV = false
	f.v.Auth = f.fake
	token, _, _ := f.v.InvitePasskey("ok")
	opts := b.do("POST", "/r/api/enroll/options", map[string]string{"token": token})
	cred := b.auth.create(t, opts.body["options"])
	if r := b.do("POST", "/r/api/enroll/finish", map[string]any{"ceremony": opts.str("ceremony"), "credential": cred}); r.status != 200 {
		t.Fatalf("enroll = %d %s", r.status, r.raw)
	}
	if r := b.do("POST", "/r/api/enroll/options", map[string]string{"token": token}); r.status != 403 {
		t.Fatalf("reused link = %d", r.status)
	}
	// Creating an invite asks for Touch ID; a refusal creates nothing.
	f.fake.Err = auth.ErrCanceled
	if _, _, err := f.v.InvitePasskey("x"); err == nil {
		t.Fatal("invite without Touch ID")
	}
}

func TestTamperedPasskeyRowIsIgnored(t *testing.T) {
	f := newFixture(t)
	b := f.browser()
	if r := b.enroll("laptop"); r.status != 200 {
		t.Fatalf("enroll = %d", r.status)
	}
	ra, _ := f.v.RemoteAuth()
	keys, _ := f.v.Store.ListPasskeys(ra)
	// Someone with database access swaps in their own key: the MAC breaks.
	evil := newSoftAuth(t, "localhost", f.origin)
	mustExec(t, f.dbPath, `UPDATE passkeys SET credential_id=? WHERE id=?`, evil.credID, keys[0].ID)
	keys, _ = f.v.Store.ListPasskeys(ra)
	if keys[0].Valid {
		t.Fatal("tampered passkey still valid")
	}
}

// mustExec edits the database behind the store's back, like an attacker
// with file access would.
func mustExec(t *testing.T, path, q string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatal(err)
	}
}

// ---- devices ----

func (f *fixture) enrollDevice(scopes ...store.Env) *Client {
	f.t.Helper()
	f.v.Auth = f.fake
	token, _, err := f.v.InviteDevice("vps", scopes, 24*time.Hour)
	if err != nil {
		f.t.Fatal(err)
	}
	cfg, err := Enroll(context.Background(), f.origin, token, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	f.fake.Reasons = nil
	return NewClient(cfg)
}

func TestDeviceReads(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	c := f.enrollDevice(f.ai, f.dev)
	if c.Config.DeviceID == 0 || len(c.Config.Scopes) != 2 {
		t.Fatalf("config = %+v", c.Config)
	}
	envs, err := c.Envs(ctx)
	if err != nil || len(envs) != 2 || envs[0].Status != "locked" || envs[1].Status != "always" {
		t.Fatalf("envs = %+v %v", envs, err)
	}
	if list, err := c.Secrets(ctx, "myapp", "ai"); err != nil || len(list) != 2 {
		t.Fatalf("secrets = %+v %v", list, err)
	}
	// Locked: 423 and no sheet.
	if _, err := c.Reveal(ctx, "myapp", "ai", nil); StatusOf(err) != 423 {
		t.Fatalf("locked reveal = %v", err)
	}
	// Always-policy environments can never be read by a device.
	if _, err := c.Reveal(ctx, "myapp", "dev", nil); StatusOf(err) != 403 {
		t.Fatalf("always reveal = %v", err)
	}
	// Out of scope.
	if _, err := c.Reveal(ctx, "myapp", "off", nil); StatusOf(err) != 403 {
		t.Fatalf("out of scope = %v", err)
	}
	if len(f.fake.Reasons) != 0 {
		t.Fatalf("Touch ID sheets opened: %v", f.fake.Reasons)
	}
	// Unlocked on the Mac: readable, end-to-end encrypted.
	if _, err := f.v.Unlock(f.ai, "10m"); err != nil {
		t.Fatal(err)
	}
	vals, err := c.Reveal(ctx, "myapp", "ai", nil)
	if err != nil || string(vals["API_KEY"]) != "value-ai" || string(vals["DB_URL"]) != "postgres://ai" {
		t.Fatalf("reveal = %v %v", vals, err)
	}
	events, _ := f.v.Store.ListEvents(store.EventFilter{Actions: []string{store.ActionSecretReveal}, Env: "ai"})
	if len(events) != 2 || !strings.HasPrefix(events[0].Detail, "device-read (vps #") {
		t.Fatalf("audit = %+v", events)
	}
	// Remote access off: refused even while unlocked.
	if err := f.v.SetRemoteAccess(f.ai, false); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Reveal(ctx, "myapp", "ai", nil); StatusOf(err) != 403 {
		t.Fatalf("remote off = %v", err)
	}
	// Revoked devices are rejected.
	if err := f.v.Store.RevokeDevice(c.Config.DeviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Envs(ctx); StatusOf(err) != 401 {
		t.Fatalf("revoked = %v", err)
	}
}

// recorder captures the last request so it can be replayed verbatim.
type recorder struct {
	last *http.Request
	body []byte
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	r.body, _ = io.ReadAll(req.Body)
	req.Body = io.NopCloser(bytes.NewReader(r.body))
	r.last = req
	return http.DefaultTransport.RoundTrip(req)
}

func TestDeviceSignatureChecks(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	c := f.enrollDevice(f.ai)
	rec := &recorder{}
	c.HTTP = &http.Client{Transport: rec}
	if _, err := c.Envs(ctx); err != nil {
		t.Fatal(err)
	}
	send := func(mutate func(*http.Request, []byte) []byte) int {
		body := mutate(rec.last, append([]byte(nil), rec.body...))
		req, _ := http.NewRequest("POST", rec.last.URL.String(), bytes.NewReader(body))
		req.Header = rec.last.Header.Clone()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if s := send(func(r *http.Request, b []byte) []byte { return b }); s != 401 {
		t.Fatalf("replay = %d", s)
	}
	// Fresh nonce but the old signature.
	if s := send(func(r *http.Request, b []byte) []byte {
		r.Header.Set(HeaderNonce, "AAAAAAAAAAAAAAAAAAAAAAAA")
		return b
	}); s != 401 {
		t.Fatalf("forged nonce = %d", s)
	}
	// Old clock.
	c.Now = func() time.Time { return time.Now().Add(-10 * time.Minute) }
	if _, err := c.Envs(ctx); StatusOf(err) != 401 {
		t.Fatalf("stale clock = %v", err)
	}
	c.Now = time.Now
	// Someone else's key under this device id.
	other := f.enrollDevice(f.ai)
	other.Config.DeviceID = c.Config.DeviceID
	if _, err := other.Envs(ctx); StatusOf(err) != 401 {
		t.Fatalf("wrong key = %v", err)
	}
	// Enrollment tokens are single-use.
	f.v.Auth = f.fake
	token, _, _ := f.v.InviteDevice("x", []store.Env{f.ai}, 2*time.Hour)
	if _, err := Enroll(ctx, f.origin, token, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Enroll(ctx, f.origin, token, nil); StatusOf(err) != 403 {
		t.Fatalf("reused token = %v", err)
	}
	// Requests for another host are refused (DNS rebinding).
	u, _ := url.Parse(f.origin)
	req, _ := http.NewRequest("POST", "http://127.0.0.1:"+u.Port()+"/d/api/envs", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("wrong host = %d", resp.StatusCode)
	}
}
