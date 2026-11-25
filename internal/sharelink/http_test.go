package sharelink

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/crypto"
	"github.com/brianineza/mac-secrets/internal/keychain"
	"github.com/brianineza/mac-secrets/internal/public"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
)

const origin = "https://share.example.com"

type fixture struct {
	v      *vault.Vault
	fake   *auth.Fake
	srv    *public.Server
	env    store.Env
	mu     sync.Mutex
	notes  []string
	notify chan struct{}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "secrets.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	f := &fixture{fake: &auth.Fake{}, notify: make(chan struct{}, 10)}
	f.v = &vault.Vault{Store: s, Keys: keychain.NewMemory(), Auth: f.fake, Service: "test"}
	if f.env, err = f.v.Resolve("", ""); err != nil {
		t.Fatal(err)
	}
	if err := f.v.Add(f.env, "API_KEY", []byte("sk-live-123"), vault.Options{}); err != nil {
		t.Fatal(err)
	}
	if f.srv, err = public.New(public.Config{PublicURL: origin, ClientIPHeader: "CF-Connecting-IP"}); err != nil {
		t.Fatal(err)
	}
	Register(f.v, f.srv, Options{PollInterval: 10 * time.Millisecond, MaxWait: time.Second, Logf: t.Logf, Notify: func(title, body string) {
		f.mu.Lock()
		f.notes = append(f.notes, title+" | "+body)
		f.mu.Unlock()
		f.notify <- struct{}{}
	}})
	return f
}

func (f *fixture) do(method, path, body string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
	r.Host = "share.example.com"
	r.Header.Set("CF-Connecting-IP", "203.0.113.5")
	if method == "POST" {
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	f.srv.ServeHTTP(w, r)
	return w
}

type browser struct {
	priv            *ecdh.PrivateKey
	id, secret      string
	key, pub, proof []byte
}

func newBrowser(t *testing.T, url, password string) *browser {
	t.Helper()
	rest := strings.TrimPrefix(url, origin+"/s/")
	id, secret, _ := strings.Cut(rest, "#")
	b := &browser{id: id, secret: secret}
	b.priv, _ = ecdh.P256().GenerateKey(rand.Reader)
	b.pub = b.priv.PublicKey().Bytes()
	var err error
	if b.key, err = crypto.ShareKey(id, secret, password); err != nil {
		t.Fatal(err)
	}
	b.proof, _ = crypto.ShareProof(b.key, id, b.pub)
	return b
}

func (b *browser) body(name string) string {
	data, _ := json.Marshal(map[string]any{"public_key": b.pub, "proof": b.proof, "name": name})
	return string(data)
}

func TestShareFlowOverHTTP(t *testing.T) {
	f := newFixture(t)
	link, err := f.v.CreateShare(f.env, vault.ShareOptions{Names: []string{"API_KEY"}, Label: "alice", Origin: origin})
	if err != nil {
		t.Fatal(err)
	}
	b := newBrowser(t, link.URL, link.Password)

	if w := f.do("GET", "/s/"+b.id, ""); w.Code != 200 || !strings.Contains(w.Body.String(), "<div id=\"root\">") || w.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("page = %d %q", w.Code, w.Body.String())
	}
	// The admin page and API are not reachable here.
	if w := f.do("GET", "/api/secrets", ""); w.Code != 404 {
		t.Fatalf("/api/secrets = %d", w.Code)
	}
	// A cross-site POST is refused before anything else.
	if w := f.do("POST", "/s/"+b.id+"/requests", b.body("Alice"), "Origin", "https://evil.example"); w.Code != 403 {
		t.Fatalf("cross-origin = %d", w.Code)
	}
	wrong := newBrowser(t, link.URL, "WRONG-WRONG-WRNG")
	if w := f.do("POST", "/s/"+b.id+"/requests", wrong.body("Mallory")); w.Code != 403 || !strings.Contains(w.Body.String(), "Wrong password") {
		t.Fatalf("wrong password = %d %s", w.Code, w.Body.String())
	}

	w := f.do("POST", "/s/"+b.id+"/requests", b.body("Alice"))
	if w.Code != 201 {
		t.Fatalf("create = %d %s", w.Code, w.Body.String())
	}
	var created createResponse
	json.Unmarshal(w.Body.Bytes(), &created)
	if created.Code != crypto.ShareCode(b.id, b.pub) || created.Env != "default" || created.Label != "alice" || len(created.Names) != 1 {
		t.Fatalf("created = %+v", created)
	}
	select {
	case <-f.notify:
	case <-time.After(time.Second):
		t.Fatal("no notification")
	}
	f.mu.Lock()
	note := f.notes[0]
	f.mu.Unlock()
	if !strings.Contains(note, "Share request from Alice") || !strings.Contains(note, created.Code) || !strings.Contains(note, "share approve "+created.RequestID[:8]) {
		t.Fatalf("notification = %q", note)
	}
	if len(f.fake.Reasons) != 0 {
		t.Fatalf("public request prompted: %v", f.fake.Reasons)
	}

	poll := "/s/" + b.id + "/requests/" + created.RequestID
	if w := f.do("GET", poll, ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"pending"`) {
		t.Fatalf("poll = %d %s", w.Code, w.Body.String())
	}
	// Approve while a long poll waits; the poll returns the envelope.
	done := make(chan *httptest.ResponseRecorder)
	go func() { done <- f.do("GET", poll+"?wait=5", "") }()
	time.Sleep(50 * time.Millisecond)
	if _, err := f.v.ApproveShareRequest(created.RequestID); err != nil {
		t.Fatal(err)
	}
	w = <-done
	var got pollResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Status != store.RequestDelivered || len(got.Envelope) == 0 {
		t.Fatalf("long poll = %d %s", w.Code, w.Body.String())
	}
	var env crypto.Envelope
	json.Unmarshal(got.Envelope, &env)
	pt, err := crypto.OpenEnvelope(b.priv, env, crypto.ShareInfo(b.id, created.RequestID), b.key)
	if err != nil || !strings.Contains(string(pt), `"value":"sk-live-123"`) {
		t.Fatalf("open = %s %v", pt, err)
	}
	// Collected once; the link is used up.
	if w := f.do("GET", poll, ""); !strings.Contains(w.Body.String(), `"status":"delivered"`) || strings.Contains(w.Body.String(), "envelope") {
		t.Fatalf("second poll = %s", w.Body.String())
	}
	again := newBrowser(t, link.URL, link.Password)
	if w := f.do("POST", "/s/"+b.id+"/requests", again.body("Alice")); w.Code != 404 {
		t.Fatalf("reuse = %d %s", w.Code, w.Body.String())
	}
	if w := f.do("GET", "/s/"+b.id+"/requests/nope", ""); w.Code != 404 {
		t.Fatalf("unknown request = %d", w.Code)
	}
}

func TestShareHTTPErrors(t *testing.T) {
	f := newFixture(t)
	link, _ := f.v.CreateShare(f.env, vault.ShareOptions{Names: []string{"API_KEY"}, Origin: origin})
	b := newBrowser(t, link.URL, link.Password)
	cases := []struct {
		name, path, body string
		code             int
	}{
		{"unknown share", "/s/unknown/requests", b.body("A"), 404},
		{"bad key", "/s/" + b.id + "/requests", `{"public_key":"` + base64.StdEncoding.EncodeToString([]byte("x")) + `","proof":"","name":"A"}`, 400},
		{"no name", "/s/" + b.id + "/requests", b.body("  "), 400},
		{"unknown field", "/s/" + b.id + "/requests", `{"extra":1}`, 400},
	}
	for _, c := range cases {
		if w := f.do("POST", c.path, c.body); w.Code != c.code {
			t.Errorf("%s = %d %s, want %d", c.name, w.Code, w.Body.String(), c.code)
		}
	}
	// Burning the link answers 410 on the last wrong password.
	for i := 1; i <= store.MaxShareFailures; i++ {
		w := f.do("POST", "/s/"+b.id+"/requests", newBrowser(t, link.URL, fmt.Sprintf("WRONG%d", i)).body("M"), "CF-Connecting-IP", fmt.Sprintf("198.51.100.%d", i))
		want := 403
		if i == store.MaxShareFailures {
			want = 410
		}
		if w.Code != want {
			t.Fatalf("attempt %d = %d %s", i, w.Code, w.Body.String())
		}
	}
	// Per-IP rate limit on request creation.
	codes := map[int]int{}
	for range 12 {
		codes[f.do("POST", "/s/x/requests", b.body("A"), "CF-Connecting-IP", "192.0.2.1").Code]++
	}
	if codes[429] != 2 {
		t.Fatalf("rate limit codes = %v", codes)
	}
}
