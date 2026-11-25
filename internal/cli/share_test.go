package cli

import (
	"crypto/ecdh"
	"crypto/rand"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/brianineza/mac-secrets/internal/crypto"
	"github.com/brianineza/mac-secrets/internal/public"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
)

var linkRE = regexp.MustCompile(`Link: +(https://[^/]+)/s/([^#\s]+)#(\S+)\nPassword: +(\S+)`)

// requestAs files a recipient request directly through the vault, as the
// public listener would.
func requestAs(t *testing.T, h *harness, origin, id, secret, password, name string) store.ShareRequest {
	t.Helper()
	s, err := store.Open(h.db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	v := &vault.Vault{Store: s, Keys: h.keys, Auth: h.auth}
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	key, err := crypto.ShareKey(id, secret, password)
	if err != nil {
		t.Fatal(err)
	}
	proof, _ := crypto.ShareProof(key, id, priv.PublicKey().Bytes())
	r, _, err := v.RequestShare(vault.ShareRequestInput{ShareID: id, Origin: origin, PublicKey: priv.PublicKey().Bytes(), Proof: proof, Requester: name, ClientIP: "203.0.113.1"})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestShareCommands(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "API_KEY", "sk-123")
	h.ok("", "add", "DB_URL", "postgres://x")
	h.fail("no public URL yet", "share", "create", "API_KEY")
	h.fail("or use --all", "share", "create")
	h.fail("or use --all", "share", "create", "API_KEY", "--all")

	h.env[EnvPublicURL] = "https://secrets.example.com"
	out := h.ok("", "share", "create", "API_KEY", "--label", "alice")
	m := linkRE.FindStringSubmatch(out)
	if m == nil || !strings.Contains(out, "Shares:    default/default: API_KEY") || !strings.Contains(out, "one use") {
		t.Fatalf("create output:\n%s", out)
	}
	origin, id, secret, password := m[1], m[2], m[3], m[4]
	if len(h.auth.Reasons) != 0 {
		t.Fatalf("create prompted: %v", h.auth.Reasons)
	}

	r := requestAs(t, h, origin, id, secret, password, "Alice\x1b]0;evil\x07")
	out = h.ok("", "share", "ls")
	if !strings.Contains(out, shortID(r.ID)) || !strings.Contains(out, r.Code) || !strings.Contains(out, "alice") || strings.ContainsAny(out, "\x1b\x07") {
		t.Fatalf("ls output:\n%q", out)
	}
	out = h.ok("", "share", "approve", shortID(r.ID))
	if !strings.Contains(out, "Approved "+shortID(r.ID)) || !strings.Contains(out, "API_KEY") {
		t.Fatalf("approve output: %s", out)
	}
	if n := len(h.auth.Reasons); n != 1 || !strings.Contains(h.auth.Reasons[0], `share secret "API_KEY" from default/default`) || !strings.Contains(h.auth.Reasons[0], r.Code) {
		t.Fatalf("reasons = %q", h.auth.Reasons)
	}
	h.fail("no longer waiting", "share", "approve", r.ID)
	if out := h.ok("", "share", "ls"); strings.Contains(out, shortID(id)) {
		t.Fatalf("used link still listed as active:\n%s", out)
	}
	if out := h.ok("", "share", "ls", "--all"); !strings.Contains(out, "used") || !strings.Contains(out, "1/1") {
		t.Fatalf("ls --all:\n%s", out)
	}

	// Whole environment, two uses; deny and revoke never prompt.
	out = h.ok("", "share", "create", "--all", "--uses", "2", "--expires", "2h", "--public-url", "https://secrets.example.com")
	m = linkRE.FindStringSubmatch(out)
	if m == nil || !strings.Contains(out, "default/default (all)") || !strings.Contains(out, "2 uses") {
		t.Fatalf("create --all output:\n%s", out)
	}
	r = requestAs(t, h, m[1], m[2], m[3], m[4], "Bob")
	h.ok("", "share", "deny", r.ID)
	h.ok("", "share", "revoke", m[2][:6])
	if len(h.auth.Reasons) != 1 {
		t.Fatalf("deny/revoke prompted: %v", h.auth.Reasons)
	}
	h.fail("not found", "share", "approve", "zzzzzzzz")
	h.fail("too short", "share", "revoke", "ab")
	h.fail("between 1m", "share", "create", "API_KEY", "--expires", "200h")
	h.fail("uses must be", "share", "create", "API_KEY", "--uses", "11")
	out = h.ok("", "history", "--action", "share.create,share.request,share.approve,share.deny,share.revoke")
	for _, want := range []string{"share.create", "share.request", "share.approve", "share.deny", "share.revoke"} {
		if !strings.Contains(out, want) {
			t.Errorf("history missing %s:\n%s", want, out)
		}
	}
}

func TestShareFeatureRegistersRoutes(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "API_KEY", "sk-123")
	var feature *PublicFeature
	for i := range publicFeatures {
		if publicFeatures[i].Name == "share" {
			feature = &publicFeatures[i]
		}
	}
	if feature == nil {
		t.Fatal("share feature not registered")
	}
	srv, err := public.New(public.Config{PublicURL: "https://pub.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	h.env[EnvShareNotify] = "off"
	app := &App{Getenv: func(k string) string { return h.env[k] }, Keys: h.keys, Auth: h.auth, Stderr: &strings.Builder{}}
	defer app.Close()
	v, err := app.Vault()
	if err != nil {
		t.Fatal(err)
	}
	if err := feature.Register(app, v, srv); err != nil {
		t.Fatal(err)
	}
	// serve records its origin, so new links default to it.
	if got, _, _ := v.Store.GetMeta(store.MetaShareOrigin); got != "https://pub.example.com" {
		t.Fatalf("saved origin = %q", got)
	}
	out := h.ok("", "share", "create", "API_KEY")
	if !strings.Contains(out, "https://pub.example.com/s/") {
		t.Fatalf("link does not use the serve origin:\n%s", out)
	}
	req := httptest.NewRequest("GET", "https://pub.example.com/s/anything", nil)
	req.Host = "pub.example.com"
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("GET /s/{id} = %d", w.Code)
	}
}
