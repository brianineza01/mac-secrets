package public

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseOrigin(t *testing.T) {
	good := map[string]string{
		"https://Secrets.Example.com":  "https://secrets.example.com",
		"https://secrets.example.com/": "https://secrets.example.com",
		"https://h.example:8443":       "https://h.example:8443",
		"http://localhost:8787":        "http://localhost:8787",
		"http://127.0.0.1:8787":        "http://127.0.0.1:8787",
	}
	for in, want := range good {
		got, _, _, err := ParseOrigin(in)
		if err != nil || got != want {
			t.Errorf("ParseOrigin(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "http://secrets.example.com", "https://h/path", "https://u:p@h", "https://h?x=1", "ftp://h", "secrets.example.com"} {
		if _, _, _, err := ParseOrigin(in); err == nil {
			t.Errorf("ParseOrigin(%q) accepted", in)
		}
	}
}

func newTest(t *testing.T, url string) *Server {
	t.Helper()
	s, err := New(Config{PublicURL: url, ClientIPHeader: "CF-Connecting-IP"})
	if err != nil {
		t.Fatal(err)
	}
	s.HandleFunc("GET /r", s.ServePage)
	s.HandleFunc("POST /r/api/echo", func(w http.ResponseWriter, r *http.Request) {
		if !s.CheckBrowserPost(w, r) {
			return
		}
		var body struct{ X string }
		if err := Decode(w, r, 64, &body); err != nil {
			Fail(w, 400, err.Error())
			return
		}
		JSON(w, 200, map[string]string{"x": body.X, "ip": s.ClientIP(r)})
	})
	return s
}

func do(s *Server, method, host, path, origin, ctype, body string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://"+host+path, strings.NewReader(body))
	r.Host = host
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestServer(t *testing.T) {
	s := newTest(t, "https://secrets.example.com")
	o := "https://secrets.example.com"
	if w := do(s, "GET", "secrets.example.com", "/healthz", "", "", ""); w.Code != 200 {
		t.Fatalf("healthz = %d", w.Code)
	}
	if w := do(s, "GET", "evil.example", "/healthz", "", "", ""); w.Code != http.StatusMisdirectedRequest {
		t.Fatalf("wrong host = %d", w.Code)
	}
	w := do(s, "GET", "secrets.example.com", "/r", "", "", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "<div id=\"root\">") {
		t.Fatalf("page = %d %q", w.Code, w.Body.String())
	}
	h := w.Header()
	if h.Get("Content-Security-Policy") != CSP || h.Get("Strict-Transport-Security") == "" || h.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("headers = %v", h)
	}
	// The admin page and its API are never served here.
	for _, p := range []string{"/", "/index.html", "/api/session", "/login?token=x"} {
		if w := do(s, "GET", "secrets.example.com", p, "", "", ""); w.Code != 404 {
			t.Errorf("GET %s = %d, want 404", p, w.Code)
		}
	}
	if w := do(s, "POST", "secrets.example.com", "/r/api/echo", "https://evil.example", "application/json", `{"X":"a"}`); w.Code != 403 {
		t.Errorf("cross-origin post = %d", w.Code)
	}
	if w := do(s, "POST", "secrets.example.com", "/r/api/echo", o, "text/plain", `{"X":"a"}`); w.Code != 415 {
		t.Errorf("text/plain post = %d", w.Code)
	}
	if w := do(s, "POST", "secrets.example.com", "/r/api/echo", o, "application/json", `{"X":"a","Y":1}`); w.Code != 400 {
		t.Errorf("unknown field = %d", w.Code)
	}
	w = do(s, "POST", "secrets.example.com", "/r/api/echo", o, "application/json", `{"X":"a"}`, "CF-Connecting-IP", "203.0.113.9")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"ip":"203.0.113.9"`) {
		t.Errorf("echo = %d %s", w.Code, w.Body.String())
	}
	if s.CookieName("ms") != "__Host-ms" || s.Hostname() != "secrets.example.com" {
		t.Errorf("cookie/hostname = %s %s", s.CookieName("ms"), s.Hostname())
	}
	local := newTest(t, "http://localhost:8787")
	if local.CookieName("ms") != "ms" || local.Hostname() != "localhost" || local.Secure() {
		t.Error("localhost origin should not be secure")
	}
}

func TestLimiter(t *testing.T) {
	now := time.Unix(0, 0)
	l := NewLimiter(2, time.Minute)
	l.now = func() time.Time { return now }
	if !l.Allow("a") || !l.Allow("a") || l.Allow("a") || !l.Allow("b") {
		t.Fatal("limit not applied per key")
	}
	now = now.Add(time.Minute)
	if !l.Allow("a") {
		t.Fatal("window did not reset")
	}
}
