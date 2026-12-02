package oneshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"
	"unicode/utf8"
)

func serverFixture(t *testing.T, password bool) (*server, Sealed, claimRequest) {
	t.Helper()
	sealed, err := Seal(Payload{Name: "KEY", Value: []byte("secret")}, password)
	if err != nil {
		t.Fatal(err)
	}
	auth, _ := LinkAuthToken(sealed.ID, sealed.Key)
	claim, _ := Claim(sealed.ID, sealed.Key, sealed.Password)
	client, _ := randomToken(32)
	s := &server{id: sealed.ID, linkAuthHash: sealed.LinkAuthHash, claimHash: sealed.ClaimHash, password: password, maxAttempts: 3, blob: append([]byte(nil), sealed.Blob...), ready: true, expiresAt: time.Now().Add(time.Hour), now: time.Now, emit: func(Event) {}, hosts: map[string]bool{}, origins: map[string]bool{}, page: testPage}
	s.allow("share.example")
	s.closeWith = func(r Reason, e error) { s.mu.Lock(); s.terminateLocked(r, e); s.mu.Unlock() }
	return s, sealed, claimRequest{LinkAuth: auth, Claim: b64.EncodeToString(claim), ClientID: client}
}
func serveJSON(s *server, action string, body any) *httptest.ResponseRecorder {
	data, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", "https://share.example/"+s.id+"/"+action, bytes.NewReader(data))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}
func responseError(t *testing.T, w *httptest.ResponseRecorder) errorResponse {
	t.Helper()
	var e errorResponse
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil {
		t.Fatal(err)
	}
	return e
}
func TestCanonicalTokensAndPasswordNormalization(t *testing.T) {
	id := b64.EncodeToString(make([]byte, 16))
	key := b64.EncodeToString(make([]byte, 32))
	if !ValidID(id) || !ValidLinkKey(key) || !ValidToken(key) {
		t.Fatal("valid encoding rejected")
	}
	for _, bad := range []string{key + "=", key + "\n", strings.Repeat("/", 43), strings.Repeat("A", 42) + "B", ".."} {
		if ValidToken(bad) {
			t.Fatalf("accepted %q", bad)
		}
	}
	a, _ := DeriveKeys(id, key, "")
	for _, password := range []string{"---", " \t\r\n", "\u2003-\u00a0"} {
		b, err := DeriveKeys(id, key, password)
		if err != nil || !bytes.Equal(a.Encryption, b.Encryption) || !bytes.Equal(a.Claim, b.Claim) {
			t.Fatalf("empty normalized password: %v", err)
		}
	}
	b, _ := DeriveKeys(id, key, "password")
	if !bytes.Equal(a.LinkAuth, b.LinkAuth) || bytes.Equal(a.Claim, b.Claim) {
		t.Fatal("link proof is password-dependent or claim isn't")
	}
}
func TestPayloadLimits(t *testing.T) {
	if _, err := Seal(Payload{Name: "KEY", Value: make([]byte, MaxSecretSize+1)}, false); err == nil {
		t.Fatal("oversized secret accepted")
	}
	if _, err := Seal(Payload{Name: "KEY", Note: strings.Repeat("é", 501)}, false); err == nil {
		t.Fatal("oversized note accepted")
	}
	sealed, err := Seal(Payload{Name: "KEY", Value: make([]byte, MaxSecretSize), Note: strings.Repeat("é", 500)}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(sealed.ID, sealed.Key, "", sealed.Blob); err != nil {
		t.Fatal(err)
	}
}
func TestProofFailuresDoNotSpendAttempts(t *testing.T) {
	for _, password := range []bool{false, true} {
		t.Run(map[bool]string{false: "passwordless", true: "passworded"}[password], func(t *testing.T) {
			s, _, req := serverFixture(t, password)
			wrong, _ := randomToken(32)
			for i := 0; i < 8; i++ {
				bad := req
				bad.LinkAuth = wrong
				w := serveJSON(s, "claim", bad)
				if w.Code != 403 || responseError(t, w).Code != "invalid_link" {
					t.Fatalf("link proof: %d %s", w.Code, w.Body)
				}
				bad = req
				bad.Claim = "malformed"
				if w := serveJSON(s, "claim", bad); w.Code != 400 || responseError(t, w).Code != "invalid_request" {
					t.Fatal(w.Code, w.Body)
				}
				if !password {
					bad.Claim = wrong
					w := serveJSON(s, "claim", bad)
					if w.Code != 403 || responseError(t, w).Code != "invalid_link" {
						t.Fatal(w.Code, w.Body)
					}
				}
			}
			if s.attempts != 0 || s.closed {
				t.Fatalf("invalid link spent attempts: %d %v", s.attempts, s.closed)
			}
			if password {
				req.Claim = wrong
				for i := 2; i >= 0; i-- {
					w := serveJSON(s, "claim", req)
					e := responseError(t, w)
					if w.Code != 403 || e.AttemptsLeft == nil || *e.AttemptsLeft != i || e.Burned != (i == 0) {
						t.Fatal(w.Code, e)
					}
					if i == 1 && !strings.Contains(e.Error, "1 attempt left") {
						t.Fatal(e.Error)
					}
				}
				if !s.closed || s.blob != nil || s.reason != ReasonBurned {
					t.Fatal("burn was not atomic")
				}
				w := httptest.NewRecorder()
				s.meta(w)
				if response := w.Body.String(); !strings.Contains(response, `"attempts_left":0`) {
					t.Fatal(response)
				}
			}
		})
	}
}
func TestLeaseReleaseAndAtomicAck(t *testing.T) {
	s, sealed, req := serverFixture(t, false)
	w := serveJSON(s, "claim", req)
	var out claimResponse
	json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 200 || out.Blob != b64.EncodeToString(sealed.Blob) || out.Lease != req.ClientID {
		t.Fatal(w.Code, w.Body)
	}
	req.Lease = out.Lease
	other := req
	other.ClientID, _ = randomToken(32)
	other.Lease = ""
	if w := serveJSON(s, "claim", other); w.Code != 410 || responseError(t, w).Code != "claimed" {
		t.Fatal(w.Code, w.Body)
	}
	// An old client may retry with either its client ID or its returned lease.
	retry := req
	retry.ClientID = ""
	if w := serveJSON(s, "claim", retry); w.Code != 200 || !strings.Contains(w.Body.String(), out.Blob) {
		t.Fatal(w.Code, w.Body)
	}
	bad := req
	bad.Lease, _ = randomToken(32)
	if w := serveJSON(s, "release", bad); w.Code != 410 {
		t.Fatal(w.Code, w.Body)
	}
	if w := serveJSON(s, "release", req); w.Code != 204 || !s.claimedAt.IsZero() || s.closed {
		t.Fatal(w.Code, w.Body)
	}
	if w := serveJSON(s, "claim", other); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	other.Lease = other.ClientID
	if w := serveJSON(s, "ack", other); w.Code != 204 || !s.closed || s.reason != ReasonDelivered || s.blob != nil {
		t.Fatal("ack did not atomically erase and close", w.Code)
	}
	if w := serveJSON(s, "ack", other); w.Code != 410 {
		t.Fatal("repeat ack", w.Code)
	}
}
func TestGraceExtendsTTLAndReleaseExpires(t *testing.T) {
	for _, release := range []bool{true, false} {
		s, _, req := serverFixture(t, false)
		now := time.Now()
		s.now = func() time.Time { return now }
		s.expiresAt = now.Add(time.Second)
		if w := serveJSON(s, "claim", req); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
		req.Lease = req.ClientID
		now = now.Add(2 * time.Second)
		if s.expireLocked() {
			t.Fatal("original TTL cut short claim grace")
		}
		if release {
			if w := serveJSON(s, "release", req); w.Code != 410 || !s.closed || s.reason != ReasonExpired || s.blob != nil {
				t.Fatal(w.Code, s.reason)
			}
		} else {
			now = now.Add(claimGrace)
			if !s.expireLocked() || s.reason != ReasonClaimed || s.blob != nil {
				t.Fatal("claim grace failed to expire")
			}
		}
	}
}
func TestConcurrentTerminalTransitions(t *testing.T) {
	for range 20 {
		s, _, req := serverFixture(t, true)
		s.maxAttempts = 1
		if w := serveJSON(s, "claim", req); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
		req.Lease = req.ClientID
		wrong := req
		wrong.Claim, _ = randomToken(32)
		var wg sync.WaitGroup
		for _, action := range []string{"ack", "claim", "revoke", "expire", "tunnel"} {
			wg.Add(1)
			go func(action string) {
				defer wg.Done()
				switch action {
				case "ack":
					serveJSON(s, "ack", req)
				case "claim":
					serveJSON(s, "claim", wrong)
				case "revoke":
					s.closeWith(ReasonRevoked, nil)
				case "expire":
					s.closeWith(ReasonExpired, nil)
				case "tunnel":
					s.closeWith(ReasonFailed, errors.New("gone"))
				}
			}(action)
		}
		wg.Wait()
		if !s.closed || s.blob != nil || s.reason == "" {
			t.Fatal("terminal state incomplete")
		}
		reason := s.reason
		s.closeWith(ReasonRevoked, nil)
		if s.reason != reason {
			t.Fatal("terminal reason changed")
		}
	}
}
func TestNonceHostIPAndRateIsolation(t *testing.T) {
	s, _, _ := serverFixture(t, false)
	s.page = fstest.MapFS{"index.html": {Data: []byte(`<meta property="csp-nonce" /><script src="/assets/a.js"></script>`)}}
	var previous string
	for _, path := range []string{"/" + s.id, "/" + s.id + "/"} {
		r := httptest.NewRequest("GET", "https://SHARE.EXAMPLE"+path, nil)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		csp := w.Header().Get("Content-Security-Policy")
		if w.Code != 200 || !strings.Contains(csp, "script-src 'self';") || !strings.Contains(csp, "style-src 'self' 'nonce-") || !strings.Contains(w.Body.String(), `content="`) || csp == previous {
			t.Fatal(w.Code, csp, w.Body)
		}
		previous = csp
	}
	r := httptest.NewRequest("GET", "https://share.example/"+s.id+"/meta", nil)
	r.RemoteAddr = "192.0.2.1:123"
	r.Header.Set("CF-Connecting-IP", "203.0.113.8")
	if got := s.clientIP(r); got != "192.0.2.1" {
		t.Fatal(got)
	}
	s.trustCF = true
	if got := s.clientIP(r); got != "203.0.113.8" {
		t.Fatal(got)
	}
	r.Header.Set("CF-Connecting-IP", "not an IP")
	if got := s.clientIP(r); got != "192.0.2.1" {
		t.Fatal(got)
	}
	for i := 0; i < limiterBurst+5; i++ {
		s.takeIP("attacker")
	}
	if s.takeIP("attacker") || !s.takeIP("recipient") {
		t.Fatal("per-IP rate isolation failed")
	}
	before := len(s.limiters)
	r.Host = "evil.example"
	for range 3 {
		s.ServeHTTP(httptest.NewRecorder(), r)
	}
	if len(s.limiters) != before {
		t.Fatal("host rejected after consuming rate bucket")
	}
	for i := 0; i < 2000; i++ {
		s.takeIP(string(rune(i)) + "ip")
	}
	if len(s.limiters) > 1024 {
		t.Fatal("unbounded IP map")
	}
}

type hookTunnel struct {
	open func(context.Context, string, string, func(string)) (Endpoint, error)
}

func (h hookTunnel) Open(c context.Context, o, p string, a func(string)) (Endpoint, error) {
	return h.open(c, o, p, a)
}
func (hookTunnel) TrustsForwardedIP() bool { return false }

type testEndpoint struct {
	closed atomic.Int32
	done   chan struct{}
}

func (*testEndpoint) URL() string             { return "https://share.example" }
func (e *testEndpoint) Done() <-chan struct{} { return e.done }
func (*testEndpoint) Err() error              { return nil }
func (e *testEndpoint) Close() error          { e.closed.Add(1); return nil }
func TestStartupGatesRequestsAndCancellationCleansUp(t *testing.T) {
	sealed, _ := Seal(Payload{Name: "KEY", Value: []byte("secret")}, false)
	for _, cancelStartup := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		ep := &testEndpoint{done: make(chan struct{})}
		var wake atomic.Int32
		var ready atomic.Int32
		tun := hookTunnel{open: func(ctx context.Context, origin, probe string, allow func(string)) (Endpoint, error) {
			for _, p := range []string{"/" + sealed.ID, "/" + sealed.ID + "/meta", "/assets/share.js"} {
				resp, err := http.Get(origin + p)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != 503 {
					t.Fatalf("startup served %s: %d", p, resp.StatusCode)
				}
			}
			resp, err := http.Get(origin + probe)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 204 {
				t.Fatal(resp.StatusCode)
			}
			if cancelStartup {
				cancel()
			}
			return ep, nil
		}}
		sh, err := Start(ctx, sealed, Options{Tunnel: tun, KeepAwake: func() func() { wake.Add(1); return func() { wake.Add(-1) } }, OnEvent: func(e Event) {
			if e.Kind == EventReady {
				ready.Add(1)
			}
		}})
		if cancelStartup {
			if err == nil || sh != nil || ready.Load() != 0 || ep.closed.Load() != 1 || wake.Load() != 0 {
				t.Fatal("cancelled startup leaked resources or ready event", err)
			}
		} else {
			if err != nil {
				t.Fatal(err)
			}
			sh.Revoke()
			<-sh.Done()
			if ready.Load() != 1 || ep.closed.Load() != 1 || wake.Load() != 0 {
				t.Fatal("resource cleanup failed")
			}
		}
		cancel()
	}
}
func TestStartAndManagerBounds(t *testing.T) {
	sealed, _ := Seal(Payload{Name: "KEY", Value: []byte("secret")}, true)
	for _, opt := range []Options{{TTL: 500 * time.Millisecond}, {TTL: MaxExpiry + time.Second}, {MaxAttempts: -1}, {MaxAttempts: MaxMaxAttempts + 1}} {
		if _, err := Start(context.Background(), sealed, opt); err == nil {
			t.Fatal("invalid options accepted", opt)
		}
	}
	m := &Manager{MaxActiveShares: 1, Options: Options{Tunnel: hookTunnel{open: func(ctx context.Context, _, _ string, _ func(string)) (Endpoint, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}}}
	defer m.Close()
	for _, tc := range []struct {
		ttl      time.Duration
		attempts int
	}{{500 * time.Millisecond, 0}, {MaxExpiry + time.Second, 0}, {0, -1}, {0, MaxMaxAttempts + 1}} {
		if _, err := m.Launch(sealed, Label{}, tc.ttl, tc.attempts); err == nil {
			t.Fatal("invalid launch accepted")
		}
	}
	if _, err := m.Launch(sealed, Label{}, 0, 0); err != nil {
		t.Fatal(err)
	}
	if status := m.List()[0]; status.State != StateStarting || status.Password != "" || status.URL != "" {
		t.Fatal(status)
	}
	other, _ := Seal(Payload{Name: "KEY"}, false)
	if _, err := m.Launch(other, Label{}, 0, 0); !errors.Is(err, ErrTooManyShares) {
		t.Fatal(err)
	}
	if err := m.Revoke(sealed.ID); err != nil {
		t.Fatal(err)
	}
}
func TestManagerScrubsShareReferences(t *testing.T) {
	m := &Manager{Options: Options{Page: testPage}}
	defer m.Close()
	sealed, _ := Seal(Payload{Name: "KEY", Value: []byte("v")}, true)
	if _, err := m.Launch(sealed, Label{}, 0, 0); err != nil {
		t.Fatal(err)
	}
	var sh *Share
	deadline := time.After(5 * time.Second)
	for sh == nil {
		m.mu.Lock()
		sh = m.entries[sealed.ID].share
		m.mu.Unlock()
		if sh == nil {
			select {
			case <-deadline:
				t.Fatal("not live")
			case <-time.After(time.Millisecond):
			}
		}
	}
	if err := m.Revoke(sealed.ID); err != nil {
		t.Fatal(err)
	}
	<-sh.Done()
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[sealed.ID]
	if e.share != nil || e.status.Password != "" || e.status.URL != "" || sh.URL != "" || sh.Password != "" {
		t.Fatal("closed share references retained")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func fakeResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
}
func validTestLink() string {
	return "https://share.example/" + b64.EncodeToString(make([]byte, 16)) + "#" + b64.EncodeToString(make([]byte, 32))
}
func TestLinkAndIPPolicies(t *testing.T) {
	link := validTestLink()
	base, id, key, _ := parseLink(link)
	for _, bad := range []string{base + "//" + id + "#" + key, base + "/" + id + "//#" + key, base + "/" + id + "?a=1#" + key, "https://u@share.example/" + id + "#" + key, base + "/" + id + "/extra#" + key, base + "/" + id + "#short", base + "/../" + id + "#" + key} {
		if _, _, _, err := parseLink(bad); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	if _, _, _, err := parseLink(base + "/" + id + "/#" + key); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host, scheme string
		allow, want  bool
	}{{"127.0.0.1", "http", false, false}, {"127.0.0.1", "http", true, true}, {"localhost", "https", false, false}, {"[::1]", "http", true, true}, {"share.example", "http", true, false}, {"10.0.0.1", "https", true, false}, {"100.64.0.1", "https", true, false}} {
		_, _, _, err := (Receiver{AllowLoopback: tc.allow}).parse(tc.scheme + "://" + tc.host + "/" + id + "#" + key)
		if (err == nil) != tc.want {
			t.Fatal(tc, err)
		}
	}
	for _, address := range []string{"127.0.0.1", "::1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "fc00::1", "169.254.1.1", "fe80::1", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "100.64.0.1", "100.127.255.255", "::ffff:10.0.0.1", "0.1.2.3", "192.0.0.8", "192.0.2.1", "192.88.99.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "240.0.0.1", "2001:db8::1", "64:ff9b::1.2.3.4", "64:ff9b:1::1", "100::1", "2001:2::1", "2001:10::1", "2001:20::1", "2002::1", "3fff::1", "::ffff:198.18.0.1"} {
		if allowedIP(net.ParseIP(address), false) {
			t.Fatal("allowed", address)
		}
		// Check URL literals and resolved destinations through the same policy.
		literal := "https://" + net.JoinHostPort(address, "443") + "/" + id + "#" + key
		if _, _, _, err := (Receiver{}).parse(literal); err == nil {
			t.Fatal("accepted blocked literal", address)
		}
		if conn, err := (Receiver{}).dialContext(context.Background(), "tcp", net.JoinHostPort(address, "443")); err == nil {
			conn.Close()
			t.Fatal("dial allowed blocked address", address)
		}
	}
	if !allowedIP(net.ParseIP("8.8.8.8"), false) || !allowedIP(net.ParseIP("127.0.0.1"), true) {
		t.Fatal("allowed IP rejected")
	}
	// DNS resolution of localhost cannot bypass the default dial policy.
	if conn, err := (Receiver{}).dialContext(context.Background(), "tcp", "localhost:1"); err == nil {
		conn.Close()
		t.Fatal("dial allowed loopback")
	}
}
func TestRedirectRefusal(t *testing.T) {
	var hits atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(200) }))
	defer destination.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, destination.URL, 302) }))
	defer redirect.Close()
	_, id, key, _ := parseLink(validTestLink())
	for _, client := range []*http.Client{nil, redirect.Client()} {
		_, err := (Receiver{AllowLoopback: true, Client: client}).Inspect(context.Background(), redirect.URL+"/"+id+"#"+key)
		if err == nil {
			t.Fatal("redirect accepted")
		}
	}
	if hits.Load() != 0 {
		t.Fatal("followed redirect")
	}
}
func TestResponseBoundsAndGoneMapping(t *testing.T) {
	for _, status := range []int{404, 410, 502, 503, 530} {
		r := Receiver{Client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return fakeResponse(status, `{"error":"closed"}`), nil })}}
		if _, err := r.Inspect(context.Background(), validTestLink()); !errors.Is(err, ErrGone) {
			t.Fatal(status, err)
		}
		if err := protocolError(status, errorResponse{}); !errors.Is(err, ErrGone) {
			t.Fatal(status, err)
		}
	}
	for _, claim := range []bool{false, true} {
		r := Receiver{Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if claim && strings.HasSuffix(req.URL.Path, "/meta") {
				return fakeResponse(200, `{"password":false}`), nil
			}
			limit := 64 << 10
			if claim {
				limit = MaxClaimBodyBytes
			}
			return fakeResponse(200, strings.Repeat(" ", limit+1)), nil
		})}}
		var err error
		if claim {
			_, err = r.Claim(context.Background(), validTestLink(), "")
		} else {
			_, err = r.Inspect(context.Background(), validTestLink())
		}
		if err == nil || !strings.Contains(err.Error(), "size limit") {
			t.Fatal(claim, err)
		}
	}
	r := Receiver{Client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return fakeResponse(403, strings.Repeat("x", (64<<10)+1)), nil
	})}}
	if _, _, err := r.post(context.Background(), "https://share.example/claim", nil, nil); err == nil {
		t.Fatal("oversized error accepted")
	}
}
func TestClaimHandleAndDecryptFailureRelease(t *testing.T) {
	sh, _, _ := start(t, false, Options{})
	r := Receiver{AllowLoopback: true}
	c, err := r.Claim(context.Background(), sh.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-sh.Done():
		t.Fatal("Claim acknowledged prematurely")
	default:
	}
	if err := c.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
	c, err = r.Claim(context.Background(), sh.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Ack(context.Background()); err != nil {
		t.Fatal(err)
	}
	if reason := waitDone(t, sh); reason != ReasonDelivered {
		t.Fatal(reason)
	}
	var released atomic.Bool
	lease, _ := randomToken(32)
	fake := Receiver{Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch {
		case strings.HasSuffix(req.URL.Path, "/meta"):
			return fakeResponse(200, `{"password":false}`), nil
		case strings.HasSuffix(req.URL.Path, "/claim"):
			return fakeResponse(200, `{"blob":"AAAA","lease":"`+lease+`"}`), nil
		case strings.HasSuffix(req.URL.Path, "/release"):
			released.Store(true)
			return fakeResponse(204, ""), nil
		}
		t.Fatal("unexpected request", req.URL)
		return nil, errors.New("unexpected")
	})}}
	_, err = fake.Claim(context.Background(), validTestLink(), "")
	var ce *ClaimError
	if !errors.As(err, &ce) || ce.Code != "decrypt_failed" || !released.Load() {
		t.Fatal(err, released.Load())
	}
}
func TestCloudflaredEnvironmentAllowlist(t *testing.T) {
	t.Setenv("TUNNEL_TOKEN", "private")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "private")
	t.Setenv("HTTP_PROXY", "http://proxy.example")
	t.Setenv("UNRELATED_SECRET", "private")
	env := strings.Join(cloudflaredEnv(), "\n")
	for _, key := range []string{"TUNNEL_TOKEN=", "AWS_SECRET_ACCESS_KEY=", "UNRELATED_SECRET="} {
		if strings.Contains(env, key) {
			t.Fatal("credential leaked", key)
		}
	}
	if !strings.Contains(env, "HTTP_PROXY=http://proxy.example") {
		t.Fatal("proxy lost")
	}
}
func TestTunnelConfigIsolation(t *testing.T) {
	tunnel := fakeTunnel(t, "1")
	original := tunnel.reach
	var config string
	tunnel.reach = func(ctx context.Context, origin, probe string) error {
		// The fake receives exactly the same config arguments as the real binary.
		entries, err := os.ReadDir(tunnelDir())
		if err != nil {
			t.Fatal(err)
		}
		for _, ent := range entries {
			raw, _ := os.ReadFile(tunnelDir() + "/" + ent.Name())
			var record tunnelRecord
			if json.Unmarshal(raw, &record) == nil && record.Owner == os.Getpid() {
				fields := strings.Fields(record.Identity)
				for i, f := range fields {
					if f == "--config" && i+1 < len(fields) {
						config = fields[i+1]
					}
				}
			}
		}
		data, err := os.ReadFile(config)
		if err != nil || len(data) != 0 {
			t.Fatal("missing empty config", config, err)
		}
		return original(ctx, origin, probe)
	}
	sh, _, _ := start(t, false, Options{Tunnel: tunnel})
	sh.Revoke()
	<-sh.Done()
	if _, err := os.Stat(config); !os.IsNotExist(err) {
		t.Fatal("config leaked", err)
	}
}

func TestAnonymousClaimReturnsServerLease(t *testing.T) {
	for _, client := range []string{"", "invalid-client-id"} {
		s, sealed, req := serverFixture(t, false)
		req.ClientID = client
		w := serveJSON(s, "claim", req)
		var out claimResponse
		json.Unmarshal(w.Body.Bytes(), &out)
		if w.Code != 200 || !ValidToken(out.Lease) || out.Lease == client || out.Blob != b64.EncodeToString(sealed.Blob) {
			t.Fatal(w.Code, w.Body)
		}
		req.ClientID = ""
		req.Lease = out.Lease
		if w := serveJSON(s, "claim", req); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
}
func TestMalformedClaimDoesNotBurn(t *testing.T) {
	s, _, _ := serverFixture(t, true)
	for _, body := range []string{`null`, `{`, `{"claim":"x"} {}`, `{"claim":"x","extra":true}`, strings.Repeat("x", 5000)} {
		r := httptest.NewRequest("POST", "https://share.example/"+s.id+"/claim", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 400 || responseError(t, w).Code != "invalid_request" || s.attempts != 0 || s.closed {
			t.Fatal(w.Code, w.Body, s.attempts)
		}
	}
}
func TestClaimErrorsAreStructured(t *testing.T) {
	for _, tc := range []struct {
		code         string
		status, left int
		burned       bool
		cause        error
	}{{"wrong_password", 403, 2, false, ErrWrongKey}, {"invalid_link", 403, 0, false, ErrWrongKey}, {"burned", 403, 0, true, ErrWrongKey}, {"claimed", 410, 0, false, ErrGone}} {
		err := protocolError(tc.status, errorResponse{Code: tc.code, Error: "message", AttemptsLeft: &tc.left, Burned: tc.burned})
		var ce *ClaimError
		if !errors.As(err, &ce) || !errors.Is(err, tc.cause) || ce.Code != tc.code || ce.AttemptsLeft != tc.left || ce.Burned != tc.burned || ce.Message != "message" {
			t.Fatal(err)
		}
	}
}
func TestCancellationDuringKeepAwakePublication(t *testing.T) {
	sealed, _ := Seal(Payload{Name: "KEY"}, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered, proceed := make(chan struct{}), make(chan struct{})
	ep := &testEndpoint{done: make(chan struct{})}
	var stopped, ready atomic.Int32
	result := make(chan error, 1)
	go func() {
		_, err := Start(ctx, sealed, Options{Tunnel: hookTunnel{open: func(context.Context, string, string, func(string)) (Endpoint, error) { return ep, nil }}, KeepAwake: func() func() { close(entered); <-proceed; return func() { stopped.Add(1) } }, OnEvent: func(e Event) {
			if e.Kind == EventReady {
				ready.Add(1)
			}
		}})
		result <- err
	}()
	<-entered
	cancel()
	close(proceed)
	if err := <-result; err == nil || stopped.Load() != 1 || ep.closed.Load() != 1 || ready.Load() != 0 {
		t.Fatal("publication cancellation leaked resources", err)
	}
}
func TestDeadTunnelDuringStartupNeverReady(t *testing.T) {
	sealed, _ := Seal(Payload{Name: "KEY"}, false)
	ep := &testEndpoint{done: make(chan struct{})}
	close(ep.done)
	var ready atomic.Int32
	_, err := Start(context.Background(), sealed, Options{Tunnel: hookTunnel{open: func(context.Context, string, string, func(string)) (Endpoint, error) { return ep, nil }}, OnEvent: func(e Event) {
		if e.Kind == EventReady {
			ready.Add(1)
		}
	}})
	if err == nil || ready.Load() != 0 || ep.closed.Load() != 1 {
		t.Fatal(err, ready.Load(), ep.closed.Load())
	}
}
func TestReceiverAcceptsMaximumSizedSecret(t *testing.T) {
	sealed, err := Seal(Payload{Name: "MAX", Value: make([]byte, MaxSecretSize), Note: strings.Repeat("界", 500)}, false)
	if err != nil {
		t.Fatal(err)
	}
	sh, err := Start(context.Background(), sealed, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { sh.Revoke(); <-sh.Done() }()
	c, err := (Receiver{AllowLoopback: true}).Claim(context.Background(), sh.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Payload.Value) != MaxSecretSize {
		t.Fatal(len(c.Payload.Value))
	}
	if err := c.Ack(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestActiveLeaseCannotBeBurnedByAnotherRecipient(t *testing.T) {
	s, _, req := serverFixture(t, true)
	if w := serveJSON(s, "claim", req); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	other := req
	other.ClientID, _ = randomToken(32)
	other.Claim, _ = randomToken(32)
	for range s.maxAttempts + 1 {
		w := serveJSON(s, "claim", other)
		if w.Code != 410 || responseError(t, w).Code != "claimed" || s.attempts != 0 || s.closed {
			t.Fatalf("another recipient changed lease: %d %s, attempts=%d", w.Code, w.Body, s.attempts)
		}
	}
	if w := serveJSON(s, "claim", req); w.Code != 200 {
		t.Fatal("owner lost lease", w.Code, w.Body)
	}
}

func TestClaimRetriesLostResponseWithSameClientID(t *testing.T) {
	s, sealed, _ := serverFixture(t, false)
	var ids []string
	r := Receiver{Client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		r.Host = "share.example"
		if strings.HasSuffix(r.URL.Path, "/claim") {
			body, _ := io.ReadAll(r.Body)
			var req claimRequest
			json.Unmarshal(body, &req)
			ids = append(ids, req.ClientID)
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if strings.HasSuffix(r.URL.Path, "/claim") && len(ids) == 1 {
			if w.Code != 200 {
				t.Fatalf("first claim failed: %d %s", w.Code, w.Body)
			}
			return nil, io.EOF
		}
		return w.Result(), nil
	})}}
	c, err := r.Claim(context.Background(), "https://share.example/"+sealed.ID+"#"+sealed.Key, "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Payload.Clear()
	if len(ids) != 2 || ids[0] == "" || ids[0] != ids[1] || string(c.Payload.Value) != "secret" || s.lease != ids[0] {
		t.Fatalf("retry did not preserve lease: %v", ids)
	}
}

func TestClaimNeverRetriesHTTPFailures(t *testing.T) {
	for _, status := range []int{400, 403, 410} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			claims := 0
			r := Receiver{Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if strings.HasSuffix(req.URL.Path, "/meta") {
					return fakeResponse(200, `{"password":false}`), nil
				}
				claims++
				return fakeResponse(status, `{"error":"rejected"}`), nil
			})}}
			if _, err := r.Claim(context.Background(), validTestLink(), ""); err == nil || claims != 1 {
				t.Fatalf("status %d: attempts=%d, error=%v", status, claims, err)
			}
		})
	}
}

func TestClaimResponsePrecedesSlowEvent(t *testing.T) {
	s, sealed, _ := serverFixture(t, false)
	entered, unblock := make(chan struct{}), make(chan struct{})
	s.emit = func(e Event) {
		if e.Kind == EventClaimed {
			close(entered)
			<-unblock
		}
	}
	host := httptest.NewServer(s)
	defer host.Close()
	defer close(unblock)
	u, _ := url.Parse(host.URL)
	s.allow(u.Host)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, err := (Receiver{AllowLoopback: true}).Claim(ctx, host.URL+"/"+sealed.ID+"#"+sealed.Key, "")
	if err != nil {
		t.Fatalf("callback delayed ciphertext: %v", err)
	}
	defer c.Payload.Clear()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("callback not called")
	}
}

func TestSecretNameControlCharactersRejected(t *testing.T) {
	for _, name := range []string{"A\rB", "A\nB", "A\x00B", "A\x1fB", "A\x7fB"} {
		for _, bundle := range []bool{false, true} {
			p := Payload{V: 1, Name: name, Value: []byte("value")}
			if bundle {
				p = Payload{V: 2, Title: "bundle", Secrets: []SecretItem{{Name: name, Value: []byte("value")}}}
			}
			if _, err := Seal(p, false); err == nil {
				t.Fatalf("sealed control name %q", name)
			}
			// Simulate a sender that bypasses Seal's validation.
			id := b64.EncodeToString(make([]byte, idBytes))
			key := bytes.Repeat([]byte{1}, keyBytes)
			enc, _, _ := keys(id, key, "")
			gcm, _ := newGCM(enc)
			pt, _ := json.Marshal(p)
			nonce := make([]byte, gcm.NonceSize())
			blob := gcm.Seal(nonce, nonce, pt, aad(id))
			if _, err := Open(id, b64.EncodeToString(key), "", blob); err == nil {
				t.Fatalf("opened control name %q", name)
			}
		}
	}
}

func TestTruncateTitle(t *testing.T) {
	for _, title := range []string{"short", strings.Repeat("界", MaxTitleRunes), strings.Repeat("界", 513)} {
		got := TruncateTitle(title)
		if utf8.RuneCountInString(title) <= MaxTitleRunes {
			if got != title {
				t.Fatal("changed short title")
			}
		} else if utf8.RuneCountInString(got) != MaxTitleRunes || !strings.HasSuffix(got, "…") || !utf8.ValidString(got) {
			t.Fatalf("bad truncated title %q", got)
		}
		if _, err := Seal(Payload{Title: got, Secrets: []SecretItem{{Name: "KEY"}}}, false); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCloudflaredKilledWhenParentPipeCloses(t *testing.T) {
	sh, _, _ := start(t, false, Options{Tunnel: fakeTunnel(t, "1")})
	ep := sh.endpoint.(*cloudflaredEndpoint)
	if ep.watchPipe == nil {
		t.Fatal("missing parent-death watchdog pipe")
	}
	// Simulate abrupt sender death (SIGKILL closing the pipe write end) without calling Close().
	ep.closeWatchdog()
	select {
	case <-ep.Done():
	case <-time.After(5 * time.Second):
		sh.Revoke()
		t.Fatal("watchdog did not terminate cloudflared after parent pipe closed")
	}
	select {
	case <-sh.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("share did not close after watchdog terminated cloudflared")
	}
	if _, err := os.Stat(ep.config); !os.IsNotExist(err) {
		t.Fatalf("temp cloudflared config leaked: %v", err)
	}
}

// Content blockers hide elements by class or id (.share-button, .share-toolbar,
// .share-message, .share-footer) and drop requests by URL, so the recipient
// page must not use those words, or the secret becomes unreachable.
func TestRecipientPageAvoidsBlockerPatterns(t *testing.T) {
	blocked := regexp.MustCompile(`share-[a-z]|share[-_.][a-z0-9_-]*\.(js|css)|(social|promo|banner|popup|widget)-[a-z]`)
	files := 0
	err := fs.WalkDir(Page(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		files++
		if blocked.MatchString(name) {
			t.Errorf("recipient asset path %q matches a content-blocker pattern", name)
		}
		if strings.HasSuffix(name, ".svg") {
			return nil
		}
		data, err := fs.ReadFile(Page(), name)
		if err != nil {
			return err
		}
		if match := blocked.Find(data); match != nil {
			t.Errorf("%s contains content-blocker pattern %q", name, match)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 3 {
		t.Fatalf("recipient page has %d files, want index.html and its assets", files)
	}
	index, err := fs.ReadFile(Page(), "index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(index, []byte("/assets/entry-")) {
		t.Errorf("index.html does not reference the neutral entry asset:\n%s", index)
	}
}
