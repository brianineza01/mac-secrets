package oneshot

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/fstest"
	"time"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors.json and testdata/vectors_v2.json")

func TestMain(m *testing.M) {
	for _, arg := range os.Args[1:] {
		if mode, ok := strings.CutPrefix(arg, "--oneshot-fake="); ok {
			fakeCloudflared(mode)
			return
		}
	}
	os.Exit(m.Run())
}

// ---- crypto ----

type vector struct {
	ID       string `json:"id"`
	Key      string `json:"key"`
	Password string `json:"password"`
	Nonce    string `json:"nonce"`
	Name     string `json:"name"`
	Value    string `json:"value"` // base64
	Note     string `json:"note"`
	Claim    string `json:"claim"`
	LinkAuth string `json:"link_auth"`
	Blob     string `json:"blob"`
}

func TestVectors(t *testing.T) {
	path := filepath.Join("testdata", "vectors.json")
	if *update {
		var vs []vector
		for i, c := range []struct{ password, name, value, note string }{
			{"", "API_KEY", "sk-test-123", ""},
			{"7KQM-4X29-PRT3", "DATABASE_URL", "postgres://u:p@h/db?sslmode=require", "from myapp/prod"},
			{"abcd efgh jkmn", "BINARY", "\x00\xff\x10 é", ""},
			{"", "EMPTY", "", ""},
		} {
			id := b64.EncodeToString(bytes.Repeat([]byte{byte(i + 1)}, idBytes))
			key := bytes.Repeat([]byte{byte(0x40 + i)}, keyBytes)
			nonce := bytes.Repeat([]byte{byte(0x90 + i)}, 12)
			s, err := sealWith(Payload{Name: c.name, Value: []byte(c.value), Note: c.note}, id, key, c.password, nonce)
			if err != nil {
				t.Fatal(err)
			}
			claim, _ := Claim(id, s.Key, c.password)
			auth, _ := LinkAuthToken(id, s.Key)
			vs = append(vs, vector{ID: id, Key: s.Key, Password: c.password, Nonce: b64.EncodeToString(nonce),
				Name: c.name, Value: base64.StdEncoding.EncodeToString([]byte(c.value)), Note: c.note,
				LinkAuth: auth, Claim: b64.EncodeToString(claim), Blob: b64.EncodeToString(s.Blob)})
		}
		data, _ := json.MarshalIndent(vs, "", "  ")
		os.MkdirAll("testdata", 0o755)
		if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var vs []vector
	if err := json.Unmarshal(data, &vs); err != nil {
		t.Fatal(err)
	}
	if len(vs) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range vs {
		key, _ := b64.DecodeString(v.Key)
		nonce, _ := b64.DecodeString(v.Nonce)
		value, _ := base64.StdEncoding.DecodeString(v.Value)
		s, err := sealWith(Payload{Name: v.Name, Value: value, Note: v.Note}, v.ID, key, v.Password, nonce)
		if err != nil {
			t.Fatal(err)
		}
		if got := b64.EncodeToString(s.Blob); got != v.Blob {
			t.Errorf("%s: blob mismatch", v.Name)
		}
		claim, err := Claim(v.ID, v.Key, v.Password)
		if err != nil || b64.EncodeToString(claim) != v.Claim {
			t.Errorf("%s: claim mismatch", v.Name)
		}
		auth, err := LinkAuthToken(v.ID, v.Key)
		if err != nil || auth != v.LinkAuth {
			t.Errorf("%s: link_auth mismatch", v.Name)
		}
		blob, _ := b64.DecodeString(v.Blob)
		p, err := Open(v.ID, v.Key, v.Password, blob)
		if err != nil || p.Name != v.Name || !bytes.Equal(p.Value, value) || p.Note != v.Note {
			t.Errorf("%s: open = %+v, %v", v.Name, p, err)
		}
	}
}

// V2 vectors are separate so existing browser v1 parity tests keep their
// original schema and ciphertexts unchanged.
type vectorV2 struct {
	ID       string       `json:"id"`
	Key      string       `json:"key"`
	Password string       `json:"password"`
	Nonce    string       `json:"nonce"`
	Secrets  []SecretItem `json:"secrets"`
	Title    string       `json:"title"`
	Note     string       `json:"note"`
	Claim    string       `json:"claim"`
	LinkAuth string       `json:"link_auth"`
	Blob     string       `json:"blob"`
}

func TestVectorsV2(t *testing.T) {
	path := filepath.Join("testdata", "vectors_v2.json")
	if *update {
		v := vectorV2{
			ID:       b64.EncodeToString(bytes.Repeat([]byte{4}, idBytes)),
			Key:      b64.EncodeToString(bytes.Repeat([]byte{0x43}, keyBytes)),
			Password: "7KQM-4X29-PRT3",
			Nonce:    b64.EncodeToString(bytes.Repeat([]byte{0x93}, 12)),
			Secrets:  []SecretItem{{Name: "API_KEY", Value: []byte("clé 日本語")}, {Name: "BINARY", Value: []byte{0, 0xff, 0x10}}},
			Title:    "default/prod", Note: "Use once — 本番",
		}
		key, _ := b64.DecodeString(v.Key)
		nonce, _ := b64.DecodeString(v.Nonce)
		s, err := sealWith(Payload{Secrets: v.Secrets, Title: v.Title, Note: v.Note}, v.ID, key, v.Password, nonce)
		if err != nil {
			t.Fatal(err)
		}
		claim, err := Claim(v.ID, v.Key, v.Password)
		if err != nil {
			t.Fatal(err)
		}
		v.LinkAuth, err = LinkAuthToken(v.ID, v.Key)
		if err != nil {
			t.Fatal(err)
		}
		v.Claim, v.Blob = b64.EncodeToString(claim), b64.EncodeToString(s.Blob)
		data, err := json.MarshalIndent([]vectorV2{v}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var vs []vectorV2
	if err := json.Unmarshal(data, &vs); err != nil || len(vs) == 0 {
		t.Fatalf("no valid v2 vectors: %v", err)
	}
	for _, v := range vs {
		key, _ := b64.DecodeString(v.Key)
		nonce, _ := b64.DecodeString(v.Nonce)
		p := Payload{V: 2, Secrets: v.Secrets, Title: v.Title, Note: v.Note}
		s, err := sealWith(p, v.ID, key, v.Password, nonce)
		if err != nil || b64.EncodeToString(s.Blob) != v.Blob {
			t.Fatalf("v2 blob mismatch: %v", err)
		}
		claim, err := Claim(v.ID, v.Key, v.Password)
		if err != nil || b64.EncodeToString(claim) != v.Claim {
			t.Fatalf("v2 claim mismatch: %v", err)
		}
		auth, err := LinkAuthToken(v.ID, v.Key)
		if err != nil || auth != v.LinkAuth {
			t.Fatalf("v2 link_auth mismatch: %v", err)
		}
		blob, _ := b64.DecodeString(v.Blob)
		opened, err := Open(v.ID, v.Key, v.Password, blob)
		if err != nil || !reflect.DeepEqual(opened, p) {
			t.Fatalf("v2 open mismatch: %+v, %v", opened, err)
		}
	}
}

func TestSealOpen(t *testing.T) {
	s, err := Seal(Payload{Name: "K", Value: []byte("v")}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Password) != 14 || strings.Count(s.Password, "-") != 2 {
		t.Fatalf("password %q", s.Password)
	}
	p, err := Open(s.ID, s.Key, strings.ToLower(strings.ReplaceAll(s.Password, "-", " ")), s.Blob)
	if err != nil || string(p.Value) != "v" {
		t.Fatalf("open with normalized password: %+v %v", p, err)
	}
	if _, err := Open(s.ID, s.Key, "WRONG-WRONG-WRNG", s.Blob); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("wrong password: %v", err)
	}
	if _, err := Open(s.ID, s.Key, "", s.Blob); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("missing password: %v", err)
	}
	other, _ := Seal(Payload{Name: "K", Value: []byte("v")}, false)
	if _, err := Open(other.ID, s.Key, s.Password, s.Blob); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("blob under another id: %v", err)
	}
	if _, err := Open(s.ID, "short", s.Password, s.Blob); err == nil {
		t.Fatal("short key accepted")
	}
}

// ---- server ----

var testPage = fstest.MapFS{
	"index.html":      {Data: []byte("<!doctype html><title>share</title>")},
	"assets/share.js": {Data: []byte("console.log(1)")},
}

type recorder struct {
	mu     sync.Mutex
	events []Event
}

func (r *recorder) add(e Event) { r.mu.Lock(); r.events = append(r.events, e); r.mu.Unlock() }
func (r *recorder) kinds() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, e := range r.events {
		out = append(out, e.Kind)
	}
	return out
}

func start(t *testing.T, password bool, opt Options) (*Share, Sealed, *recorder) {
	t.Helper()
	s, err := Seal(Payload{Name: "API_KEY", Value: []byte("sk-live-secret"), Note: "myapp/prod"}, password)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	opt.OnEvent = rec.add
	if opt.Page == nil {
		opt.Page = testPage
	}
	sh, err := Start(context.Background(), s, opt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sh.Revoke(); <-sh.Done() })
	return sh, s, rec
}

func waitDone(t *testing.T, sh *Share) Reason {
	t.Helper()
	select {
	case <-sh.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("share did not close")
	}
	r, _ := sh.Result()
	return r
}

func base(sh *Share) string { u, _ := url.Parse(sh.URL); return u.Scheme + "://" + u.Host }

func TestReceiveDelivers(t *testing.T) {
	sh, _, rec := start(t, true, Options{})
	if !strings.Contains(sh.URL, "#") || sh.Password == "" {
		t.Fatalf("url %q password %q", sh.URL, sh.Password)
	}
	// Loading the page doesn't use the share up (link previews do this).
	for range 3 {
		resp, err := http.Get(strings.SplitN(sh.URL, "#", 2)[0])
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("page: %v %v", resp, err)
		}
		resp.Body.Close()
	}
	r := Receiver{AllowLoopback: true}
	if _, err := r.Receive(context.Background(), sh.URL, ""); !errors.Is(err, ErrPasswordRequired) {
		t.Fatalf("no password: %v", err)
	}
	p, err := r.Receive(context.Background(), sh.URL, sh.Password)
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "API_KEY" || string(p.Value) != "sk-live-secret" || p.Note != "myapp/prod" {
		t.Fatalf("payload %+v", p)
	}
	if reason := waitDone(t, sh); reason != ReasonDelivered {
		t.Fatalf("reason %s", reason)
	}
	want := []string{EventReady, EventVisited, EventClaimed, EventClosed}
	if got := rec.kinds(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("events %v, want %v", got, want)
	}
	if _, err := r.Receive(context.Background(), sh.URL, sh.Password); err == nil {
		t.Fatal("second receive after close worked")
	}
}

func TestWrongPasswordBurns(t *testing.T) {
	sh, _, rec := start(t, true, Options{MaxAttempts: 3})
	r := Receiver{AllowLoopback: true}
	for i := 2; i >= 1; i-- {
		_, err := r.Receive(context.Background(), sh.URL, "AAAA-BBBB-CCCC")
		if !errors.Is(err, ErrWrongKey) || !strings.Contains(err.Error(), fmt.Sprintf("%d attempt", i)) {
			t.Fatalf("attempt: %v", err)
		}
	}
	_, err := r.Receive(context.Background(), sh.URL, "AAAA-BBBB-CCCC")
	if err == nil || !strings.Contains(err.Error(), "destroyed") {
		t.Fatalf("last attempt: %v", err)
	}
	if reason := waitDone(t, sh); reason != ReasonBurned {
		t.Fatalf("reason %s", reason)
	}
	if _, err := r.Receive(context.Background(), sh.URL, sh.Password); err == nil {
		t.Fatal("burned share still delivers")
	}
	if n := strings.Count(fmt.Sprint(rec.kinds()), EventWrong); n != 3 {
		t.Fatalf("wrong events %d", n)
	}
}

func TestExpires(t *testing.T) {
	sh, _, _ := start(t, false, Options{TTL: time.Second})
	if reason := waitDone(t, sh); reason != ReasonExpired {
		t.Fatalf("reason %s", reason)
	}
}

func TestRevoke(t *testing.T) {
	sh, _, _ := start(t, false, Options{})
	sh.Revoke()
	if reason := waitDone(t, sh); reason != ReasonRevoked {
		t.Fatalf("reason %s", reason)
	}
	if _, err := http.Get(base(sh) + "/" + sh.ID + "/meta"); err == nil {
		t.Fatal("server still answers after revoke")
	}
}

func TestClaimWithoutAckClosesAfterGrace(t *testing.T) {
	now := time.Now()
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	sh, s, _ := start(t, false, Options{Now: clock})
	claim, _ := Claim(s.ID, s.Key, "")
	auth, _ := LinkAuthToken(s.ID, s.Key)
	clientID, _ := randomToken(32)
	body, _ := json.Marshal(claimRequest{LinkAuth: auth, Claim: b64.EncodeToString(claim), ClientID: clientID})
	for range 2 { // a retry inside the grace period gets the same blob
		resp, err := http.Post(base(sh)+"/"+s.ID+"/claim", "application/json", bytes.NewReader(body))
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("claim: %v %v", resp, err)
		}
		var out claimResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if out.Blob != b64.EncodeToString(s.Blob) || out.Lease != clientID {
			t.Fatalf("retry returned wrong ciphertext or lease: %+v", out)
		}
	}
	other, _ := randomToken(32)
	otherBody, _ := json.Marshal(claimRequest{LinkAuth: auth, Claim: b64.EncodeToString(claim), ClientID: other})
	resp, err := http.Post(base(sh)+"/"+s.ID+"/claim", "application/json", bytes.NewReader(otherBody))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 410 {
		t.Fatalf("second recipient: %d", resp.StatusCode)
	}
	mu.Lock()
	now = now.Add(claimGrace + time.Second)
	mu.Unlock()
	if reason := waitDone(t, sh); reason != ReasonClaimed || !reason.Shared() {
		t.Fatalf("reason %s", reason)
	}
}

func TestServerChecks(t *testing.T) {
	sh, s, _ := start(t, false, Options{})
	b := base(sh)
	claim, _ := Claim(s.ID, s.Key, "")
	auth, _ := LinkAuthToken(s.ID, s.Key)
	clientID, _ := randomToken(32)
	body, _ := json.Marshal(claimRequest{LinkAuth: auth, Claim: b64.EncodeToString(claim), ClientID: clientID})
	do := func(method, path, host, origin, ctype string, body []byte) int {
		req, _ := http.NewRequest(method, b+path, bytes.NewReader(body))
		if host != "" {
			req.Host = host
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if got := resp.Header.Get("Content-Security-Policy"); got != CSP && !(path == "/"+s.ID && strings.Contains(got, "style-src 'self' 'nonce-")) {
			t.Errorf("%s %s: CSP %q", method, path, got)
		}
		if resp.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s %s: cacheable", method, path)
		}
		return resp.StatusCode
	}
	cases := []struct {
		name                       string
		method, path, host, origin string
		ctype                      string
		body                       []byte
		want                       int
	}{
		{"other host", "GET", "/" + s.ID, "evil.example", "", "", nil, 421},
		{"wrong id", "GET", "/nope", "", "", "", nil, 404},
		{"deep path", "GET", "/" + s.ID + "/meta/x", "", "", "", nil, 404},
		{"asset", "GET", "/assets/share.js", "", "", "", nil, 200},
		{"missing asset", "GET", "/assets/nope.js", "", "", "", nil, 404},
		{"traversal", "GET", "/assets/../index.html", "", "", "", nil, 404},
		{"claim via GET", "GET", "/" + s.ID + "/claim", "", "", "", nil, 405},
		{"cross origin", "POST", "/" + s.ID + "/claim", "", "https://evil.example", "application/json", body, 403},
		{"not json", "POST", "/" + s.ID + "/claim", "", "", "text/plain", body, 415},
		{"extra field", "POST", "/" + s.ID + "/claim", "", "", "application/json", []byte(`{"claim":"x","more":1}`), 400},
		{"ack before claim", "POST", "/" + s.ID + "/ack", "", "", "application/json", body, 409},
		{"ack wrong token", "POST", "/" + s.ID + "/ack", "", "", "application/json", []byte(`{"claim":"AAAA"}`), 400},
		{"ping", "GET", "/" + s.ID + "/ping", "", "", "", nil, 204},
	}
	for _, c := range cases {
		if got := do(c.method, c.path, c.host, c.origin, c.ctype, c.body); got != c.want {
			t.Errorf("%s: status %d, want %d", c.name, got, c.want)
		}
	}
}

func TestParseLink(t *testing.T) {
	for _, bad := range []string{"", "ftp://x/y#z", "https://x/#k", "https://x/a/b#k", "https://x/id", "nonsense"} {
		if _, _, _, err := parseLink(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	validID := b64.EncodeToString(make([]byte, 16))
	validKey := b64.EncodeToString(make([]byte, 32))
	b, id, frag, err := parseLink(" https://a-b.trycloudflare.com/" + validID + "#" + validKey + " ")
	if err != nil || b != "https://a-b.trycloudflare.com" || id != validID || frag != validKey {
		t.Fatalf("%q %q %q %v", b, id, frag, err)
	}
}

func TestManager(t *testing.T) {
	var mu sync.Mutex
	var labels []string
	m := &Manager{Options: Options{Page: testPage}, OnEvent: func(l Label, e Event) {
		mu.Lock()
		labels = append(labels, l.Name+":"+e.Kind)
		mu.Unlock()
	}}
	defer m.Close()
	s1, _ := Seal(Payload{Name: "ONE", Value: []byte("1")}, false)
	s2, _ := Seal(Payload{Name: "TWO", Value: []byte("2")}, true)
	if _, err := m.Launch(s1, Label{Name: "ONE"}, time.Minute, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Launch(s2, Label{Name: "TWO"}, time.Minute, 0); err != nil {
		t.Fatal(err)
	}
	wait := func(cond func([]Status) bool) []Status {
		deadline := time.Now().Add(5 * time.Second)
		for {
			l := m.List()
			if cond(l) {
				return l
			}
			if time.Now().After(deadline) {
				t.Fatalf("condition not met: %+v", l)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	list := wait(func(l []Status) bool { return len(l) == 2 && l[0].State == StateLive && l[1].State == StateLive })
	if list[0].Name != "TWO" || list[0].Password == "" || list[1].Password != "" || !strings.Contains(list[1].URL, "#") {
		t.Fatalf("list %+v", list)
	}
	if m.Active() != 2 {
		t.Fatalf("active %d", m.Active())
	}
	if _, err := (Receiver{AllowLoopback: true}).Receive(context.Background(), list[1].URL, ""); err != nil {
		t.Fatal(err)
	}
	if err := m.Revoke(s2.ID); err != nil {
		t.Fatal(err)
	}
	list = wait(func(l []Status) bool { return l[0].State == StateClosed && l[1].State == StateClosed })
	if list[0].Reason != ReasonRevoked || list[1].Reason != ReasonDelivered || !list[1].Claimed || list[0].URL != "" || list[0].Password != "" {
		t.Fatalf("closed list %+v", list)
	}
	if err := m.Revoke("nope"); !errors.Is(err, ErrUnknownShare) {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(strings.Join(labels, ","), "ONE:claimed") {
		t.Fatalf("events %v", labels)
	}
}

// ---- cloudflared ----

// fakeCloudflared stands in for cloudflared: it serves the metrics endpoints
// for a made-up hostname and runs until signalled, or exits early on request.
func fakeCloudflared(mode string) {
	var metrics string
	args := os.Args[1:]
	for i, a := range args {
		if a == "--metrics" && i+1 < len(args) {
			metrics = args[i+1]
		}
	}
	fmt.Fprintln(os.Stderr, "INF fake cloudflared starting")
	if mode == "fail" {
		fmt.Fprintln(os.Stderr, "2026-12-01T00:47:39Z INF Thank you for trying Cloudflare Tunnel.")
		fmt.Fprintln(os.Stderr, "2026-12-01T00:47:39Z ERR failed to request quick tunnel")
		fmt.Fprintln(os.Stderr, "2026-12-01T00:47:40Z INF bye")
		os.Exit(1)
	}
	if mode == "429" {
		fmt.Fprintln(os.Stderr, "2026-12-01T00:47:39Z INF Requesting new quick Tunnel on trycloudflare.com...")
		fmt.Fprintln(os.Stderr, "quick tunnel provisioning failed with status 429")
		os.Exit(1)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/quicktunnel", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"hostname":"fake-tunnel-host.trycloudflare.com"}`)
	})
	mux.HandleFunc("/ready", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"status":200}`) })
	go http.ListenAndServe(metrics, mux)
	if mode == "die" {
		time.Sleep(time.Second)
		os.Exit(3)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM)
	<-sig
}

func fakeTunnel(t *testing.T, mode string) Cloudflared {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return Cloudflared{args: []string{"--oneshot-fake=" + mode}, Path: exe, Timeout: 10 * time.Second, reach: func(ctx context.Context, origin, probe string) error {
		client := &http.Client{}
		if strings.HasPrefix(origin, "/") {
			socket := origin
			client.Transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socket)
			}}
			origin = "http://localhost"
		}
		resp, err := client.Get(origin + probe)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != 204 {
			return fmt.Errorf("probe %d", resp.StatusCode)
		}
		return nil
	}}
}

func TestCloudflaredLifecycle(t *testing.T) {
	sh, _, _ := start(t, false, Options{Tunnel: fakeTunnel(t, "1")})
	if !strings.HasPrefix(sh.URL, "https://fake-tunnel-host.trycloudflare.com/"+sh.ID+"#") {
		t.Fatalf("url %s", sh.URL)
	}
	ep := sh.endpoint.(*cloudflaredEndpoint)
	pid := ep.cmd.Process.Pid
	if _, err := os.Stat(filepath.Join(tunnelDir(), fmt.Sprint(pid))); err != nil {
		t.Fatalf("tunnel not recorded: %v", err)
	}
	sh.Revoke()
	waitDone(t, sh)
	if alive(pid) {
		t.Fatal("cloudflared still running after revoke")
	}
	if _, err := os.Stat(filepath.Join(tunnelDir(), fmt.Sprint(pid))); !os.IsNotExist(err) {
		t.Fatalf("tunnel record left behind: %v", err)
	}
}

func TestCloudflaredFailsToStart(t *testing.T) {
	s, _ := Seal(Payload{Name: "K", Value: []byte("v")}, false)
	_, err := Start(context.Background(), s, Options{Tunnel: fakeTunnel(t, "fail"), Page: testPage})
	if err == nil || !strings.HasSuffix(err.Error(), "ready: failed to request quick tunnel") {
		t.Fatalf("err %v", err)
	}
	_, err = Start(context.Background(), s, Options{Tunnel: fakeTunnel(t, "429"), Page: testPage})
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("429: %v", err)
	}
}

func TestCloudflaredDyingClosesShare(t *testing.T) {
	sh, _, _ := start(t, false, Options{Tunnel: fakeTunnel(t, "die")})
	if reason := waitDone(t, sh); reason != ReasonFailed {
		t.Fatalf("reason %s", reason)
	}
	if _, err := sh.Result(); err == nil || !strings.Contains(err.Error(), "cloudflared exited") {
		t.Fatalf("err %v", err)
	}
}

func TestMissingCloudflared(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	_, err := Cloudflared{}.Open(context.Background(), "http://127.0.0.1:1", "/x", func(string) {})
	if !errors.Is(err, ErrNoCloudflared) {
		t.Fatalf("err %v", err)
	}
}

// TestRealCloudflared opens a real quick tunnel and receives through it.
// It needs cloudflared and the network: MAC_SECRETS_TEST_CLOUDFLARED=1.
func TestRealCloudflared(t *testing.T) {
	if os.Getenv("MAC_SECRETS_TEST_CLOUDFLARED") == "" {
		t.Skip("set MAC_SECRETS_TEST_CLOUDFLARED=1 to open a real quick tunnel")
	}
	began := time.Now()
	sh, _, rec := start(t, true, Options{Tunnel: Cloudflared{Log: func(l string) { t.Log("cloudflared: " + l) }}, Page: Page()})
	t.Logf("link ready in %s: %s", time.Since(began).Round(time.Millisecond), strings.SplitN(sh.URL, "#", 2)[0])
	r := Receiver{Client: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DialContext: directDial}}}
	p, err := r.Receive(context.Background(), sh.URL, sh.Password)
	if err != nil {
		t.Fatal(err)
	}
	if string(p.Value) != "sk-live-secret" {
		t.Fatalf("value %q", p.Value)
	}
	if reason := waitDone(t, sh); reason != ReasonDelivered {
		t.Fatalf("reason %s", reason)
	}
	for _, e := range rec.events {
		if e.Kind == EventClaimed {
			t.Logf("claimed from %s", e.IP)
		}
	}
}

// directDial resolves through public DNS, like the readiness check, so this
// Mac's resolver cache doesn't matter.
func directDial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := directResolver([]string{"1.1.1.1:53", "8.8.8.8:53"}).LookupHost(ctx, host)
	if err != nil {
		return nil, err
	}
	return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ips[0], port))
}
