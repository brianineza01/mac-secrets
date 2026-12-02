package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/oneshot"
	"github.com/brianineza/mac-secrets/internal/store"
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
	h.server.config.Receiver.AllowLoopback = true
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
	h.server.config.Receiver.AllowLoopback = true
	sh := startShare(t, oneshot.Payload{Name: "TOKEN", Value: []byte("t0k3n")}, false, 0)
	var out receiveResult
	json.Unmarshal(h.ok("POST", "/api/receive", receiveBody(map[string]any{"link": sh.URL})).Body.Bytes(), &out)
	if out.Saved || out.Value != "t0k3n" || out.Name != "TOKEN" {
		t.Fatalf("show only: %+v", out)
	}
	if res := h.request("POST", "/api/receive", receiveBody(map[string]any{"link": sh.URL}), true, nil); res.Code != 410 && res.Code != 502 {
		t.Fatalf("second receive: %d %s", res.Code, res.Body)
	}

	// A collision after decryption releases the lease without returning plaintext.
	h.add("TOKEN", "mine")
	sh = startShare(t, oneshot.Payload{Name: "TOKEN", Value: []byte("theirs")}, false, 0)
	res := h.request("POST", "/api/receive", receiveBody(map[string]any{"link": sh.URL, "save": true, "project": "default", "env": "default"}), true, nil)
	var failure receiveHTTPError
	json.Unmarshal(res.Body.Bytes(), &failure)
	if res.Code != 409 || failure.Code != "save_failed_released" || strings.Contains(res.Body.String(), "theirs") {
		t.Fatalf("save failure: %d %s", res.Code, res.Body)
	}
	if got := h.value("TOKEN"); got != "mine" {
		t.Fatalf("existing secret changed to %q", got)
	}
	json.Unmarshal(h.ok("POST", "/api/receive", receiveBody(map[string]any{"link": sh.URL, "save": true, "project": "default", "env": "default", "name": "OTHER"})).Body.Bytes(), &out)
	if !out.Saved {
		t.Fatalf("released share unusable: %+v", out)
	}
}

type receiveTransport func(*http.Request) (*http.Response, error)

func (f receiveTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestReceiveStructuredErrorsAndBinary(t *testing.T) {
	h := newHarness(t)
	sh := startShare(t, oneshot.Payload{Name: "BIN", Value: []byte{0, 0xff, 0xfe}}, true, 2)
	res := h.request("POST", "/api/receive/inspect", receiveBody(map[string]any{"link": sh.URL}), true, nil)
	var failure receiveHTTPError
	json.Unmarshal(res.Body.Bytes(), &failure)
	if res.Code != 400 || failure.Code != "invalid_link" {
		t.Fatalf("loopback opt-in: %d %s", res.Code, res.Body)
	}
	h.server.config.Receiver.AllowLoopback = true
	for left := 1; left >= 0; left-- {
		res = h.request("POST", "/api/receive", receiveBody(map[string]any{"link": sh.URL, "password": "wrong"}), true, nil)
		failure = receiveHTTPError{}
		json.Unmarshal(res.Body.Bytes(), &failure)
		code, status := "wrong_password", 422
		if left == 0 {
			code, status = "burned", 410
		}
		if res.Code != status || failure.Code != code || failure.AttemptsLeft == nil || *failure.AttemptsLeft != left || failure.Burned != (left == 0) {
			t.Fatalf("wrong password: %d %s", res.Code, res.Body)
		}
	}
	sh = startShare(t, oneshot.Payload{Name: "BIN", Value: []byte{0, 0xff, 0xfe}}, false, 0)
	var out receiveResult
	json.Unmarshal(h.ok("POST", "/api/receive", receiveBody(map[string]any{"link": sh.URL})).Body.Bytes(), &out)
	raw, err := base64.StdEncoding.DecodeString(out.ValueBase64)
	if err != nil || !bytes.Equal(raw, []byte{0, 0xff, 0xfe}) || !out.Binary || out.Value != "" {
		t.Fatalf("binary result: %+v %v", out, err)
	}
}

func TestReceiveRefreshesEnvironmentAfterClaim(t *testing.T) {
	for _, recreate := range []bool{false, true} {
		t.Run(fmt.Sprint(recreate), func(t *testing.T) {
			h := newHarness(t)
			h.add("EXISTING", "old")
			sh := startShare(t, oneshot.Payload{Name: "NEW", Value: []byte("private")}, false, 0)
			h.server.config.Receiver = oneshot.Receiver{AllowLoopback: true, Client: &http.Client{Transport: receiveTransport(func(r *http.Request) (*http.Response, error) {
				if strings.HasSuffix(r.URL.Path, "/claim") {
					err := h.server.withVault(func() error {
						if err := h.v.Store.DeleteEnv("default", "default"); err != nil {
							return err
						}
						if _, err := h.v.Store.CreateEnv("default", "other"); err != nil {
							return err
						}
						if recreate {
							_, err := h.v.Store.CreateEnv("default", "default")
							return err
						}
						return nil
					})
					if err != nil {
						return nil, err
					}
				}
				return http.DefaultTransport.RoundTrip(r)
			})}}
			res := h.request("POST", "/api/receive", receiveBody(map[string]any{"link": sh.URL, "save": true, "project": "default", "env": "default"}), true, nil)
			if recreate {
				if res.Code != 200 || h.value("NEW") != "private" {
					t.Fatalf("save into refreshed env: %d %s", res.Code, res.Body)
				}
			} else {
				var failure receiveHTTPError
				json.Unmarshal(res.Body.Bytes(), &failure)
				if res.Code != 404 || failure.Code != "save_failed_released" {
					t.Fatalf("deleted env: %d %s", res.Code, res.Body)
				}
				p, err := (oneshot.Receiver{AllowLoopback: true}).Receive(context.Background(), sh.URL, "")
				if err != nil || string(p.Value) != "private" {
					t.Fatalf("released: %+v %v", p, err)
				}
			}
			other, err := h.v.Store.GetEnv("default", "other")
			if err != nil {
				t.Fatal(err)
			}
			secrets, err := h.v.Store.ListSecrets(other, false)
			if err != nil || len(secrets) != 0 {
				t.Fatalf("save went into unrelated row: %+v %v", secrets, err)
			}
		})
	}
}

func TestReceiveFailedReleaseReturnsRecoverableBinary(t *testing.T) {
	h := newHarness(t)
	h.add("BIN", "mine")
	sh := startShare(t, oneshot.Payload{Name: "BIN", Value: []byte{0xff}}, false, 0)
	h.server.config.Receiver = oneshot.Receiver{AllowLoopback: true, Client: &http.Client{Transport: receiveTransport(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/release") {
			return nil, errors.New("transport failed")
		}
		return http.DefaultTransport.RoundTrip(r)
	})}}
	var out receiveResult
	json.Unmarshal(h.ok("POST", "/api/receive", receiveBody(map[string]any{"link": sh.URL, "save": true, "project": "default", "env": "default"})).Body.Bytes(), &out)
	if out.Saved || !out.Binary || out.ValueBase64 != "/w==" || out.SaveError == "" || out.Value != "" {
		t.Fatalf("recovery response: %+v", out)
	}
}

func TestReceiveClaimHonorsCancellation(t *testing.T) {
	h := newHarness(t)
	started := make(chan struct{})
	h.server.config.Receiver = oneshot.Receiver{Client: &http.Client{Transport: receiveTransport(func(r *http.Request) (*http.Response, error) {
		close(started)
		<-r.Context().Done()
		return nil, r.Context().Err()
	})}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := httptest.NewRequest("POST", "/api/receive", strings.NewReader(receiveBody(map[string]any{"link": "https://example.com/AAAAAAAAAAAAAAAAAAAAAA#AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}))).WithContext(ctx)
	done := make(chan error, 1)
	go func() { _, err := h.server.receive(r); done <- err }()
	<-started
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled claim succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("claim ignored request cancellation")
	}
}

func TestActiveReceivesDrainOnShutdown(t *testing.T) {
	h := newHarness(t)
	sh := startShare(t, oneshot.Payload{Name: "TOKEN", Value: []byte("private")}, false, 0)
	ackStarted, finishAck := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(finishAck) }) }
	defer unblock()
	h.server.config.Receiver = oneshot.Receiver{AllowLoopback: true, Client: &http.Client{Transport: receiveTransport(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/ack") {
			close(ackStarted)
			<-finishAck
		}
		return http.DefaultTransport.RoundTrip(r)
	})}}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serverDone := make(chan error, 1)
	go func() { serverDone <- h.server.Run(ctx, listener, 50*time.Millisecond) }()
	responseDone := make(chan error, 1)
	go func() {
		r, err := http.NewRequest("POST", "http://"+listener.Addr().String()+"/api/receive", strings.NewReader(receiveBody(map[string]any{"link": sh.URL})))
		if err != nil {
			responseDone <- err
			return
		}
		r.Host = h.server.host
		r.AddCookie(h.cookie)
		r.Header.Set("Origin", h.server.origin)
		r.Header.Set("X-CSRF-Token", h.csrf)
		r.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(r)
		if err == nil {
			var out receiveResult
			err = json.NewDecoder(resp.Body).Decode(&out)
			resp.Body.Close()
			if err == nil && (resp.StatusCode != 200 || out.Value != "private") {
				err = fmt.Errorf("receive: status %d, %+v", resp.StatusCode, out)
			}
		}
		responseDone <- err
	}()
	select {
	case <-ackStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("ack never started")
	}
	select {
	case err := <-serverDone:
		t.Fatalf("idled during receive: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-serverDone:
		t.Fatalf("shutdown skipped receive drain: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	unblock()
	select {
	case err := <-responseDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("receive did not finish")
	}
	select {
	case err := <-serverDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not finish")
	}
}

func TestConcurrentReceiveLimit(t *testing.T) {
	h := newHarness(t)
	started := make(chan struct{}, 4)
	unblock := make(chan struct{})
	h.server.config.Receiver = oneshot.Receiver{Client: &http.Client{Transport: receiveTransport(func(r *http.Request) (*http.Response, error) {
		started <- struct{}{}
		<-unblock
		return nil, errors.New("test transport stopped")
	})}}
	body := receiveBody(map[string]any{"link": "https://example.com/AAAAAAAAAAAAAAAAAAAAAA#AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); h.request("POST", "/api/receive/inspect", body, true, nil) }()
	}
	defer wg.Wait()
	defer close(unblock)
	for range 4 {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("receive didn't enter transport")
		}
	}
	res := h.request("POST", "/api/receive", body, true, nil)
	var failure receiveHTTPError
	json.Unmarshal(res.Body.Bytes(), &failure)
	if res.Code != 429 || failure.Code != "busy" {
		t.Fatalf("receive limit: %d %s", res.Code, res.Body)
	}
}

func TestReceiveCancellationWhileVaultBusy(t *testing.T) {
	h := newHarness(t)
	h.server.vaultMu.Lock()
	defer h.server.vaultMu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := httptest.NewRequest("POST", "/api/receive", strings.NewReader(`{"link":"unused","save":true,"project":"default","env":"default"}`)).WithContext(ctx)
	done := make(chan error, 1)
	go func() { _, err := h.server.receive(r); done <- err }()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("queued receive: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("queued receive ignored cancellation")
	}
}

func TestReceiveBundleSaveConflictsAndOverwrite(t *testing.T) {
	h := newHarness(t)
	h.server.config.Receiver.AllowLoopback = true
	h.add("B", "old-b")
	h.add("C", "old-c")
	payload := oneshot.Payload{Title: "source/prod", Note: "deploy", Secrets: []oneshot.SecretItem{{Name: "A", Value: []byte("new-a")}, {Name: "B", Value: []byte("new-b")}, {Name: "C", Value: []byte{0xff, 0x00}}}}
	sh := startShare(t, payload, false, 0)
	req := map[string]any{"link": sh.URL, "save": true, "project": "default", "env": "default"}
	res := h.request("POST", "/api/receive", receiveBody(req), true, nil)
	var failure receiveHTTPError
	if err := json.Unmarshal(res.Body.Bytes(), &failure); err != nil {
		t.Fatal(err)
	}
	if res.Code != 409 || failure.Code != "save_failed_released" || !slices.Equal(failure.Conflicts, []string{"B", "C"}) || strings.Contains(res.Body.String(), "new-a") {
		t.Fatalf("conflict: %d %s", res.Code, res.Body)
	}
	env, err := h.v.Store.GetEnv("default", "default")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.v.Store.GetSecret(env, "A"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("partial save: %v", err)
	}
	if h.value("B") != "old-b" || h.value("C") != "old-c" {
		t.Fatal("conflict changed existing values")
	}
	req["overwrite"] = true
	res = h.ok("POST", "/api/receive", receiveBody(req))
	var out receiveResult
	if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Saved || out.Count != 3 || !slices.Equal(out.SavedNames, []string{"A", "B", "C"}) || out.Title != "source/prod" || out.Name != "source/prod" || out.Note != "deploy" || out.Project != "default" || out.Env != "default" || out.Value != "" || len(out.Secrets) != 0 {
		t.Fatalf("saved shape: %s", res.Body)
	}
	if h.value("A") != "new-a" || h.value("B") != "new-b" || h.value("C") != string([]byte{0xff, 0x00}) {
		t.Fatal("saved values differ")
	}
}

func TestReceiveBundleViewBinaryAndEmpty(t *testing.T) {
	h := newHarness(t)
	h.server.config.Receiver.AllowLoopback = true
	sh := startShare(t, oneshot.Payload{Title: "source/prod", Note: "note", Secrets: []oneshot.SecretItem{{Name: "TEXT", Value: []byte("hello 界")}, {Name: "BIN", Value: []byte{0xff, 0xfe}}, {Name: "EMPTY", Value: []byte{}}}}, false, 0)
	res := h.ok("POST", "/api/receive", receiveBody(map[string]any{"link": sh.URL}))
	var out receiveResult
	if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Saved || out.Count != 3 || out.Name != "source/prod" || out.Title != "source/prod" || out.Note != "note" || len(out.Secrets) != 3 || out.Value != "" || out.ValueBase64 != "" {
		t.Fatalf("view shape: %s", res.Body)
	}
	if out.Secrets[0].Name != "TEXT" || out.Secrets[0].Value != "hello 界" || out.Secrets[0].Binary || out.Secrets[1].Name != "BIN" || !out.Secrets[1].Binary || out.Secrets[1].ValueBase64 != "//4=" || out.Secrets[2].Name != "EMPTY" {
		t.Fatalf("items: %+v", out.Secrets)
	}
}

func TestReceiveBundleValidationReleasesBeforeAnyWrites(t *testing.T) {
	for _, mode := range []string{"rename", "invalid", "one-item-env"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t)
			h.server.config.Receiver.AllowLoopback = true
			h.add("EXISTING", "mine")
			items := []oneshot.SecretItem{{Name: "A", Value: []byte("new-a")}, {Name: "B", Value: []byte("new-b")}}
			if mode == "invalid" {
				items[1].Name = "invalid name"
			}
			if mode == "one-item-env" {
				items = items[:1]
			}
			sh := startShare(t, oneshot.Payload{Title: "source/prod", Secrets: items}, false, 0)
			req := map[string]any{"link": sh.URL, "save": true, "project": "default", "env": "default"}
			if mode != "invalid" {
				req["name"] = "NEW"
			}
			res := h.request("POST", "/api/receive", receiveBody(req), true, nil)
			var failure receiveHTTPError
			json.Unmarshal(res.Body.Bytes(), &failure)
			if res.Code != 400 || failure.Code != "save_failed_released" {
				t.Fatalf("validation: %d %s", res.Code, res.Body)
			}
			env, err := h.v.Store.GetEnv("default", "default")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.v.Store.GetSecret(env, "A"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("partial save: %v", err)
			}
			if mode != "invalid" {
				delete(req, "name")
				var out receiveResult
				res = h.ok("POST", "/api/receive", receiveBody(req))
				json.Unmarshal(res.Body.Bytes(), &out)
				if !out.Saved || out.Count != len(items) || out.Title != "source/prod" {
					t.Fatalf("released save: %s", res.Body)
				}
			} else {
				var out receiveResult
				res = h.ok("POST", "/api/receive", receiveBody(map[string]any{"link": sh.URL}))
				json.Unmarshal(res.Body.Bytes(), &out)
				if len(out.Secrets) != 2 {
					t.Fatalf("released view: %s", res.Body)
				}
			}
		})
	}
}

func TestReceiveOverwriteValidationAndSinglePreclaim(t *testing.T) {
	h := newHarness(t)
	h.server.config.Receiver.AllowLoopback = true
	h.add("DEST", "old")
	sh := startShare(t, oneshot.Payload{Name: "SOURCE", Value: []byte("new")}, false, 0)
	res := h.request("POST", "/api/receive", receiveBody(map[string]any{"link": sh.URL, "overwrite": true}), true, nil)
	if res.Code != 400 {
		t.Fatalf("overwrite without save: %d %s", res.Code, res.Body)
	}
	req := map[string]any{"link": sh.URL, "save": true, "project": "default", "env": "default", "name": "DEST"}
	res = h.request("POST", "/api/receive", receiveBody(req), true, nil)
	var conflict struct {
		Code      string   `json:"code"`
		Conflicts []string `json:"conflicts"`
	}
	json.Unmarshal(res.Body.Bytes(), &conflict)
	if res.Code != 409 || conflict.Code != "conflict" || !slices.Equal(conflict.Conflicts, []string{"DEST"}) {
		t.Fatalf("preclaim: %d %s", res.Code, res.Body)
	}
	req["overwrite"] = true
	var out receiveResult
	res = h.ok("POST", "/api/receive", receiveBody(req))
	json.Unmarshal(res.Body.Bytes(), &out)
	if !out.Saved || out.Count != 1 || out.Name != "DEST" || !slices.Equal(out.SavedNames, []string{"DEST"}) || h.value("DEST") != "new" {
		t.Fatalf("overwrite: %s", res.Body)
	}
}

func TestReceiveBundleFailedReleaseReturnsRecoverableValues(t *testing.T) {
	h := newHarness(t)
	h.add("B", "mine")
	sh := startShare(t, oneshot.Payload{Secrets: []oneshot.SecretItem{{Name: "A", Value: []byte("recoverable")}, {Name: "B", Value: []byte{0xff}}}}, false, 0)
	h.server.config.Receiver = oneshot.Receiver{AllowLoopback: true, Client: &http.Client{Transport: receiveTransport(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/release") {
			return nil, errors.New("transport failed")
		}
		return http.DefaultTransport.RoundTrip(r)
	})}}
	var out receiveResult
	res := h.ok("POST", "/api/receive", receiveBody(map[string]any{"link": sh.URL, "save": true, "project": "default", "env": "default"}))
	json.Unmarshal(res.Body.Bytes(), &out)
	if out.Saved || out.SaveError == "" || out.Count != 2 || len(out.Secrets) != 2 || out.Secrets[0].Value != "recoverable" || !out.Secrets[1].Binary || out.Secrets[1].ValueBase64 != "/w==" {
		t.Fatalf("fallback: %s", res.Body)
	}
}

func TestReceiveBundleOverwriteAuthenticationFailureIsAtomic(t *testing.T) {
	for _, authErr := range []error{auth.ErrCanceled, auth.ErrFailed} {
		t.Run(authErr.Error(), func(t *testing.T) {
			h := newHarness(t)
			h.server.config.Receiver.AllowLoopback = true
			h.add("A", "old-a")
			h.add("B", "old-b")
			sh := startShare(t, oneshot.Payload{Secrets: []oneshot.SecretItem{{Name: "A", Value: []byte("new-a")}, {Name: "B", Value: []byte("new-b")}}}, false, 0)
			h.auth.Err = authErr
			h.auth.Reasons = nil
			res := h.request("POST", "/api/receive", receiveBody(map[string]any{"link": sh.URL, "save": true, "overwrite": true, "project": "default", "env": "default"}), true, nil)
			if res.Code != 500 || !strings.Contains(res.Body.String(), "save_failed_released") || len(h.auth.Reasons) != 1 || !strings.Contains(h.auth.Reasons[0], "overwrite 2 secrets") {
				t.Fatalf("failed import: %d %s, prompts=%v", res.Code, res.Body, h.auth.Reasons)
			}
			h.auth.Err = nil
			if h.value("A") != "old-a" || h.value("B") != "old-b" {
				t.Fatal("canceled authentication partially overwrote the vault")
			}
		})
	}
}

func TestReceiveLostAckPreservesDisplayAndCommittedSave(t *testing.T) {
	for _, save := range []bool{false, true} {
		t.Run(fmt.Sprint(save), func(t *testing.T) {
			h := newHarness(t)
			sh := startShare(t, oneshot.Payload{Secrets: []oneshot.SecretItem{{Name: "A", Value: []byte("new-a")}, {Name: "B", Value: []byte("new-b")}}}, false, 0)
			h.server.config.Receiver = oneshot.Receiver{AllowLoopback: true, Client: &http.Client{Transport: receiveTransport(func(r *http.Request) (*http.Response, error) {
				resp, err := http.DefaultTransport.RoundTrip(r)
				if err == nil && strings.HasSuffix(r.URL.Path, "/ack") {
					resp.Body.Close()
					return nil, io.EOF // sender accepted ack; response was lost
				}
				return resp, err
			})}}
			res := h.ok("POST", "/api/receive", receiveBody(map[string]any{"link": sh.URL, "save": save, "project": "default", "env": "default"}))
			var out receiveResult
			json.Unmarshal(res.Body.Bytes(), &out)
			if !out.AckUnconfirmed || out.Saved != save || out.Count != 2 {
				t.Fatalf("lost ack: %s", res.Body)
			}
			if save {
				if out.Project != "default" || out.Env != "default" || !slices.Equal(out.SavedNames, []string{"A", "B"}) || len(out.Secrets) != 0 || h.value("A") != "new-a" || h.value("B") != "new-b" {
					t.Fatalf("committed save hidden: %s", res.Body)
				}
			} else if len(out.Secrets) != 2 || out.Secrets[0].Value != "new-a" || out.Secrets[1].Value != "new-b" {
				t.Fatalf("plaintext discarded: %s", res.Body)
			}
		})
	}
}

func TestReceiveExpiredReleaseReturnsRecoveryPayload(t *testing.T) {
	h := newHarness(t)
	h.add("KEY", "old")
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	now := func() time.Time { return time.Unix(0, clock.Load()) }
	sealed, err := oneshot.Seal(oneshot.Payload{Name: "KEY", Value: []byte("recoverable")}, false)
	if err != nil {
		t.Fatal(err)
	}
	sh, err := oneshot.Start(context.Background(), sealed, oneshot.Options{TTL: time.Second, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sh.Revoke(); <-sh.Done() })
	var releaseStatus int
	h.server.config.Receiver = oneshot.Receiver{AllowLoopback: true, Client: &http.Client{Transport: receiveTransport(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/release") {
			clock.Add(int64(2 * time.Second))
		}
		resp, err := http.DefaultTransport.RoundTrip(r)
		if err == nil && strings.HasSuffix(r.URL.Path, "/release") {
			releaseStatus = resp.StatusCode
		}
		return resp, err
	})}}
	res := h.ok("POST", "/api/receive", receiveBody(map[string]any{"link": sh.URL, "save": true, "project": "default", "env": "default"}))
	var out receiveResult
	json.Unmarshal(res.Body.Bytes(), &out)
	if releaseStatus != 410 || out.Saved || out.SaveError == "" || out.Value != "recoverable" {
		t.Fatalf("expired release discarded plaintext: status=%d, %s", releaseStatus, res.Body)
	}
}

func TestReceiveNULValuesAreBinary(t *testing.T) {
	for _, bundle := range []bool{false, true} {
		h := newHarness(t)
		h.server.config.Receiver.AllowLoopback = true
		p := oneshot.Payload{Name: "KEY", Value: []byte("a\x00b")}
		if bundle {
			p = oneshot.Payload{Title: "bundle", Secrets: []oneshot.SecretItem{{Name: "KEY", Value: []byte("a\x00b")}}}
		}
		sh := startShare(t, p, false, 0)
		res := h.ok("POST", "/api/receive", receiveBody(map[string]any{"link": sh.URL}))
		var out receiveResult
		json.Unmarshal(res.Body.Bytes(), &out)
		if bundle {
			if len(out.Secrets) != 1 || !out.Secrets[0].Binary || out.Secrets[0].ValueBase64 != "YQBi" || out.Secrets[0].Value != "" {
				t.Fatalf("NUL not binary: %s", res.Body)
			}
		} else if !out.Binary || out.ValueBase64 != "YQBi" || out.Value != "" {
			t.Fatalf("NUL not binary: %s", res.Body)
		}
	}
}
