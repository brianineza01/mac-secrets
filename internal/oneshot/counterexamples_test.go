package oneshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
	"unsafe"
)

// jumpWall simulates sleep or a clock adjustment while retaining the monotonic
// reading. Go's public clock constructors strip that reading, so the test alone
// adjusts time.Time's monotonic field. Assert both readings to guard the fixture
// against changes in Go's internal representation.
func jumpWall(t *testing.T, now time.Time, delta time.Duration) time.Time {
	t.Helper()
	jumped := now.Add(delta)
	ext := reflect.ValueOf(&jumped).Elem().FieldByName("ext")
	if !ext.IsValid() || ext.Kind() != reflect.Int64 || !ext.CanAddr() {
		t.Fatal("time.Time representation changed; update the clock fixture")
	}
	reflect.NewAt(ext.Type(), unsafe.Pointer(ext.UnsafeAddr())).Elem().SetInt(ext.Int() - int64(delta))
	if jumped.Sub(now) != 0 || jumped.Round(0).Sub(now.Round(0)) != delta {
		t.Fatal("clock fixture did not preserve monotonic time and advance wall time")
	}
	return jumped
}

func TestShareExpiryAcrossClockJumps(t *testing.T) {
	base := time.Now()
	for _, tc := range []struct {
		name string
		now  time.Time
		want bool
	}{
		{"before", base.Add(time.Minute), false},
		{"wall-forward-during-sleep", jumpWall(t, base, 2*time.Hour), true},
		{"wall-backward-monotonic-expired", jumpWall(t, base.Add(2*time.Hour), -3*time.Hour), true},
		{"wall-backward-before-deadline", jumpWall(t, base, -time.Hour), false},
		{"fake-clock-before", base.Round(0), false},
		{"fake-clock-at-deadline", base.Round(0).Add(time.Hour), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &server{now: func() time.Time { return tc.now }, expiresAt: base.Add(time.Hour), blob: []byte("ciphertext")}
			if got := s.expireLocked(); got != tc.want {
				t.Fatalf("expired = %v, want %v", got, tc.want)
			}
			if tc.want && (s.reason != ReasonExpired || s.blob != nil) {
				t.Fatal("expiry did not erase the share", s.reason)
			}
		})
	}
}

func TestShareLeaseExpiryAcrossSleep(t *testing.T) {
	for _, release := range []bool{false, true} {
		s, _, req := serverFixture(t, false)
		base := time.Now()
		now := base
		s.now = func() time.Time { return now }
		s.expiresAt = base.Add(time.Second)
		if w := serveJSON(s, "claim", req); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
		if release {
			// The claim grace is still live, but releasing after the original
			// wall-clock TTL must destroy the share rather than reopen it.
			now = jumpWall(t, base, 2*time.Second)
			req.Lease = req.ClientID
			if w := serveJSON(s, "release", req); w.Code != 410 || s.reason != ReasonExpired || s.blob != nil {
				t.Fatal("release revived an expired share", w.Code, s.reason)
			}
		} else {
			now = jumpWall(t, base, claimGrace)
			if !s.expireLocked() || s.reason != ReasonClaimed || s.blob != nil {
				t.Fatal("claim grace survived sleep", s.reason)
			}
		}
	}
}

func assertSafeRemoteText(t *testing.T, s string) {
	t.Helper()
	if !utf8.ValidString(s) {
		t.Fatalf("invalid UTF-8 diagnostic: %q", s)
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			t.Fatalf("remote control character survived: %q", s)
		}
	}
}

func TestRemoteDiagnosticsStripTerminalControls(t *testing.T) {
	r := Receiver{Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/meta") {
			return fakeResponse(200, `{"password":false}`), nil
		}
		return fakeResponse(403, `{"error":"\u001b]0;pwned\u0007\u001b[2Jwrong password","code":"wrong\r\n\u009b\u007f"}`), nil
	})}}
	_, err := r.Claim(context.Background(), validTestLink(), "")
	var ce *ClaimError
	if !errors.As(err, &ce) || !errors.Is(err, ErrWrongKey) || !strings.Contains(ce.Message, "wrong password") {
		t.Fatal("unexpected claim error", err)
	}
	assertSafeRemoteText(t, ce.Error())
	assertSafeRemoteText(t, ce.Code)

	r.Client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		resp := fakeResponse(418, "")
		resp.Status = "418 \x1b]0;pwned\x07\r\n\u009b" + strings.Repeat("界", 1000)
		return resp, nil
	})
	_, err = r.Inspect(context.Background(), validTestLink())
	if err == nil {
		t.Fatal("unexpected status accepted")
	}
	assertSafeRemoteText(t, err.Error())
	if len(err.Error()) > len("the share answered ")+maxRemoteDisplayBytes {
		t.Fatal("remote status was not bounded")
	}
	ce = protocolError(403, errorResponse{Error: strings.Repeat("é", 1000), Code: strings.Repeat("x", 1000)}).(*ClaimError)
	if len(ce.Message) > maxRemoteDisplayBytes || len(ce.Code) > maxRemoteDisplayBytes {
		t.Fatal("remote error strings were not bounded")
	}
	assertSafeRemoteText(t, ce.Message)
	// An all-control message should use the local fallback.
	ce = protocolError(400, errorResponse{Error: "\x1b\x00\a\r\n\u009b"}).(*ClaimError)
	if ce.Message != "the share answered 400" {
		t.Fatal(ce.Message)
	}
}

type timeoutBody struct{ ctx context.Context }

func (b timeoutBody) Read([]byte) (int, error) { <-b.ctx.Done(); return 0, b.ctx.Err() }
func (b timeoutBody) Close() error             { return nil }

func TestClaimRetriesClientTimeoutWithSameProof(t *testing.T) {
	for _, bodyTimeout := range []bool{false, true} {
		t.Run(map[bool]string{false: "headers", true: "body"}[bodyTimeout], func(t *testing.T) {
			s, sealed, _ := serverFixture(t, false)
			var requests [][]byte
			r := Receiver{Client: &http.Client{Timeout: 20 * time.Millisecond, Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				req.Host = "share.example"
				claim := strings.HasSuffix(req.URL.Path, "/claim")
				if claim {
					body, _ := io.ReadAll(req.Body)
					requests = append(requests, body)
					req.Body = io.NopCloser(bytes.NewReader(body))
				}
				w := httptest.NewRecorder()
				s.ServeHTTP(w, req)
				if claim && len(requests) == 1 {
					if w.Code != 200 || s.lease == "" {
						t.Fatal("server did not accept the first claim", w.Code)
					}
					if bodyTimeout {
						resp := w.Result()
						resp.Body = timeoutBody{ctx: req.Context()}
						return resp, nil
					}
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				return w.Result(), nil
			})}}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, err := r.Claim(ctx, "https://share.example/"+sealed.ID+"#"+sealed.Key, "")
			if err != nil {
				t.Fatal("client timeout prevented lease recovery", err)
			}
			defer c.Payload.Clear()
			var first claimRequest
			json.Unmarshal(requests[0], &first)
			if len(requests) != 2 || !bytes.Equal(requests[0], requests[1]) || first.ClientID == "" || s.lease != first.ClientID || string(c.Payload.Value) != "secret" {
				t.Fatal("retry changed proof, lost lease, or lost secret")
			}
			if err := c.Ack(ctx); err != nil || s.reason != ReasonDelivered {
				t.Fatal("recovered lease could not deliver", err)
			}
		})
	}
}

func TestClaimCallerCancellationNeverRetries(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancel", true: "deadline"}[deadline], func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			if deadline {
				cancel()
				ctx, cancel = context.WithTimeout(context.Background(), 20*time.Millisecond)
			}
			defer cancel()
			claims := 0
			r := Receiver{Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if strings.HasSuffix(req.URL.Path, "/meta") {
					return fakeResponse(200, `{"password":false}`), nil
				}
				claims++
				if !deadline {
					cancel()
				}
				<-req.Context().Done()
				return nil, req.Context().Err()
			})}}
			_, err := r.Claim(ctx, validTestLink(), "")
			if ctx.Err() == nil || !errors.Is(err, ctx.Err()) || claims != 1 {
				t.Fatalf("caller cancellation retried: attempts=%d, error=%v", claims, err)
			}
		})
	}
}
