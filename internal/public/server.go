// Package public is the internet-facing listener behind `mac-secrets serve`.
// It binds loopback only and is meant to be exposed through a tunnel
// (Cloudflare Tunnel, Tailscale Serve/Funnel) under one stable https origin.
//
// It carries no routes of its own beyond the recipient page and its assets.
// Features (remote access with passkeys under /r/, device reads under /d/,
// share links under /s/) register handlers with Handle. The loopback admin UI
// and its /api/* routes are never served here.
package public

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/brianineza/mac-secrets/internal/web"
)

// CSP matches the admin UI: only embedded scripts and styles.
const CSP = web.CSP

// Page is the embedded build file every public browser route renders.
const Page = "public.html"

type Config struct {
	// PublicURL is the origin browsers and devices use, e.g.
	// https://secrets.example.com. http is accepted only for localhost and
	// 127.0.0.1, for local testing (browsers treat them as secure contexts).
	PublicURL string
	// ClientIPHeader names a header set by the tunnel with the visitor's
	// address (CF-Connecting-IP for Cloudflare). Empty uses the TCP peer,
	// which is always loopback behind a tunnel.
	ClientIPHeader string
	Now            func() time.Time
}

type Server struct {
	origin, host string
	secure       bool
	ipHeader     string
	mux          *http.ServeMux
	now          func() time.Time
}

// ParseOrigin validates a public URL and returns its origin and host.
func ParseOrigin(raw string) (origin, host string, secure bool, err error) {
	u, err := url.Parse(strings.TrimSuffix(raw, "/"))
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" || u.Host == "" {
		return "", "", false, errors.New("public URL must be an origin like https://secrets.example.com (no path, query or credentials)")
	}
	switch u.Scheme {
	case "https":
		secure = true
	case "http":
		if h := u.Hostname(); h != "localhost" && h != "127.0.0.1" {
			return "", "", false, errors.New("public URL must use https (http is only allowed for localhost testing)")
		}
	default:
		return "", "", false, errors.New("public URL must use https")
	}
	host = strings.ToLower(u.Host)
	return u.Scheme + "://" + host, host, secure, nil
}

func New(c Config) (*Server, error) {
	origin, host, secure, err := ParseOrigin(c.PublicURL)
	if err != nil {
		return nil, err
	}
	now := c.Now
	if now == nil {
		now = time.Now
	}
	s := &Server{origin: origin, host: host, secure: secure, ipHeader: c.ClientIPHeader, mux: http.NewServeMux(), now: now}
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { JSON(w, 200, map[string]bool{"ok": true}) })
	s.mux.HandleFunc("GET /assets/", s.asset)
	s.mux.HandleFunc("GET /favicon.svg", s.asset)
	return s, nil
}

// Origin is the configured public origin, e.g. https://secrets.example.com.
func (s *Server) Origin() string { return s.origin }

// Hostname is the origin's host without port: the WebAuthn relying party ID.
func (s *Server) Hostname() string {
	h, _, err := net.SplitHostPort(s.host)
	if err != nil {
		return s.host
	}
	return h
}

// Secure reports whether the public origin is https (cookies get Secure and
// the __Host- prefix).
func (s *Server) Secure() bool { return s.secure }

// CookieName applies the __Host- prefix on https origins.
func (s *Server) CookieName(name string) string {
	if s.secure {
		return "__Host-" + name
	}
	return name
}

// Handle registers a feature route (Go 1.22 pattern syntax). Patterns must
// live under a feature prefix such as /r/, /d/ or /s/.
func (s *Server) Handle(pattern string, h http.Handler) { s.mux.Handle(pattern, h) }

func (s *Server) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	s.mux.HandleFunc(pattern, h)
}

// ServePage renders the public single-page app; it routes on location.pathname.
func (s *Server) ServePage(w http.ResponseWriter, r *http.Request) {
	data, media, ok := web.Asset("/" + Page)
	if !ok {
		Fail(w, 404, "not found")
		return
	}
	w.Header().Set("Content-Type", media)
	w.Write(data)
}

func (s *Server) asset(w http.ResponseWriter, r *http.Request) {
	data, media, ok := web.Asset(r.URL.Path)
	if !ok {
		Fail(w, 404, "not found")
		return
	}
	w.Header().Set("Content-Type", media)
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Write(data)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", CSP)
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	if s.secure {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
	// Exact Host match defeats DNS rebinding and keeps the listener from
	// answering for any name other than the configured origin.
	if strings.ToLower(r.Host) != s.host {
		Fail(w, http.StatusMisdirectedRequest, "invalid host")
		return
	}
	s.mux.ServeHTTP(w, r)
}

// ClientIP is the visitor's address for rate limits and the audit log.
func (s *Server) ClientIP(r *http.Request) string {
	if s.ipHeader != "" {
		if v := strings.TrimSpace(r.Header.Get(s.ipHeader)); v != "" {
			if ip := net.ParseIP(v); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// CheckBrowserPost enforces what every state-changing browser request needs:
// the exact public Origin and a JSON body. It writes the error and returns
// false when the request must be rejected. Cookies are SameSite=Strict too.
func (s *Server) CheckBrowserPost(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Origin") != s.origin {
		Fail(w, 403, "invalid origin")
		return false
	}
	return CheckJSON(w, r)
}

// CheckJSON requires an application/json body (also for non-browser clients).
func CheckJSON(w http.ResponseWriter, r *http.Request) bool {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		Fail(w, 415, "Content-Type must be application/json")
		return false
	}
	return true
}

func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func Fail(w http.ResponseWriter, status int, message string) {
	JSON(w, status, map[string]string{"error": message})
}

// Decode reads exactly one JSON object of at most limit bytes, rejecting
// unknown fields.
func Decode(w http.ResponseWriter, r *http.Request, limit int64, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid request body: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("invalid request body: expected one JSON object")
	}
	return nil
}

// Limiter is a per-key fixed-window rate limit (e.g. per client IP).
type Limiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	now    func() time.Time
	hits   map[string]*window
}

type window struct {
	start time.Time
	n     int
}

func NewLimiter(limit int, per time.Duration) *Limiter {
	return &Limiter{limit: limit, window: per, now: time.Now, hits: map[string]*window{}}
}

// Allow counts one hit for key and reports whether it is within the limit.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.hits) > 10000 {
		for k, w := range l.hits {
			if now.Sub(w.start) >= l.window {
				delete(l.hits, k)
			}
		}
	}
	w := l.hits[key]
	if w == nil || now.Sub(w.start) >= l.window {
		w = &window{start: now}
		l.hits[key] = w
	}
	w.n++
	return w.n <= l.limit
}

// Exceeded reports whether key is over the limit, without counting a hit.
// Use it to block after failures counted with Allow.
func (l *Limiter) Exceeded(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.hits[key]
	return w != nil && l.now().Sub(w.start) < l.window && w.n >= l.limit
}

// Run serves until ctx is canceled. Write timeouts allow long polls.
func (s *Server) Run(ctx context.Context, listener net.Listener) error {
	server := &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 2 * time.Minute, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		shutdownCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := server.Shutdown(shutdownCtx); err != nil {
			server.Close()
		}
	}()
	err := server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		<-done
		return nil
	}
	return fmt.Errorf("serve: %w", err)
}
