// Package web serves the embedded, loopback-only secrets UI. All vault and
// store access is serialized, including authentication and clipboard writes.
package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/brianineza/mac-secrets/internal/audit"
	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/oneshot"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
)

// dist is the Vite build of ../../ui (make ui). It is committed so that a
// plain go build or go install embeds the UI without Node.
//
//go:embed dist
var assets embed.FS

const CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
const bodyLimit = 1 << 20
const importLimit = 5 << 20

// Config injects platform effects. Clipboard and LaunchClipboardClear are the
// same concealed writer and detached helper used by the CLI's cp command.
type Config struct {
	DBPath               string
	Project, Env         string
	Clipboard            func([]byte) (int64, error)
	LaunchClipboardClear func(int64, time.Duration) error
	ClearAfter           time.Duration
	LookupEnv            func(string) (string, bool)
	// Shares runs one-shot share links; nil disables /api/shares. Live
	// shares keep the UI from stopping on idle.
	Shares      *oneshot.Manager
	ShareTunnel string
	// VaultMutex optionally serializes audit writes with vault access.
	VaultMutex *sync.Mutex
	// Receiver opens share links pasted into the UI (/api/receive).
	Receiver oneshot.Receiver
	// TabTimeout is how long an open tab may go without interaction before
	// it warns and closes itself; 0 disables it.
	TabTimeout time.Duration
	// Audit is the ui process's context (user, host, process chain). Each
	// API request adds its endpoint, browser and session before it is
	// recorded with that request's events.
	Audit store.Audit
	// Sync, when set, backs the sync endpoints and uploads changes made in
	// the page.
	Sync Syncer
}

type Server struct {
	vault                   *vault.Vault
	config                  Config
	origin, host, localhost string
	token, session, csrf    string
	webSession              string       // random id recorded with events; not a credential
	reqAudit                *store.Audit // the current request's context; guarded by vaultMu
	loginUsed               bool
	sessionMu               sync.Mutex
	vaultMu                 *sync.Mutex
	receiveMu               sync.Mutex
	receiveWG               sync.WaitGroup
	receiveSlots            chan struct{}
	draining                bool
	activityMu              sync.Mutex
	active                  int
	lastActivity            time.Time
	// cookie names the session cookie. Browsers share cookies across ports, so
	// it carries the port: logging in to a second UI must not replace this
	// UI's session.
	cookie    string
	pushMu    sync.Mutex
	pushTimer *time.Timer
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// New binds the security checks to the listener's actual origin. The login
// token has 256 bits of entropy and is never used as the session credential.
func New(v *vault.Vault, config Config, origin string) (*Server, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("UI origin must be http://127.0.0.1:<port>")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("invalid UI port")
	}
	token, err := randomToken()
	if err != nil {
		return nil, err
	}
	session, err := randomToken()
	if err != nil {
		return nil, err
	}
	csrf, err := randomToken()
	if err != nil {
		return nil, err
	}
	if config.VaultMutex == nil {
		config.VaultMutex = &sync.Mutex{}
	}
	if config.ShareTunnel == "" {
		config.ShareTunnel = "cloudflared"
	}
	webSession, err := randomToken()
	if err != nil {
		return nil, err
	}
	return &Server{vaultMu: config.VaultMutex, receiveSlots: make(chan struct{}, 4), vault: v, config: config, origin: origin, cookie: "mac-secrets-session-" + u.Port(), host: u.Host, localhost: net.JoinHostPort("localhost", u.Port()), token: token, session: session, csrf: csrf, webSession: webSession[:16], lastActivity: time.Now()}, nil
}

// beginAudit sets the context recorded with this request's events. Callers
// hold vaultMu, which serializes every request that can write events.
func (s *Server) beginAudit(r *http.Request) {
	a := s.config.Audit
	a.Channel = "web"
	a.Command = "ui"
	a.Flags = ""
	a.Endpoint = audit.Clean(r.Method + " " + r.URL.Path)
	a.UserAgent = audit.Clean(r.UserAgent())
	a.WebSession = s.webSession
	s.reqAudit = &a
	s.vault.Store.SetAudit(s.reqAudit)
}

// auditOutput records where this request sends plaintext. Call it before
// the reveal that logs the request's events.
func (s *Server) auditOutput(output string) {
	if s.reqAudit == nil {
		return
	}
	s.reqAudit.Output = output
	s.vault.Store.SetAudit(s.reqAudit)
}

func (s *Server) endAudit() {
	s.reqAudit = nil
	s.vault.Store.SetAudit(nil)
}

func (s *Server) LoginURL() string { return s.origin + "/login?token=" + s.token }

func equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", CSP)
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	// Also keep HTML (including the login redirect) out of browser caches.
	h.Set("Cache-Control", "no-store")
	// Background checks from an open tab never count as activity, so the
	// tab cannot keep an otherwise idle UI running.
	heartbeat := r.URL.Path == "/api/heartbeat"
	passivePoll := r.Method == http.MethodGet && (heartbeat || r.URL.Path == "/api/shares" && r.URL.Query().Get("poll") == "1")
	if !passivePoll {
		s.activityMu.Lock()
		s.active++
		s.lastActivity = time.Now()
		s.activityMu.Unlock()
		defer func() { s.activityMu.Lock(); s.active--; s.lastActivity = time.Now(); s.activityMu.Unlock() }()
	}
	if r.Host != s.host && r.Host != s.localhost {
		fail(w, http.StatusMisdirectedRequest, "invalid host")
		return
	}
	if r.URL.Path == "/login" {
		if r.Method != http.MethodGet {
			fail(w, 405, "method not allowed")
			return
		}
		s.sessionMu.Lock()
		valid := equal(r.URL.Query().Get("token"), s.token) && !s.loginUsed
		if valid {
			s.loginUsed = true
		}
		s.sessionMu.Unlock()
		if !valid {
			fail(w, 401, "invalid or already used login link; restart mac-secrets ui for a new link")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: s.cookie, Value: s.session, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	cookie, err := r.Cookie(s.cookie)
	s.sessionMu.Lock()
	valid := err == nil && s.loginUsed && equal(cookie.Value, s.session)
	s.sessionMu.Unlock()
	if !valid {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			fail(w, 401, "authentication required")
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(401)
		io.WriteString(w, "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>mac-secrets</title><p>Open the link printed in your terminal. If it was already used, restart mac-secrets ui for a new link.</p></html>")
		return
	}
	if heartbeat {
		// Tells an open tab its session is still served; it skips the vault
		// lock so a pending Touch ID prompt cannot delay it.
		if r.Method != http.MethodGet {
			fail(w, 405, "method not allowed")
			return
		}
		respond(w, 200, map[string]bool{"ok": true})
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if r.Method != http.MethodGet {
			if r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodDelete {
				fail(w, 405, "method not allowed")
				return
			}
			if r.Header.Get("Origin") != s.origin {
				fail(w, 403, "invalid origin")
				return
			}
			if !equal(r.Header.Get("X-CSRF-Token"), s.csrf) {
				fail(w, 403, "invalid CSRF token")
				return
			}
			media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || media != "application/json" {
				fail(w, 415, "Content-Type must be application/json")
				return
			}
		}
		limit := int64(bodyLimit)
		if r.URL.Path == "/api/import" {
			limit = importLimit
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		if r.Method == http.MethodPost && (r.URL.Path == "/api/receive" || r.URL.Path == "/api/receive/inspect") {
			// Gate Add/Wait with receiveMu so shutdown cannot race new receives.
			s.receiveMu.Lock()
			if s.draining {
				s.receiveMu.Unlock()
				apiError(w, &receiveHTTPError{status: 503, Message: "UI is shutting down", Code: "shutting_down"})
				return
			}
			select {
			case s.receiveSlots <- struct{}{}:
				s.receiveWG.Add(1)
			default:
				s.receiveMu.Unlock()
				apiError(w, &receiveHTTPError{status: 429, Message: "too many concurrent receives", Code: "busy"})
				return
			}
			s.receiveMu.Unlock()
			defer func() { <-s.receiveSlots; s.receiveWG.Done() }()
			result, err := s.receive(r)
			if err != nil {
				apiError(w, receiveError(err))
				return
			}
			if result != nil {
				respond(w, 200, result)
			}
			return
		}
		s.vaultMu.Lock()
		defer s.vaultMu.Unlock()
		if r.Context().Err() != nil {
			return // Do not open a sheet for a disconnected, queued request.
		}
		s.beginAudit(r)
		defer s.endAudit()
		result, err := s.api(w, r)
		if err != nil {
			apiError(w, err)
			return
		}
		if r.Method != http.MethodGet {
			s.schedulePush()
		}
		if result != nil {
			respond(w, 200, result)
		}
		return
	}
	if r.Method != http.MethodGet {
		fail(w, 405, "method not allowed")
		return
	}
	name, media, ok := assetFor(r.URL.Path)
	if !ok {
		fail(w, 404, "not found")
		return
	}
	data, err := assets.ReadFile("dist/" + name)
	if err != nil {
		fail(w, 404, "not found")
		return
	}
	h.Set("Content-Type", media)
	w.Write(data)
}

// assetFor maps a request path to an embedded build file. Only the page, the
// favicon and Vite's flat assets directory are served.
func assetFor(urlPath string) (name, media string, ok bool) {
	if urlPath == "/" {
		return "index.html", "text/html; charset=utf-8", true
	}
	if urlPath == "/favicon.svg" {
		return "favicon.svg", "image/svg+xml", true
	}
	rest, found := strings.CutPrefix(urlPath, "/assets/")
	if !found || rest == "" || strings.ContainsAny(rest, "/\\") || strings.HasPrefix(rest, ".") {
		return "", "", false
	}
	switch path.Ext(rest) {
	case ".js":
		media = "text/javascript; charset=utf-8"
	case ".css":
		media = "text/css; charset=utf-8"
	case ".svg":
		media = "image/svg+xml"
	case ".woff2":
		media = "font/woff2"
	case ".png":
		media = "image/png"
	default:
		return "", "", false
	}
	return "assets/" + rest, media, true
}

func respond(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}
func fail(w http.ResponseWriter, status int, message string) {
	respond(w, status, map[string]string{"error": message})
}

type httpError struct {
	status    int
	message   string
	Conflicts []string `json:"conflicts,omitempty"`
}

func (e *httpError) Error() string { return e.message }
func bad(message string) error     { return &httpError{status: 400, message: message} }
func apiError(w http.ResponseWriter, err error) {
	var re *receiveHTTPError
	if errors.As(err, &re) {
		respond(w, re.status, re)
		return
	}
	if errors.Is(err, auth.ErrCanceled) {
		fail(w, http.StatusForbidden, "authentication canceled")
		return
	}
	status := 400
	var he *httpError
	var max *http.MaxBytesError
	switch {
	case errors.As(err, &he):
		status = he.status
	case errors.As(err, &max):
		status = 413
	case errors.Is(err, auth.ErrFailed), errors.Is(err, auth.ErrUnavailable):
		status = 403
	case errors.Is(err, store.ErrNotFound):
		status = 404
	case errors.Is(err, store.ErrExists):
		status = 409
	}
	if he != nil && len(he.Conflicts) > 0 {
		respond(w, status, struct {
			Error     string   `json:"error"`
			Conflicts []string `json:"conflicts,omitempty"`
		}{err.Error(), he.Conflicts})
		return
	}
	fail(w, status, err.Error())
}
func decode(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err != nil {
			return err
		}
		return bad("expected one JSON object")
	}
	return nil
}

// Run serves a previously bound loopback listener until cancellation or idle
// shutdown. A request waiting on Touch ID counts as active, never as idle.
func (s *Server) Run(ctx context.Context, listener net.Listener, idle time.Duration) error {
	if idle < 0 {
		listener.Close()
		return errors.New("idle-timeout must not be negative")
	}
	server := &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 5 * time.Minute, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if idle > 0 {
		go func() {
			interval := min(idle/4, time.Second)
			if interval < time.Millisecond {
				interval = time.Millisecond
			}
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					s.activityMu.Lock()
					expired := s.active == 0 && time.Since(s.lastActivity) >= idle && (s.config.Shares == nil || s.config.Shares.Active() == 0)
					s.activityMu.Unlock()
					if expired {
						cancel()
						return
					}
				}
			}
		}()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		s.receiveMu.Lock()
		s.draining = true
		s.receiveMu.Unlock()
		// Let claims finish and post-claim save/ack/release drain before closing connections.
		shutdownCtx, stop := context.WithTimeout(context.Background(), receiveTimeout+15*time.Second)
		defer stop()
		if err := server.Shutdown(shutdownCtx); err != nil {
			server.Close()
		}
	}()
	err := server.Serve(listener)
	cancel()
	<-done
	s.receiveWG.Wait()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return fmt.Errorf("serve UI: %w", err)
}
