package oneshot

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"
)

// CSP for the recipient page. The page is the only script; it talks only to
// its own origin.
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// claimGrace is how long a claimed share stays up without an ack, so a
// recipient whose response got lost can claim again with the same token.
const claimGrace = 30 * time.Second

// Reason says why a share closed.
type Reason string

const (
	ReasonDelivered Reason = "delivered" // claimed and the recipient confirmed
	ReasonClaimed   Reason = "claimed"   // claimed; no confirmation before the grace period ended
	ReasonExpired   Reason = "expired"
	ReasonBurned    Reason = "burned" // too many wrong passwords
	ReasonRevoked   Reason = "revoked"
	ReasonFailed    Reason = "failed" // the tunnel or server stopped
)

// Shared reports whether the secret reached someone.
func (r Reason) Shared() bool { return r == ReasonDelivered || r == ReasonClaimed }

// Event kinds.
const (
	EventReady   = "ready"   // the link works
	EventVisited = "visited" // first time someone loaded the page or its status
	EventClaimed = "claimed" // ciphertext released
	EventWrong   = "wrong"   // a claim with the wrong key or password
	EventClosed  = "closed"
)

// Event is something that happened to a share.
type Event struct {
	Kind         string
	At           time.Time
	IP           string // client IP as seen through the tunnel
	AttemptsLeft int    // for EventWrong
	Reason       Reason // for EventClosed
	Err          error  // for EventClosed with ReasonFailed
}

// server answers for one share. It holds only the ciphertext and the hash of
// the claim token.
type server struct {
	id          string
	claimHash   [32]byte
	password    bool
	maxAttempts int
	page        fs.FS
	trustCF     bool // take the client IP from CF-Connecting-IP
	now         func() time.Time
	emit        func(Event)
	closeWith   func(Reason, error)

	mu        sync.Mutex
	blob      []byte
	expiresAt time.Time
	attempts  int
	claimedAt time.Time
	visited   bool
	closed    bool
	hosts     map[string]bool
	origins   map[string]bool
	limiter   limiter
}

func (s *server) allow(host string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hosts[host] = true
	s.origins["https://"+host] = true
	s.origins["http://"+host] = true
}

// shutdown stops answering and drops the ciphertext.
func (s *server) shutdown() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	clear(s.blob)
	s.blob = nil
}

func (s *server) clientIP(r *http.Request) string {
	if s.trustCF {
		if ip := r.Header.Get("CF-Connecting-IP"); ip != "" {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", CSP)
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex, nofollow, noarchive")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")

	s.mu.Lock()
	hostOK := s.hosts[r.Host]
	limited := !s.limiter.take(s.now())
	closed := s.closed
	s.mu.Unlock()
	if !hostOK {
		fail(w, http.StatusMisdirectedRequest, "unknown host")
		return
	}
	if limited {
		h.Set("Retry-After", "5")
		fail(w, http.StatusTooManyRequests, "too many requests; try again in a few seconds")
		return
	}

	// Static page assets are shared by every share and reveal nothing.
	if rest, ok := strings.CutPrefix(r.URL.Path, "/assets/"); ok {
		s.asset(w, r, "assets/"+rest)
		return
	}
	if r.URL.Path == "/favicon.svg" {
		s.asset(w, r, "favicon.svg")
		return
	}

	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if len(parts) == 0 || subtle.ConstantTimeCompare([]byte(parts[0]), []byte(s.id)) != 1 {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	action := ""
	if len(parts) == 2 {
		action = parts[1]
	} else if len(parts) > 2 {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	if closed && action != "" && action != "ping" {
		fail(w, http.StatusGone, "this share is closed")
		return
	}
	switch r.Method + " " + action {
	case "GET ":
		s.markVisited(r)
		s.asset(w, r, "index.html")
	case "GET ping":
		w.WriteHeader(http.StatusNoContent)
	case "GET meta":
		s.markVisited(r)
		s.meta(w)
	case "POST claim":
		s.claim(w, r)
	case "POST ack":
		s.ack(w, r)
	default:
		if action == "" || action == "meta" || action == "ping" || action == "claim" || action == "ack" {
			fail(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		fail(w, http.StatusNotFound, "not found")
	}
}

func (s *server) asset(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		fail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.page == nil || strings.Contains(name, "..") || strings.Contains(path.Base(name), "\\") {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	data, err := fs.ReadFile(s.page, name)
	if err != nil {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	media := mime.TypeByExtension(path.Ext(name))
	switch path.Ext(name) {
	case ".html":
		media = "text/html; charset=utf-8"
	case ".js":
		media = "text/javascript; charset=utf-8"
	case ".css":
		media = "text/css; charset=utf-8"
	case ".svg":
		media = "image/svg+xml"
	}
	if media == "" {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	w.Header().Set("Content-Type", media)
	w.Write(data)
}

func (s *server) markVisited(r *http.Request) {
	s.mu.Lock()
	first := !s.visited && !s.closed
	s.visited = true
	s.mu.Unlock()
	if first {
		s.emit(Event{Kind: EventVisited, At: s.now(), IP: s.clientIP(r)})
	}
}

type metaResponse struct {
	Password     bool      `json:"password"`
	ExpiresAt    time.Time `json:"expires_at"`
	AttemptsLeft int       `json:"attempts_left"`
	Claimed      bool      `json:"claimed"`
}

func (s *server) meta(w http.ResponseWriter) {
	s.mu.Lock()
	m := metaResponse{Password: s.password, ExpiresAt: s.expiresAt.UTC(), AttemptsLeft: s.maxAttempts - s.attempts, Claimed: !s.claimedAt.IsZero()}
	s.mu.Unlock()
	respond(w, http.StatusOK, m)
}

// checkPost applies the JSON and same-origin rules to a POST. Clients without
// an Origin header (the CLI) are allowed: they can't be a cross-site browser.
func (s *server) checkPost(w http.ResponseWriter, r *http.Request, dst any) bool {
	if origin := r.Header.Get("Origin"); origin != "" {
		s.mu.Lock()
		ok := s.origins[origin]
		s.mu.Unlock()
		if !ok {
			fail(w, http.StatusForbidden, "invalid origin")
			return false
		}
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		fail(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		fail(w, http.StatusBadRequest, "invalid request")
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		fail(w, http.StatusBadRequest, "expected one JSON object")
		return false
	}
	return true
}

type claimRequest struct {
	Claim string `json:"claim"`
}

type claimResponse struct {
	Blob string `json:"blob"`
}

type errorResponse struct {
	Error        string `json:"error"`
	AttemptsLeft *int   `json:"attempts_left,omitempty"`
}

func (s *server) claim(w http.ResponseWriter, r *http.Request) {
	var req claimRequest
	if !s.checkPost(w, r, &req) {
		return
	}
	token, err := b64.DecodeString(req.Claim)
	sum := sha256.Sum256(token)
	match := err == nil && len(token) == 32 && subtle.ConstantTimeCompare(sum[:], s.claimHash[:]) == 1

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		fail(w, http.StatusGone, "this share is closed")
		return
	}
	if !match {
		s.attempts++
		left := max(s.maxAttempts-s.attempts, 0)
		s.mu.Unlock()
		ip := s.clientIP(r)
		s.emit(Event{Kind: EventWrong, At: s.now(), IP: ip, AttemptsLeft: left})
		if left == 0 {
			s.closeWith(ReasonBurned, nil)
			respond(w, http.StatusForbidden, errorResponse{Error: "wrong link or password; this share has been destroyed", AttemptsLeft: &left})
			return
		}
		respond(w, http.StatusForbidden, errorResponse{Error: "wrong link or password", AttemptsLeft: &left})
		return
	}
	first := s.claimedAt.IsZero()
	if first {
		s.claimedAt = s.now()
	}
	blob := b64.EncodeToString(s.blob)
	s.mu.Unlock()
	if first {
		s.emit(Event{Kind: EventClaimed, At: s.now(), IP: s.clientIP(r)})
	}
	respond(w, http.StatusOK, claimResponse{Blob: blob})
}

// ack ends the share once the recipient has decrypted it. It needs the claim
// token too, so nobody else can cut a recipient's retry window short.
func (s *server) ack(w http.ResponseWriter, r *http.Request) {
	var req claimRequest
	if !s.checkPost(w, r, &req) {
		return
	}
	token, err := b64.DecodeString(req.Claim)
	sum := sha256.Sum256(token)
	if err != nil || subtle.ConstantTimeCompare(sum[:], s.claimHash[:]) != 1 {
		fail(w, http.StatusForbidden, "wrong claim")
		return
	}
	s.mu.Lock()
	claimed := !s.claimedAt.IsZero()
	s.mu.Unlock()
	if !claimed {
		fail(w, http.StatusConflict, "not claimed yet")
		return
	}
	w.WriteHeader(http.StatusNoContent)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	s.closeWith(ReasonDelivered, nil)
}

// claimDeadline is when a claimed share closes without an ack, or zero.
func (s *server) claimDeadline() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.claimedAt.IsZero() {
		return time.Time{}
	}
	return s.claimedAt.Add(claimGrace)
}

func respond(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}

func fail(w http.ResponseWriter, status int, message string) {
	respond(w, status, errorResponse{Error: message})
}

// limiter is a token bucket shared by every client of one share; the claim
// attempt cap is the real brute-force limit.
type limiter struct {
	tokens float64
	last   time.Time
}

const (
	limiterBurst = 60
	limiterRate  = 2.0 // tokens per second
)

func (l *limiter) take(now time.Time) bool {
	if l.last.IsZero() {
		l.tokens, l.last = limiterBurst, now
	}
	l.tokens = min(limiterBurst, l.tokens+now.Sub(l.last).Seconds()*limiterRate)
	l.last = now
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}
