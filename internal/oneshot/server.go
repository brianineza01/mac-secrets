package oneshot

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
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
	EventReady    = "ready"    // the link works
	EventVisited  = "visited"  // first time someone loaded the page or its status
	EventClaimed  = "claimed"  // ciphertext released
	EventReleased = "released" // claim released back to live
	EventWrong    = "wrong"    // a claim with the wrong key or password
	EventClosed   = "closed"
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
	id           string
	linkAuthHash [32]byte
	claimHash    [32]byte
	password     bool
	maxAttempts  int
	page         fs.FS
	trustCF      bool // take the client IP from CF-Connecting-IP
	now          func() time.Time
	emit         func(Event)
	closeWith    func(Reason, error)

	mu        sync.Mutex
	blob      []byte
	expiresAt time.Time
	attempts  int
	claimedAt time.Time
	visited   bool
	closed    bool
	ready     bool
	reason    Reason
	err       error
	lease     string
	hosts     map[string]bool
	origins   map[string]bool
	limiters  map[string]*limiter
}

func (s *server) allow(host string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	host = strings.ToLower(host)
	s.hosts[host] = true
	s.origins["https://"+host] = true
	s.origins["http://"+host] = true
}

func (s *server) clientIP(r *http.Request) string {
	if s.trustCF {
		if ip := net.ParseIP(r.Header.Get("CF-Connecting-IP")); ip != nil {
			return ip.String()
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
	hostOK := s.hosts[strings.ToLower(r.Host)]
	s.mu.Unlock()
	if !hostOK {
		fail(w, http.StatusMisdirectedRequest, "unknown host")
		return
	}
	s.mu.Lock()
	limited := !s.takeIP(s.clientIP(r))
	closed := s.closed
	ready := s.ready
	s.mu.Unlock()
	if limited {
		h.Set("Retry-After", "5")
		fail(w, http.StatusTooManyRequests, "too many requests; try again in a few seconds")
		return
	}
	if !ready && r.URL.Path != "/"+s.id+"/ping" {
		fail(w, http.StatusServiceUnavailable, "share starting")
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
	case "POST release":
		s.release(w, r)
	default:
		if action == "" || action == "meta" || action == "ping" || action == "claim" || action == "ack" || action == "release" {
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
	if name == "index.html" {
		nonce, err := randomToken(24)
		if err != nil {
			fail(w, 500, "nonce generation failed")
			return
		}
		tag := `<meta property="csp-nonce" content="` + nonce + `" />`
		html := strings.ReplaceAll(string(data), `<meta property="csp-nonce" />`, tag)
		html = strings.ReplaceAll(html, `<meta property="csp-nonce">`, tag)
		data = []byte(html)
		w.Header().Set("Content-Security-Policy", strings.Replace(CSP, "style-src 'self'", "style-src 'self' 'nonce-"+nonce+"'", 1))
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
	m := metaResponse{Password: s.password, ExpiresAt: s.expiresAt.UTC(), AttemptsLeft: max(s.maxAttempts-s.attempts, 0), Claimed: !s.claimedAt.IsZero()}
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
	LinkAuth string `json:"link_auth"`
	Claim    string `json:"claim"`
	ClientID string `json:"client_id,omitempty"`
	Lease    string `json:"lease,omitempty"`
}
type claimResponse struct {
	Blob  string `json:"blob"`
	Lease string `json:"lease"`
}
type errorResponse struct {
	Error        string `json:"error"`
	Code         string `json:"code,omitempty"`
	AttemptsLeft *int   `json:"attempts_left,omitempty"`
	Burned       bool   `json:"burned"`
}

// terminateLocked commits the terminal reason and erases ciphertext before cleanup.
func (s *server) terminateLocked(reason Reason, err error) bool {
	if s.closed {
		return false
	}
	s.closed, s.reason, s.err = true, reason, err
	clear(s.blob)
	s.blob = nil
	s.lease = ""
	return true
}
func (s *server) expireLocked() bool {
	if s.closed {
		return true
	}
	now := s.now()
	if !s.claimedAt.IsZero() {
		if deadlineReached(now, s.claimedAt.Add(claimGrace)) {
			s.terminateLocked(ReasonClaimed, nil)
		}
	} else if deadlineReached(now, s.expiresAt) {
		s.terminateLocked(ReasonExpired, nil)
	}
	return s.closed
}
func proofMatch(token string, hash [32]byte) bool {
	raw, _ := b64.DecodeString(token)
	sum := sha256.Sum256(raw)
	return subtle.ConstantTimeCompare(sum[:], hash[:]) == 1
}
func (s *server) request(w http.ResponseWriter, r *http.Request) (claimRequest, bool) {
	var req claimRequest
	if !s.checkPost(w, r, &req) {
		return req, false
	}
	if !ValidToken(req.LinkAuth) || !ValidToken(req.Claim) || (req.Lease != "" && !ValidToken(req.Lease)) {
		respond(w, 400, errorResponse{Error: "invalid request", Code: "invalid_request"})
		return req, false
	}
	return req, true
}
func (s *server) claim(w http.ResponseWriter, r *http.Request) {
	req, ok := s.request(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	if s.expireLocked() {
		reason, err := s.reason, s.err
		s.mu.Unlock()
		s.closeWith(reason, err)
		fail(w, 410, "this share is closed")
		return
	}
	if !proofMatch(req.LinkAuth, s.linkAuthHash) {
		s.mu.Unlock()
		respond(w, 403, errorResponse{Error: "invalid link key", Code: "invalid_link"})
		return
	}
	if !s.claimedAt.IsZero() && req.ClientID != s.lease && req.Lease != s.lease {
		s.mu.Unlock()
		respond(w, 410, errorResponse{Error: "this share is claimed by another recipient", Code: "claimed"})
		return
	}
	if !proofMatch(req.Claim, s.claimHash) {
		if !s.password {
			s.mu.Unlock()
			respond(w, 403, errorResponse{Error: "invalid link key", Code: "invalid_link"})
			return
		}
		s.attempts++
		left := max(s.maxAttempts-s.attempts, 0)
		burned := left == 0
		if burned {
			s.terminateLocked(ReasonBurned, nil)
		}
		s.mu.Unlock()
		s.emit(Event{Kind: EventWrong, At: s.now(), IP: s.clientIP(r), AttemptsLeft: left})
		msg, code := fmt.Sprintf("wrong password; %d attempts left", left), "wrong_password"
		if left == 1 {
			msg = "wrong password; 1 attempt left"
		}
		if burned {
			msg, code = "wrong password; this share has been destroyed", "burned"
			s.closeWith(ReasonBurned, nil)
		}
		respond(w, 403, errorResponse{Error: msg, Code: code, AttemptsLeft: &left, Burned: burned})
		return
	}
	first := s.claimedAt.IsZero()
	if first {
		lease := req.ClientID
		if !ValidToken(lease) {
			lease = ""
		}
		if lease == "" {
			var err error
			lease, err = randomToken(32)
			if err != nil {
				s.mu.Unlock()
				fail(w, 500, "lease generation failed")
				return
			}
		}
		s.lease, s.claimedAt = lease, s.now()
	}
	blob, lease := b64.EncodeToString(s.blob), s.lease
	s.mu.Unlock()
	respond(w, 200, claimResponse{Blob: blob, Lease: lease})
	// Flush buffered headers and ciphertext before any callback can block.
	http.NewResponseController(w).Flush()
	if first {
		s.emit(Event{Kind: EventClaimed, At: s.now(), IP: s.clientIP(r)})
	}
}
func (s *server) ack(w http.ResponseWriter, r *http.Request)     { s.finish(w, r, false) }
func (s *server) release(w http.ResponseWriter, r *http.Request) { s.finish(w, r, true) }
func (s *server) finish(w http.ResponseWriter, r *http.Request, release bool) {
	req, ok := s.request(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	if s.expireLocked() {
		reason, err := s.reason, s.err
		s.mu.Unlock()
		s.closeWith(reason, err)
		fail(w, 410, "this share is closed")
		return
	}
	if !proofMatch(req.LinkAuth, s.linkAuthHash) || !proofMatch(req.Claim, s.claimHash) {
		s.mu.Unlock()
		respond(w, 403, errorResponse{Error: "invalid link key", Code: "invalid_link"})
		return
	}
	if s.claimedAt.IsZero() {
		s.mu.Unlock()
		fail(w, 409, "not claimed yet")
		return
	}
	if req.Lease != s.lease {
		s.mu.Unlock()
		respond(w, 410, errorResponse{Error: "another recipient holds the lease", Code: "claimed"})
		return
	}
	closed := !release
	if release {
		s.claimedAt, s.lease = time.Time{}, ""
		if deadlineReached(s.now(), s.expiresAt) {
			s.terminateLocked(ReasonExpired, nil)
			closed = true
		}
	} else {
		s.terminateLocked(ReasonDelivered, nil)
	}
	reason, err := s.reason, s.err
	s.mu.Unlock()
	// The terminal state is committed before the response is visible.
	if release && closed {
		respond(w, http.StatusGone, errorResponse{Error: "this share has expired", Code: "gone"})
	} else {
		w.WriteHeader(http.StatusNoContent)
	}
	if closed {
		s.closeWith(reason, err)
	} else if release {
		s.emit(Event{Kind: EventReleased, At: s.now(), IP: s.clientIP(r)})
	}
}

func respond(w http.ResponseWriter, status int, value any) {
	data, err := json.Marshal(value)
	if err != nil {
		http.Error(w, "could not encode response", http.StatusInternalServerError)
		return
	}
	data = append(data, '\n')
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	// A flushed claim is complete even while its event callback is running.
	w.Header().Set("Content-Length", fmt.Sprint(len(data)))
	w.WriteHeader(status)
	w.Write(data)
}

func fail(w http.ResponseWriter, status int, message string) {
	respond(w, status, errorResponse{Error: message, Code: map[int]string{400: "invalid_request", 410: "gone"}[status]})
}

// limiter is one client IP's token bucket; the claim attempt cap bounds
// online password guessing independently.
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

// takeIP maintains a bounded set of independent buckets. Holds s.mu.
func (s *server) takeIP(ip string) bool {
	if s.limiters == nil {
		s.limiters = make(map[string]*limiter)
	}
	l := s.limiters[ip]
	if l == nil {
		if len(s.limiters) >= 1024 {
			var oldest string
			var at time.Time
			for k, v := range s.limiters {
				if oldest == "" || v.last.Before(at) {
					oldest, at = k, v.last
				}
			}
			delete(s.limiters, oldest)
		}
		l = &limiter{}
		s.limiters[ip] = l
	}
	return l.take(s.now())
}
