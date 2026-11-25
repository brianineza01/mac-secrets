// Package sharelink serves share-link recipients on the public listener
// (mac-secrets serve) under /s/. It never prompts: a recipient's request is
// verified and queued, the owner approves it with Touch ID in the CLI or the
// admin UI, and the recipient's page collects the envelope sealed to its key.
//
//	GET  /s/{id}                      the recipient page (link secret in the fragment)
//	POST /s/{id}/requests             {public_key, proof, name} -> request id and code
//	GET  /s/{id}/requests/{rid}?wait  long-poll: status, then the envelope once
package sharelink

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/brianineza/mac-secrets/internal/public"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
)

// Options configures the routes. Zero values select the defaults.
type Options struct {
	// Notify tells the owner a request is waiting (a macOS notification).
	Notify func(title, body string)
	// PollInterval is how often a long poll rechecks the database, which the
	// approving process (CLI or admin UI) writes.
	PollInterval time.Duration
	// MaxWait bounds a long poll; tunnels close idle responses (Cloudflare
	// after 100 s).
	MaxWait time.Duration
	Logf    func(format string, args ...any)
}

type handler struct {
	v        *vault.Vault
	srv      *public.Server
	opt      Options
	mu       sync.Mutex // serializes vault access, like the admin UI
	requests *public.Limiter
	polls    *public.Limiter
}

// Register mounts the /s/ routes on srv.
func Register(v *vault.Vault, srv *public.Server, opt Options) {
	if opt.PollInterval <= 0 {
		opt.PollInterval = time.Second
	}
	if opt.MaxWait <= 0 {
		opt.MaxWait = 25 * time.Second
	}
	if opt.Logf == nil {
		opt.Logf = log.Printf
	}
	h := &handler{v: v, srv: srv, opt: opt, requests: public.NewLimiter(10, time.Minute), polls: public.NewLimiter(120, time.Minute)}
	srv.HandleFunc("GET /s/{id}", srv.ServePage)
	srv.HandleFunc("POST /s/{id}/requests", h.create)
	srv.HandleFunc("GET /s/{id}/requests/{rid}", h.poll)
}

type createRequest struct {
	PublicKey []byte `json:"public_key"` // base64, uncompressed P-256
	Proof     []byte `json:"proof"`      // base64 HMAC-SHA256
	Name      string `json:"name"`
}

type createResponse struct {
	RequestID string    `json:"request_id"`
	Code      string    `json:"code"`
	ExpiresAt time.Time `json:"expires_at"`
	Project   string    `json:"project"`
	Env       string    `json:"env"`
	Label     string    `json:"label"`
	Names     []string  `json:"names"` // null for a whole-environment share
}

func (h *handler) create(w http.ResponseWriter, r *http.Request) {
	if !h.srv.CheckBrowserPost(w, r) {
		return
	}
	ip := h.srv.ClientIP(r)
	if !h.requests.Allow(ip) {
		public.Fail(w, http.StatusTooManyRequests, "too many attempts; wait a minute and try again")
		return
	}
	var body createRequest
	if err := public.Decode(w, r, 4<<10, &body); err != nil {
		public.Fail(w, 400, err.Error())
		return
	}
	h.mu.Lock()
	req, sh, err := h.v.RequestShare(vault.ShareRequestInput{ShareID: r.PathValue("id"), Origin: h.srv.Origin(),
		PublicKey: body.PublicKey, Proof: body.Proof, Requester: body.Name, ClientIP: ip, UserAgent: r.UserAgent()})
	h.mu.Unlock()
	if err != nil {
		h.fail(w, err)
		return
	}
	if h.opt.Notify != nil {
		go h.opt.Notify("Share request from "+req.Requester, "Code "+req.Code+" · "+describe(sh)+". Approve with: mac-secrets share approve "+req.ID[:8])
	}
	public.JSON(w, http.StatusCreated, createResponse{RequestID: req.ID, Code: req.Code, ExpiresAt: req.ExpiresAt,
		Project: sh.Env.Project, Env: sh.Env.Name, Label: sh.Label, Names: sh.Names})
}

func describe(sh store.Share) string {
	if sh.WholeEnv {
		return "all of " + sh.Env.Path()
	}
	if len(sh.Names) == 1 {
		return sh.Names[0] + " from " + sh.Env.Path()
	}
	return strconv.Itoa(len(sh.Names)) + " secrets from " + sh.Env.Path()
}

type pollResponse struct {
	Status   string          `json:"status"`
	Envelope json.RawMessage `json:"envelope,omitempty"`
	Names    []string        `json:"names,omitempty"`
}

func (h *handler) poll(w http.ResponseWriter, r *http.Request) {
	if !h.polls.Allow(h.srv.ClientIP(r)) {
		public.Fail(w, http.StatusTooManyRequests, "too many requests; slow down")
		return
	}
	wait := time.Duration(0)
	if raw := r.URL.Query().Get("wait"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			public.Fail(w, 400, "wait must be a number of seconds")
			return
		}
		wait = min(time.Duration(n)*time.Second, h.opt.MaxWait)
	}
	deadline := time.Now().Add(wait)
	for {
		h.mu.Lock()
		req, err := h.v.Store.CollectShareDelivery(r.PathValue("id"), r.PathValue("rid"))
		h.mu.Unlock()
		if errors.Is(err, store.ErrNotFound) {
			public.Fail(w, http.StatusNotFound, "this request does not exist")
			return
		}
		if err != nil {
			h.fail(w, err)
			return
		}
		if req.Status != store.RequestPending || !time.Now().Before(deadline) {
			public.JSON(w, 200, pollResponse{Status: req.Status, Envelope: req.Envelope, Names: req.Names})
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(h.opt.PollInterval):
		}
	}
}

func (h *handler) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrShareInactive):
		public.Fail(w, http.StatusNotFound, "This link is not valid, has expired or was already used.")
	case errors.Is(err, vault.ErrShareBurned):
		public.Fail(w, http.StatusGone, "Too many wrong passwords. This link no longer works; ask for a new one.")
	case errors.Is(err, vault.ErrWrongSharePassword):
		public.Fail(w, http.StatusForbidden, "Wrong password.")
	case errors.Is(err, store.ErrShareBusy):
		public.Fail(w, http.StatusTooManyRequests, "Too many requests are already waiting on this link. Try again later.")
	case errors.Is(err, vault.ErrShareInput):
		public.Fail(w, 400, err.Error())
	default:
		// Don't hand internals (paths, Keychain errors) to the internet.
		h.opt.Logf("share: %v", err)
		public.Fail(w, http.StatusInternalServerError, "Something went wrong on the owner's side. Try again later.")
	}
}
