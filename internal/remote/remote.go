// Package remote serves owner access through the public listener:
//
//   - /r/  the browser: sign in with a passkey, list remote-enabled
//     environments, reveal values (a fresh passkey assertion stands in for
//     Touch ID), unlock and lock.
//   - /d/  devices (a VPS running `mac-secrets remote`): requests signed with
//     an enrolled key; values come back sealed to the device's key.
//
// Passkeys and devices are added only with links created on the Mac after
// Touch ID. Nothing here ever opens a Touch ID sheet.
package remote

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/public"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
)

const (
	ceremonyTTL     = 5 * time.Minute
	SessionIdle     = 30 * time.Minute
	SessionLifetime = 12 * time.Hour
	bodyLimit       = 64 << 10
	cookieBase      = "ms-remote"
)

var (
	errNeedPasskey = errors.New("passkey required")
	errLocked      = errors.New("environment is locked")
)

type ceremony struct {
	kind      string // enroll | login | step-up
	data      webauthn.SessionData
	tokenHash []byte // enroll
	action    string // step-up: the exact request it authorizes
	session   string // step-up: the session it belongs to
	expires   time.Time
}

type session struct {
	passkeyID int64
	name      string
	csrf      string
	created   time.Time
	seen      time.Time
}

type Service struct {
	v   *vault.Vault
	srv *public.Server
	wa  *webauthn.WebAuthn
	now func() time.Time

	mu         sync.Mutex
	ceremonies map[string]*ceremony
	sessions   map[string]*session
	nonces     map[string]time.Time

	vaultMu sync.Mutex // one vault operation at a time, like the admin UI

	ceremonyLimit *public.Limiter // option requests per IP
	failLimit     *public.Limiter // failed assertions per IP
	apiLimit      *public.Limiter // signed-in API calls per session
	deviceLimit   *public.Limiter // device calls per IP
}

// Register mounts /r/ and /d/ on srv.
func Register(v *vault.Vault, srv *public.Server, now func() time.Time) (*Service, error) {
	if now == nil {
		now = time.Now
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          srv.Hostname(),
		RPDisplayName: "mac-secrets",
		RPOrigins:     []string{srv.Origin()},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL, TimeoutUVD: ceremonyTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL, TimeoutUVD: ceremonyTTL},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("passkeys: %w", err)
	}
	s := &Service{
		v: v, srv: srv, wa: wa, now: now,
		ceremonies: map[string]*ceremony{}, sessions: map[string]*session{}, nonces: map[string]time.Time{},
		ceremonyLimit: public.NewLimiter(30, time.Minute),
		failLimit:     public.NewLimiter(10, 10*time.Minute),
		apiLimit:      public.NewLimiter(120, time.Minute),
		deviceLimit:   public.NewLimiter(120, time.Minute),
	}
	srv.HandleFunc("GET /r", srv.ServePage)
	srv.HandleFunc("GET /r/{path...}", srv.ServePage)
	srv.HandleFunc("POST /r/api/enroll/options", s.browser(s.enrollOptions))
	srv.HandleFunc("POST /r/api/enroll/finish", s.browser(s.enrollFinish))
	srv.HandleFunc("POST /r/api/login/options", s.browser(s.loginOptions))
	srv.HandleFunc("POST /r/api/login/finish", s.browser(s.loginFinish))
	srv.HandleFunc("GET /r/api/session", s.signedIn(s.sessionInfo))
	srv.HandleFunc("POST /r/api/logout", s.signedIn(s.logout))
	srv.HandleFunc("GET /r/api/envs", s.signedIn(s.envs))
	srv.HandleFunc("GET /r/api/secrets", s.signedIn(s.secrets))
	srv.HandleFunc("POST /r/api/reveal", s.signedIn(s.reveal))
	srv.HandleFunc("POST /r/api/unlock", s.signedIn(s.unlock))
	srv.HandleFunc("POST /r/api/lock", s.signedIn(s.lock))
	s.registerDevices()
	return s, nil
}

// ---- plumbing ----

type httpError struct {
	status int
	msg    string
	extra  map[string]any
}

func (e *httpError) Error() string { return e.msg }

func fail(status int, msg string) error { return &httpError{status: status, msg: msg} }

func writeErr(w http.ResponseWriter, err error) {
	var he *httpError
	switch {
	case errors.As(err, &he):
		body := map[string]any{"error": he.msg}
		for k, v := range he.extra {
			body[k] = v
		}
		public.JSON(w, he.status, body)
	case errors.Is(err, store.ErrNotFound):
		public.Fail(w, 404, err.Error())
	case errors.Is(err, store.ErrInvalid):
		public.Fail(w, 403, "this link or credential is invalid or expired")
	default:
		public.Fail(w, 400, err.Error())
	}
}

func randomID() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// browser wraps unauthenticated browser POSTs: Origin, JSON, per-IP limit.
func (s *Service) browser(h func(http.ResponseWriter, *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.srv.CheckBrowserPost(w, r) {
			return
		}
		ip := s.srv.ClientIP(r)
		if !s.ceremonyLimit.Allow(ip) || s.failLimit.Exceeded(ip) {
			public.Fail(w, 429, "too many attempts; wait a few minutes")
			return
		}
		if err := h(w, r); err != nil {
			writeErr(w, err)
		}
	}
}

func (s *Service) failed(r *http.Request) error {
	if !s.failLimit.Allow(s.srv.ClientIP(r)) {
		return fail(429, "too many failed passkey attempts; wait a few minutes")
	}
	return fail(403, "passkey verification failed")
}

type ctxSession struct {
	token string
	*session
}

// signedIn wraps routes that need a session cookie; POSTs also need the
// exact Origin, JSON and the session's CSRF token.
func (s *Service) signedIn(h func(http.ResponseWriter, *http.Request, ctxSession) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			if !s.srv.CheckBrowserPost(w, r) {
				return
			}
		}
		c, err := r.Cookie(s.srv.CookieName(cookieBase))
		var sess *session
		if err == nil {
			sess = s.lookupSession(c.Value)
		}
		if sess == nil {
			public.Fail(w, 401, "sign in with your passkey")
			return
		}
		if r.Method != http.MethodGet && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(sess.csrf)) != 1 {
			public.Fail(w, 403, "invalid CSRF token")
			return
		}
		if !s.apiLimit.Allow(c.Value) {
			public.Fail(w, 429, "too many requests")
			return
		}
		if err := h(w, r, ctxSession{c.Value, sess}); err != nil {
			writeErr(w, err)
		}
	}
}

func (s *Service) lookupSession(token string) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	sess := s.sessions[token]
	if sess == nil {
		return nil
	}
	if now.Sub(sess.seen) >= SessionIdle || now.Sub(sess.created) >= SessionLifetime {
		delete(s.sessions, token)
		return nil
	}
	// The passkey may have been revoked from the CLI since sign-in.
	a, err := s.v.RemoteAuth()
	if err != nil {
		return nil
	}
	if _, err := s.v.Store.GetPasskey(a, sess.passkeyID); err != nil {
		delete(s.sessions, token)
		return nil
	}
	sess.seen = now
	return sess
}

func (s *Service) putCeremony(c *ceremony) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for id, old := range s.ceremonies {
		if now.After(old.expires) {
			delete(s.ceremonies, id)
		}
	}
	if len(s.ceremonies) > 1000 {
		return ""
	}
	id := randomID()
	c.expires = now.Add(ceremonyTTL)
	s.ceremonies[id] = c
	return id
}

// takeCeremony removes and returns a ceremony: each challenge is answered once.
func (s *Service) takeCeremony(id, kind string) *ceremony {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.ceremonies[id]
	delete(s.ceremonies, id)
	if c == nil || c.kind != kind || s.now().After(c.expires) {
		return nil
	}
	return c
}

// ---- the owner as a WebAuthn user ----

type owner struct {
	id    []byte
	creds []webauthn.Credential
}

func (o owner) WebAuthnID() []byte                         { return o.id }
func (o owner) WebAuthnName() string                       { return "mac-secrets" }
func (o owner) WebAuthnDisplayName() string                { return "mac-secrets owner" }
func (o owner) WebAuthnCredentials() []webauthn.Credential { return o.creds }

// ownerID is a stable user handle per database (per master key).
func ownerID(a store.RemoteAuth) []byte {
	sum := sha256.Sum256([]byte("mac-secrets:webauthn-user:" + a.KeyID))
	return sum[:]
}

// credentialOf rebuilds a library credential, taking the ID and public key
// from the MAC-covered columns rather than the stored JSON.
func credentialOf(p store.Passkey) (webauthn.Credential, error) {
	var c webauthn.Credential
	if err := json.Unmarshal([]byte(p.Credential), &c); err != nil {
		return c, err
	}
	c.ID, c.PublicKey = p.CredentialID, p.PublicKey
	return c, nil
}

func (s *Service) owner(a store.RemoteAuth) (owner, error) {
	o := owner{id: ownerID(a)}
	keys, err := s.v.Store.ListPasskeys(a)
	if err != nil {
		return o, err
	}
	for _, p := range keys {
		if !p.Valid {
			continue
		}
		c, err := credentialOf(p)
		if err != nil {
			return o, err
		}
		o.creds = append(o.creds, c)
	}
	return o, nil
}

func (s *Service) remoteAuth() (store.RemoteAuth, error) {
	a, err := s.v.RemoteAuth()
	if err != nil {
		return a, err
	}
	if a.KeyID == "" {
		return a, fail(503, "this vault has no master key yet")
	}
	return a, nil
}

// ---- enrollment ----

type tokenBody struct {
	Token string `json:"token"`
}

func (s *Service) enrollOptions(w http.ResponseWriter, r *http.Request) error {
	var body tokenBody
	if err := public.Decode(w, r, bodyLimit, &body); err != nil {
		return err
	}
	a, err := s.remoteAuth()
	if err != nil {
		return err
	}
	hash := vault.TokenHash(body.Token)
	en, err := s.v.Store.PeekEnrollment(a, store.EnrollPasskey, hash)
	if err != nil {
		s.failLimit.Allow(s.srv.ClientIP(r))
		return err
	}
	o, err := s.owner(a)
	if err != nil {
		return err
	}
	exclude := make([]protocol.CredentialDescriptor, len(o.creds))
	for i, c := range o.creds {
		exclude[i] = c.Descriptor()
	}
	opts, data, err := s.wa.BeginRegistration(o,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		}),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithExclusions(exclude),
		webauthn.WithExtensions(webauthn.WithExtensionPRFSupport()),
	)
	if err != nil {
		return err
	}
	id := s.putCeremony(&ceremony{kind: "enroll", data: *data, tokenHash: hash})
	if id == "" {
		return fail(503, "too many pending sign-ins; try again shortly")
	}
	return writeJSON(w, map[string]any{"ceremony": id, "name": en.Name, "options": opts})
}

type finishBody struct {
	Ceremony   string          `json:"ceremony"`
	Credential json.RawMessage `json:"credential"`
}

func (s *Service) enrollFinish(w http.ResponseWriter, r *http.Request) error {
	var body finishBody
	if err := public.Decode(w, r, bodyLimit, &body); err != nil {
		return err
	}
	c := s.takeCeremony(body.Ceremony, "enroll")
	if c == nil {
		return fail(400, "this passkey request expired; reload the page")
	}
	a, err := s.remoteAuth()
	if err != nil {
		return err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body.Credential)
	if err != nil {
		return s.failed(r)
	}
	o, err := s.owner(a)
	if err != nil {
		return err
	}
	cred, err := s.wa.CreateCredential(o, c.data, parsed)
	if err != nil || !cred.Flags.UserVerified {
		return s.failed(r)
	}
	raw, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	prf := cred.Extensions.PRFEnabled != nil && *cred.Extensions.PRFEnabled
	s.vaultMu.Lock()
	p, err := s.v.Store.AddPasskey(a, c.tokenHash, store.Passkey{CredentialID: cred.ID, RPID: s.srv.Hostname(), PublicKey: cred.PublicKey, Credential: string(raw), PRF: prf})
	s.vaultMu.Unlock()
	if err != nil {
		return err
	}
	return s.startSession(w, p)
}

// ---- login ----

func (s *Service) loginOptions(w http.ResponseWriter, r *http.Request) error {
	var body struct{}
	if err := public.Decode(w, r, bodyLimit, &body); err != nil {
		return err
	}
	if _, err := s.remoteAuth(); err != nil {
		return err
	}
	opts, data, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return err
	}
	id := s.putCeremony(&ceremony{kind: "login", data: *data})
	if id == "" {
		return fail(503, "too many pending sign-ins; try again shortly")
	}
	return writeJSON(w, map[string]any{"ceremony": id, "options": opts})
}

// verifyAssertion checks a discoverable assertion against the stored
// passkeys and records the new sign count.
func (s *Service) verifyAssertion(r *http.Request, c *ceremony, credential json.RawMessage, login bool) (store.Passkey, error) {
	a, err := s.remoteAuth()
	if err != nil {
		return store.Passkey{}, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(credential)
	if err != nil {
		return store.Passkey{}, s.failed(r)
	}
	var matched store.Passkey
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		p, err := s.v.Store.PasskeyByCredential(a, rawID)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(userHandle, ownerID(a)) {
			return nil, errors.New("unknown user")
		}
		cred, err := credentialOf(p)
		if err != nil {
			return nil, err
		}
		matched = p
		return owner{id: ownerID(a), creds: []webauthn.Credential{cred}}, nil
	}
	cred, err := s.wa.ValidateDiscoverableLogin(handler, c.data, parsed)
	if err != nil || !cred.Flags.UserVerified || cred.Authenticator.CloneWarning {
		return store.Passkey{}, s.failed(r)
	}
	raw, err := json.Marshal(cred)
	if err != nil {
		return store.Passkey{}, err
	}
	if err := s.v.Store.TouchPasskey(matched.ID, string(raw), login); err != nil {
		return store.Passkey{}, err
	}
	return matched, nil
}

func (s *Service) loginFinish(w http.ResponseWriter, r *http.Request) error {
	var body finishBody
	if err := public.Decode(w, r, bodyLimit, &body); err != nil {
		return err
	}
	c := s.takeCeremony(body.Ceremony, "login")
	if c == nil {
		return fail(400, "this sign-in expired; try again")
	}
	s.vaultMu.Lock()
	p, err := s.verifyAssertion(r, c, body.Credential, true)
	s.vaultMu.Unlock()
	if err != nil {
		return err
	}
	return s.startSession(w, p)
}

func (s *Service) startSession(w http.ResponseWriter, p store.Passkey) error {
	token := randomID()
	now := s.now()
	sess := &session{passkeyID: p.ID, name: p.Name, csrf: randomID(), created: now, seen: now}
	s.mu.Lock()
	for t, old := range s.sessions {
		if now.Sub(old.seen) >= SessionIdle || now.Sub(old.created) >= SessionLifetime {
			delete(s.sessions, t)
		}
	}
	s.sessions[token] = sess
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: s.srv.CookieName(cookieBase), Value: token, Path: "/", HttpOnly: true, Secure: s.srv.Secure(), SameSite: http.SameSiteStrictMode, MaxAge: int(SessionLifetime / time.Second)})
	return writeJSON(w, s.describe(sess))
}

func (s *Service) describe(sess *session) map[string]any {
	return map[string]any{"passkey": sess.name, "csrf": sess.csrf, "expires_at": sess.created.Add(SessionLifetime), "idle_seconds": int(SessionIdle / time.Second)}
}

func (s *Service) sessionInfo(w http.ResponseWriter, r *http.Request, sess ctxSession) error {
	return writeJSON(w, s.describe(sess.session))
}

func (s *Service) logout(w http.ResponseWriter, r *http.Request, sess ctxSession) error {
	s.mu.Lock()
	delete(s.sessions, sess.token)
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: s.srv.CookieName(cookieBase), Value: "", Path: "/", HttpOnly: true, Secure: s.srv.Secure(), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	return writeJSON(w, map[string]bool{"ok": true})
}

// ---- environments and secrets ----

type envJSON struct {
	Project          string     `json:"project"`
	Name             string     `json:"name"`
	SecretCount      int        `json:"secret_count"`
	UnlockTTLSeconds int        `json:"unlock_ttl_seconds"`
	UnlockedUntil    *time.Time `json:"unlocked_until"`
}

func (s *Service) envJSON(e store.Env) (envJSON, error) {
	until, err := s.v.UnlockedUntil(e)
	return envJSON{Project: e.Project, Name: e.Name, SecretCount: e.SecretCount, UnlockTTLSeconds: e.UnlockTTLSeconds, UnlockedUntil: until}, err
}

func (s *Service) envs(w http.ResponseWriter, r *http.Request, _ ctxSession) error {
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	envs, err := s.v.RemoteEnvs()
	if err != nil {
		return err
	}
	out := []envJSON{}
	for _, e := range envs {
		j, err := s.envJSON(e)
		if err != nil {
			return err
		}
		out = append(out, j)
	}
	return writeJSON(w, out)
}

// remoteEnv resolves an environment that currently allows remote access.
// Others look exactly like missing ones.
func (s *Service) remoteEnv(project, name string) (store.Env, error) {
	notFound := fail(404, "no remote-enabled environment "+project+"/"+name)
	if !store.ValidName(project) || !store.ValidName(name) {
		return store.Env{}, notFound
	}
	e, err := s.v.Store.GetEnv(project, name)
	if err != nil {
		return e, notFound
	}
	ok, err := s.v.RemoteEnabled(e)
	if err != nil {
		return e, err
	}
	if !ok {
		return e, notFound
	}
	return e, nil
}

type secretJSON struct {
	Name      string    `json:"name"`
	Hint      string    `json:"hint"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (s *Service) listSecrets(e store.Env) ([]secretJSON, error) {
	secrets, err := s.v.Store.ListSecrets(e, false)
	if err != nil {
		return nil, err
	}
	out := []secretJSON{}
	for _, sec := range secrets {
		out = append(out, secretJSON{Name: sec.Name, Hint: sec.Hint, CreatedAt: sec.CreatedAt, UpdatedAt: sec.UpdatedAt})
	}
	return out, nil
}

func (s *Service) secrets(w http.ResponseWriter, r *http.Request, _ ctxSession) error {
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	e, err := s.remoteEnv(r.URL.Query().Get("project"), r.URL.Query().Get("env"))
	if err != nil {
		return err
	}
	list, err := s.listSecrets(e)
	if err != nil {
		return err
	}
	return writeJSON(w, list)
}

// ---- step-up: a fresh passkey assertion bound to one request ----

type stepUp struct {
	Ceremony   string          `json:"ceremony,omitempty"`
	Credential json.RawMessage `json:"credential,omitempty"`
}

// needPasskey answers 401 with assertion options bound to action.
func (s *Service) needPasskey(sess ctxSession, action string) error {
	opts, data, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return err
	}
	id := s.putCeremony(&ceremony{kind: "step-up", data: *data, action: action, session: sess.token})
	if id == "" {
		return fail(503, "too many pending requests; try again shortly")
	}
	return &httpError{status: 401, msg: "confirm with your passkey", extra: map[string]any{"passkey_required": true, "ceremony": id, "options": opts}}
}

// proven verifies a step-up for action; nil Proven means none was sent.
func (s *Service) proven(r *http.Request, sess ctxSession, action string, su stepUp) (*auth.Proven, error) {
	if su.Ceremony == "" {
		return nil, nil
	}
	c := s.takeCeremony(su.Ceremony, "step-up")
	if c == nil || c.session != sess.token || c.action != action {
		return nil, fail(400, "this confirmation expired or was for another request; try again")
	}
	p, err := s.verifyAssertion(r, c, su.Credential, false)
	if err != nil {
		return nil, err
	}
	return &auth.Proven{Method: "passkey " + p.Name}, nil
}

func actionKey(kind string, e store.Env, extra ...string) string {
	fields := append([]string{kind, fmt.Sprint(e.ID), e.Project, e.Name}, extra...)
	b, _ := json.Marshal(fields)
	return string(b)
}

type revealBody struct {
	Project string   `json:"project"`
	Env     string   `json:"env"`
	Names   []string `json:"names"`
	stepUp
}

func (s *Service) reveal(w http.ResponseWriter, r *http.Request, sess ctxSession) error {
	var body revealBody
	if err := public.Decode(w, r, bodyLimit, &body); err != nil {
		return err
	}
	if len(body.Names) == 0 || len(body.Names) > 500 {
		return fail(400, "choose 1 to 500 secrets")
	}
	names := append([]string(nil), body.Names...)
	sort.Strings(names)
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	e, err := s.remoteEnv(body.Project, body.Env)
	if err != nil {
		return err
	}
	action := actionKey("reveal", e, strings.Join(names, ","))
	proof, err := s.proven(r, sess, action, body.stepUp)
	if err != nil {
		return err
	}
	purpose := fmt.Sprintf("remote-show (passkey %s, %s)", sess.name, s.srv.ClientIP(r))
	var a auth.Authenticator = auth.Refuse{Err: errNeedPasskey}
	if proof != nil {
		a = proof
	}
	// Without a proof this succeeds only while the environment is unlocked
	// on a timer, exactly like a CLI read.
	values, err := s.v.WithAuth(a).Reveal(e, names, purpose)
	if errors.Is(err, errNeedPasskey) {
		return s.needPasskey(sess, action)
	}
	if err != nil {
		return err
	}
	out := map[string]string{}
	for k, v := range values {
		out[k] = string(v)
	}
	return writeJSON(w, map[string]any{"values": out})
}

type unlockBody struct {
	Project  string `json:"project"`
	Env      string `json:"env"`
	Duration string `json:"duration"`
	stepUp
}

func (s *Service) unlock(w http.ResponseWriter, r *http.Request, sess ctxSession) error {
	var body unlockBody
	if err := public.Decode(w, r, bodyLimit, &body); err != nil {
		return err
	}
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	e, err := s.remoteEnv(body.Project, body.Env)
	if err != nil {
		return err
	}
	if e.UnlockTTLSeconds == 0 {
		return fail(409, e.Path()+" asks for approval on every read; it cannot be unlocked")
	}
	action := actionKey("unlock", e, body.Duration)
	proof, err := s.proven(r, sess, action, body.stepUp)
	if err != nil {
		return err
	}
	if proof == nil {
		return s.needPasskey(sess, action)
	}
	purpose := fmt.Sprintf("remote passkey %s (%s)", sess.name, s.srv.ClientIP(r))
	if _, err := s.v.WithAuth(proof).UnlockFor(e, body.Duration, purpose); err != nil {
		return err
	}
	e, err = s.v.Store.GetEnv(e.Project, e.Name)
	if err != nil {
		return err
	}
	j, err := s.envJSON(e)
	if err != nil {
		return err
	}
	return writeJSON(w, j)
}

func (s *Service) lock(w http.ResponseWriter, r *http.Request, _ ctxSession) error {
	var body struct {
		Project string `json:"project"`
		Env     string `json:"env"`
	}
	if err := public.Decode(w, r, bodyLimit, &body); err != nil {
		return err
	}
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	e, err := s.remoteEnv(body.Project, body.Env)
	if err != nil {
		return err
	}
	if _, err := s.v.Lock(&e); err != nil {
		return err
	}
	j, err := s.envJSON(e)
	if err != nil {
		return err
	}
	return writeJSON(w, j)
}

func writeJSON(w http.ResponseWriter, v any) error {
	public.JSON(w, 200, v)
	return nil
}
