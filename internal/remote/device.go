package remote

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/crypto"
	"github.com/brianineza/mac-secrets/internal/public"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
)

// Device request signing. Every /d/api call except enroll carries:
//
//	X-MS-Device:    device id
//	X-MS-Time:      unix seconds (±2 minutes of the Mac's clock)
//	X-MS-Nonce:     16+ random bytes, base64url; never reused
//	X-MS-Signature: base64 ASN.1 ECDSA P-256/SHA-256 over SigningString
const (
	HeaderDevice    = "X-MS-Device"
	HeaderTime      = "X-MS-Time"
	HeaderNonce     = "X-MS-Nonce"
	HeaderSignature = "X-MS-Signature"
	clockSkew       = 2 * time.Minute
)

// SigningString binds a request to the server origin, method, path, time,
// nonce and body.
func SigningString(origin, method, requestURI, unix, nonce string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return fmt.Appendf(nil, "mac-secrets:device-request:v1\n%s\n%s\n%s\n%s\n%s\n%s", origin, method, requestURI, unix, nonce, hex.EncodeToString(sum[:]))
}

// RevealInfo is the envelope info for values sent to a device.
func RevealInfo(deviceID int64, project, env, nonce string) []byte {
	return fmt.Appendf(nil, "mac-secrets:device-read:v1|%d|%s/%s|%s", deviceID, project, env, nonce)
}

func (s *Service) registerDevices() {
	s.srv.HandleFunc("POST /d/api/enroll", s.deviceEnroll)
	s.srv.HandleFunc("POST /d/api/envs", s.signed(s.deviceEnvs))
	s.srv.HandleFunc("POST /d/api/secrets", s.signed(s.deviceSecrets))
	s.srv.HandleFunc("POST /d/api/reveal", s.signed(s.deviceReveal))
}

type EnrollRequest struct {
	Token         string `json:"token"`
	SigningKey    []byte `json:"signing_key"`    // uncompressed P-256 point
	EncryptionKey []byte `json:"encryption_key"` // uncompressed P-256 point
}

type EnrollResponse struct {
	DeviceID  int64     `json:"device_id"`
	Name      string    `json:"name"`
	Scopes    []string  `json:"scopes"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *Service) deviceEnroll(w http.ResponseWriter, r *http.Request) {
	ip := s.srv.ClientIP(r)
	if !public.CheckJSON(w, r) {
		return
	}
	if !s.deviceLimit.Allow("enroll|"+ip) || s.failLimit.Exceeded(ip) {
		public.Fail(w, 429, "too many attempts; wait a few minutes")
		return
	}
	var body EnrollRequest
	if err := public.Decode(w, r, bodyLimit, &body); err != nil {
		writeErr(w, err)
		return
	}
	if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), body.SigningKey); err != nil {
		public.Fail(w, 400, "signing_key must be an uncompressed P-256 point")
		return
	}
	if _, err := crypto.ParseP256PublicKey(body.EncryptionKey); err != nil {
		public.Fail(w, 400, "encryption_key must be an uncompressed P-256 point")
		return
	}
	a, err := s.remoteAuth()
	if err != nil {
		writeErr(w, err)
		return
	}
	s.vaultMu.Lock()
	d, err := s.v.Store.AddDevice(a, vault.TokenHash(body.Token), body.SigningKey, body.EncryptionKey)
	s.vaultMu.Unlock()
	if err != nil {
		s.failLimit.Allow(ip)
		writeErr(w, err)
		return
	}
	resp := EnrollResponse{DeviceID: d.ID, Name: d.Name, ExpiresAt: d.ExpiresAt, Scopes: []string{}}
	for _, sc := range d.Scopes {
		resp.Scopes = append(resp.Scopes, sc.Path())
	}
	public.JSON(w, 200, resp)
}

type deviceCtx struct {
	store.Device
	nonce string
	body  []byte
}

// signed verifies the device signature, time window, nonce and device row.
func (s *Service) signed(h func(http.ResponseWriter, *http.Request, deviceCtx) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := s.srv.ClientIP(r)
		if !public.CheckJSON(w, r) {
			return
		}
		if !s.deviceLimit.Allow(ip) || s.failLimit.Exceeded(ip) {
			public.Fail(w, 429, "too many requests")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, bodyLimit))
		if err != nil {
			public.Fail(w, 413, "request too large")
			return
		}
		d, nonce, err := s.verifyDevice(r, body)
		if err != nil {
			s.failLimit.Allow(ip)
			public.Fail(w, 401, err.Error())
			return
		}
		if err := h(w, r, deviceCtx{d, nonce, body}); err != nil {
			writeErr(w, err)
		}
	}
}

func (s *Service) verifyDevice(r *http.Request, body []byte) (store.Device, string, error) {
	bad := errors.New("invalid device signature")
	id, err := strconv.ParseInt(r.Header.Get(HeaderDevice), 10, 64)
	if err != nil {
		return store.Device{}, "", bad
	}
	unix := r.Header.Get(HeaderTime)
	sec, err := strconv.ParseInt(unix, 10, 64)
	if err != nil {
		return store.Device{}, "", bad
	}
	if d := s.now().Sub(time.Unix(sec, 0)); d > clockSkew || d < -clockSkew {
		return store.Device{}, "", errors.New("device clock differs from the Mac by more than 2 minutes")
	}
	nonce := r.Header.Get(HeaderNonce)
	if raw, err := base64.RawURLEncoding.DecodeString(nonce); err != nil || len(raw) < 16 || len(raw) > 64 {
		return store.Device{}, "", bad
	}
	sig, err := base64.StdEncoding.DecodeString(r.Header.Get(HeaderSignature))
	if err != nil {
		return store.Device{}, "", bad
	}
	a, err := s.remoteAuth()
	if err != nil {
		return store.Device{}, "", err
	}
	d, err := s.v.Store.GetDevice(a, id)
	if err != nil {
		return store.Device{}, "", errors.New("unknown, revoked or expired device")
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), d.PublicKey)
	if err != nil {
		return store.Device{}, "", bad
	}
	digest := sha256.Sum256(SigningString(s.srv.Origin(), r.Method, r.URL.RequestURI(), unix, nonce, body))
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		return store.Device{}, "", bad
	}
	// Spend the nonce only after the signature verified.
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for n, exp := range s.nonces {
		if now.After(exp) {
			delete(s.nonces, n)
		}
	}
	key := strconv.FormatInt(id, 10) + "|" + nonce
	if _, seen := s.nonces[key]; seen {
		return store.Device{}, "", errors.New("replayed request")
	}
	s.nonces[key] = now.Add(2*clockSkew + time.Minute)
	return d, nonce, nil
}

type deviceEnv struct {
	envJSON
	Remote bool   `json:"remote"`
	Status string `json:"status"` // ready | locked | always | disabled | missing
}

func (s *Service) deviceEnvs(w http.ResponseWriter, r *http.Request, d deviceCtx) error {
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	s.v.Store.TouchDevice(d.ID)
	out := []deviceEnv{}
	for _, ref := range d.Scopes {
		de := deviceEnv{envJSON: envJSON{Project: ref.Project, Name: ref.Name}, Status: "missing"}
		e, err := s.v.Store.GetEnv(ref.Project, ref.Name)
		if err == nil && ref.Matches(e) {
			j, err := s.envJSON(e)
			if err != nil {
				return err
			}
			de.envJSON = j
			de.Remote, _ = s.v.RemoteEnabled(e)
			switch {
			case !de.Remote:
				de.Status = "disabled"
			case e.UnlockTTLSeconds == 0:
				de.Status = "always"
			case j.UnlockedUntil == nil:
				de.Status = "locked"
			default:
				de.Status = "ready"
			}
		}
		out = append(out, de)
	}
	return writeJSON(w, out)
}

type deviceTarget struct {
	Project string   `json:"project"`
	Env     string   `json:"env"`
	Names   []string `json:"names,omitempty"`
}

// deviceEnv resolves a target the device may read: in its scopes, the same
// environment it was granted, and currently remote-enabled.
func (s *Service) deviceEnv(d deviceCtx, t deviceTarget) (store.Env, error) {
	for _, ref := range d.Scopes {
		if ref.Project != t.Project || ref.Name != t.Env {
			continue
		}
		e, err := s.v.Store.GetEnv(t.Project, t.Env)
		if err != nil || !ref.Matches(e) {
			return e, fail(404, t.Project+"/"+t.Env+" no longer exists")
		}
		ok, err := s.v.RemoteEnabled(e)
		if err != nil {
			return e, err
		}
		if !ok {
			return e, fail(403, e.Path()+" does not allow remote access (on the Mac: mac-secrets -p "+e.Path()+" env remote on)")
		}
		return e, nil
	}
	return store.Env{}, fail(403, "this device may not read "+t.Project+"/"+t.Env)
}

func decodeTarget(body []byte) (deviceTarget, error) {
	var t deviceTarget
	dec := json.NewDecoder(bytesReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return t, fail(400, "invalid request body")
	}
	return t, nil
}

func (s *Service) deviceSecrets(w http.ResponseWriter, r *http.Request, d deviceCtx) error {
	t, err := decodeTarget(d.body)
	if err != nil {
		return err
	}
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	e, err := s.deviceEnv(d, t)
	if err != nil {
		return err
	}
	s.v.Store.TouchDevice(d.ID)
	list, err := s.listSecrets(e)
	if err != nil {
		return err
	}
	return writeJSON(w, list)
}

func (s *Service) deviceReveal(w http.ResponseWriter, r *http.Request, d deviceCtx) error {
	t, err := decodeTarget(d.body)
	if err != nil {
		return err
	}
	if len(t.Names) > 500 {
		return fail(400, "at most 500 secrets per request")
	}
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	e, err := s.deviceEnv(d, t)
	if err != nil {
		return err
	}
	if e.UnlockTTLSeconds == 0 {
		return fail(403, e.Path()+" asks for approval on every read, which a device cannot give; use a timed policy (mac-secrets -p "+e.Path()+" env policy --unlock timed)")
	}
	names := append([]string(nil), t.Names...)
	sort.Strings(names)
	purpose := fmt.Sprintf("device-read (%s #%d, %s)", d.Name, d.ID, s.srv.ClientIP(r))
	values, err := s.v.WithAuth(auth.Refuse{Err: errLocked}).Reveal(e, names, purpose)
	if errors.Is(err, errLocked) {
		return fail(423, e.Path()+" is locked; unlock it on the Mac (mac-secrets unlock) or at "+s.srv.Origin()+"/r with a passkey")
	}
	if err != nil {
		return err
	}
	s.v.Store.TouchDevice(d.ID)
	plain, err := json.Marshal(values) // map[string][]byte: values as base64
	if err != nil {
		return err
	}
	enc, err := crypto.ParseP256PublicKey(d.EncKey)
	if err != nil {
		return err
	}
	env, err := crypto.SealTo(enc, plain, RevealInfo(d.ID, e.Project, e.Name, d.nonce), nil)
	clear(plain)
	if err != nil {
		return err
	}
	return writeJSON(w, map[string]any{"envelope": env})
}

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }
