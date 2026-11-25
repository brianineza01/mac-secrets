package vault

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/brianineza/mac-secrets/internal/crypto"
	"github.com/brianineza/mac-secrets/internal/store"
)

const (
	DefaultShareTTL = 24 * time.Hour
	MaxShareTTL     = 7 * 24 * time.Hour
	MaxShareUses    = 10
	maxLabelRunes   = 60
)

var (
	// ErrWrongSharePassword means the proof did not verify: a wrong
	// password, or a link that was cut short.
	ErrWrongSharePassword = errors.New("wrong password")
	// ErrShareBurned means this wrong password was the last allowed one.
	ErrShareBurned = errors.New("too many wrong passwords; this link no longer works, ask for a new one")
	// ErrShareInput wraps a malformed recipient request.
	ErrShareInput = errors.New("invalid request")
)

// ShareOptions describes a new share link.
type ShareOptions struct {
	Names    []string // secrets to share; empty with WholeEnv
	WholeEnv bool     // every secret in the environment when approved
	Label    string   // who it is for, shown to the owner
	TTL      time.Duration
	MaxUses  int
	Origin   string // public origin the link lives on (mac-secrets serve --public-url)
}

// ShareLink is what the owner sends: the URL (with the link secret in its
// fragment) and, separately, the password. Neither is stored.
type ShareLink struct {
	Share    store.Share
	URL      string
	Password string
}

// SharePayload is the plaintext inside a delivery envelope.
type SharePayload struct {
	V       int           `json:"v"`
	Project string        `json:"project"`
	Env     string        `json:"env"`
	Label   string        `json:"label,omitempty"`
	Secrets []SharedValue `json:"secrets"`
}

// SharedValue carries one value as UTF-8 text, or base64 for other bytes.
type SharedValue struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Encoding string `json:"encoding"` // "utf8" or "base64"
}

// ShareOrigin validates a public origin the same way mac-secrets serve does:
// https, or http only for localhost and 127.0.0.1.
func ShareOrigin(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSuffix(strings.TrimSpace(raw), "/"))
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" || u.Host == "" {
		return "", errors.New("public URL must be an origin like https://secrets.example.com")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || (u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1")) {
		return "", errors.New("public URL must use https (http only for localhost testing)")
	}
	return u.Scheme + "://" + strings.ToLower(u.Host), nil
}

// CleanLabel keeps labels and requester names printable and short: they are
// shown in the terminal, the admin UI and the Touch ID sheet.
func CleanLabel(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == utf8.RuneError || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > maxLabelRunes {
		s = string([]rune(s)[:maxLabelRunes])
	}
	return s
}

func shareAAD(id string) []byte { return []byte("mac-secrets:share-key:v1|" + id) }

// CreateShare creates a link without prompting: it reveals nothing until a
// request for it is approved with Touch ID.
func (v *Vault) CreateShare(env store.Env, opt ShareOptions) (ShareLink, error) {
	e, err := v.currentEnv(env)
	if err != nil {
		return ShareLink{}, err
	}
	origin, err := ShareOrigin(opt.Origin)
	if err != nil {
		return ShareLink{}, err
	}
	if opt.TTL == 0 {
		opt.TTL = DefaultShareTTL
	}
	if opt.TTL < time.Minute || opt.TTL > MaxShareTTL {
		return ShareLink{}, errors.New("link lifetime must be between 1m and 7 days (168h)")
	}
	if opt.MaxUses == 0 {
		opt.MaxUses = 1
	}
	if opt.MaxUses < 1 || opt.MaxUses > MaxShareUses {
		return ShareLink{}, fmt.Errorf("uses must be between 1 and %d", MaxShareUses)
	}
	var names []string
	for _, n := range opt.Names {
		if !store.ValidName(n) {
			return ShareLink{}, fmt.Errorf("invalid secret name %q: use letters, digits, dots, dashes and underscores", n)
		}
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	if opt.WholeEnv == (len(names) > 0) {
		return ShareLink{}, errors.New("name the secrets to share, or share the whole environment")
	}
	master, err := v.masterKey(false)
	if err != nil {
		return ShareLink{}, err
	}
	keyID, err := v.KeyID()
	if err != nil {
		return ShareLink{}, err
	}
	id, err := crypto.RandomToken(12)
	if err != nil {
		return ShareLink{}, err
	}
	secret, err := crypto.NewShareSecret()
	if err != nil {
		return ShareLink{}, err
	}
	password, err := crypto.NewSharePassword()
	if err != nil {
		return ShareLink{}, err
	}
	key, err := crypto.ShareKey(id, secret, password)
	if err != nil {
		return ShareLink{}, err
	}
	sealed, err := crypto.Seal(master, key, shareAAD(id))
	if err != nil {
		return ShareLink{}, err
	}
	sh := store.Share{ID: id, Names: names, WholeEnv: opt.WholeEnv, Label: CleanLabel(opt.Label), Origin: origin,
		ExpiresAt: v.Store.Now().Add(opt.TTL), MaxUses: opt.MaxUses, KeyID: keyID, KeySealed: sealed}
	if err := v.Store.CreateShare(e, sh); err != nil {
		return ShareLink{}, err
	}
	if sh, err = v.Store.GetShare(id); err != nil {
		return ShareLink{}, err
	}
	return ShareLink{Share: sh, URL: origin + "/s/" + id + "#" + secret, Password: password}, nil
}

func (v *Vault) shareKey(master []byte, sh store.Share) ([]byte, error) {
	id, err := v.KeyID()
	if err != nil {
		return nil, err
	}
	if id != sh.KeyID {
		return nil, errors.New("this link was made with another master key; create a new one")
	}
	return crypto.Open(master, sh.KeySealed, shareAAD(sh.ID))
}

// ShareRequestInput is a recipient's request, as the public listener got it.
type ShareRequestInput struct {
	ShareID   string
	Origin    string // origin the request arrived on
	PublicKey []byte // recipient's P-256 key, uncompressed
	Proof     []byte
	Requester string
	ClientIP  string
	UserAgent string
}

// RequestShare verifies a recipient's proof and queues the request for the
// owner. It never prompts: nobody is at the Mac.
func (v *Vault) RequestShare(in ShareRequestInput) (store.ShareRequest, store.Share, error) {
	sh, err := v.Store.GetShare(in.ShareID)
	if errors.Is(err, store.ErrNotFound) || err == nil && (sh.State(v.Store.Now()) != store.ShareActive || sh.Origin != in.Origin) {
		return store.ShareRequest{}, sh, store.ErrShareInactive
	}
	if err != nil {
		return store.ShareRequest{}, sh, err
	}
	if _, err := crypto.ParseP256PublicKey(in.PublicKey); err != nil {
		return store.ShareRequest{}, sh, fmt.Errorf("%w: %v", ErrShareInput, err)
	}
	requester := CleanLabel(in.Requester)
	if requester == "" {
		return store.ShareRequest{}, sh, fmt.Errorf("%w: enter your name so the owner knows who is asking", ErrShareInput)
	}
	master, err := v.masterKey(false)
	if err != nil {
		return store.ShareRequest{}, sh, err
	}
	key, err := v.shareKey(master, sh)
	if err != nil {
		return store.ShareRequest{}, sh, err
	}
	if !crypto.VerifyShareProof(key, sh.ID, in.PublicKey, in.Proof) {
		burned, err := v.Store.RecordShareFailure(sh.ID, in.ClientIP)
		if err != nil {
			return store.ShareRequest{}, sh, err
		}
		if burned {
			return store.ShareRequest{}, sh, ErrShareBurned
		}
		return store.ShareRequest{}, sh, ErrWrongSharePassword
	}
	id, err := crypto.RandomToken(16)
	if err != nil {
		return store.ShareRequest{}, sh, err
	}
	ua := in.UserAgent
	if len(ua) > 200 {
		ua = ua[:200]
	}
	r, err := v.Store.CreateShareRequest(store.ShareRequest{ID: id, ShareID: sh.ID, Requester: requester, ClientIP: in.ClientIP,
		UserAgent: strings.ToValidUTF8(ua, ""), PublicKey: in.PublicKey, Code: crypto.ShareCode(sh.ID, in.PublicKey)})
	return r, sh, err
}

// ShareSecretNames lists what approving a request would deliver now: the
// named secrets, or every active secret for a whole-environment share.
func (v *Vault) ShareSecretNames(sh store.Share) ([]string, error) {
	if !sh.WholeEnv {
		return sh.Names, nil
	}
	env, err := v.currentEnv(sh.Env)
	if err != nil {
		return nil, err
	}
	secrets, err := v.Store.ListSecrets(env, false)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(secrets))
	for i, s := range secrets {
		names[i] = s.Name
	}
	return names, nil
}

func shareReason(env store.Env, names []string, r store.ShareRequest) string {
	what := fmt.Sprintf("%d secrets", len(names))
	if len(names) == 1 {
		what = fmt.Sprintf("secret %q", names[0])
	}
	return fmt.Sprintf("share %s from %s with %q (code %s)", what, env.Path(), r.Requester, r.Code)
}

// ApproveShareRequest always asks for Touch ID, even while the environment
// is unlocked: a share sends values off this Mac. The values are sealed to
// the recipient's key with the share key as psk; only the envelope is
// stored, and only once the approval and reveal events have committed.
func (v *Vault) ApproveShareRequest(requestID string) (store.ShareRequest, error) {
	r, err := v.Store.GetShareRequest(requestID)
	if err != nil {
		return r, err
	}
	if r.Status != store.RequestPending {
		return r, store.ErrRequestClosed
	}
	sh, err := v.Store.GetShare(r.ShareID)
	if err != nil {
		return r, err
	}
	if sh.State(v.Store.Now()) != store.ShareActive {
		return r, store.ErrShareInactive
	}
	env, err := v.currentEnv(sh.Env)
	if err != nil {
		return r, err
	}
	names, err := v.ShareSecretNames(sh)
	if err != nil {
		return r, err
	}
	secrets := make([]store.Secret, 0, len(names))
	for _, n := range names {
		s, err := v.Store.GetSecret(env, n)
		if errors.Is(err, store.ErrNotFound) {
			return r, fmt.Errorf("secret %q was removed from %s after the link was made; deny this request and create a new link", n, env.Path())
		}
		if err != nil {
			return r, err
		}
		secrets = append(secrets, s)
	}
	if len(secrets) == 0 {
		return r, fmt.Errorf("%s has no secrets to share", env.Path())
	}
	pub, err := crypto.ParseP256PublicKey(r.PublicKey)
	if err != nil {
		return r, err
	}
	if err := v.Auth.Authenticate(shareReason(env, names, r)); err != nil {
		return r, err
	}
	master, err := v.masterKey(false)
	if err != nil {
		return r, err
	}
	key, err := v.shareKey(master, sh)
	if err != nil {
		return r, err
	}
	payload := SharePayload{V: 1, Project: env.Project, Env: env.Name, Label: sh.Label}
	for _, s := range secrets {
		pt, err := crypto.Open(master, s.Ciphertext, aad(env, s.Name))
		if err != nil {
			return r, fmt.Errorf("secret %q in %s: %w", s.Name, env.Path(), err)
		}
		value := SharedValue{Name: s.Name, Value: string(pt), Encoding: "utf8"}
		if !utf8.Valid(pt) {
			value.Value, value.Encoding = base64.StdEncoding.EncodeToString(pt), "base64"
		}
		payload.Secrets = append(payload.Secrets, value)
		clear(pt)
	}
	plaintext, err := json.Marshal(payload)
	if err != nil {
		return r, err
	}
	envelope, err := crypto.SealTo(pub, plaintext, crypto.ShareInfo(sh.ID, r.ID), key)
	clear(plaintext)
	if err != nil {
		return r, err
	}
	sealed, err := json.Marshal(envelope)
	if err != nil {
		return r, err
	}
	if err := v.Store.ApproveShareRequest(r.ID, env, names, sealed); err != nil {
		return r, err
	}
	return v.Store.GetShareRequest(r.ID)
}

// DenyShareRequest needs no authentication: it delivers nothing.
func (v *Vault) DenyShareRequest(requestID string) error { return v.Store.DenyShareRequest(requestID) }

// RevokeShare needs no authentication: it only takes access away.
func (v *Vault) RevokeShare(id string) (store.Share, error) {
	return v.Store.RevokeShare(id, "revoked by owner")
}
