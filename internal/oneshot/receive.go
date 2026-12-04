package oneshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var ErrPasswordRequired = errors.New("this share needs a password")
var ErrGone = errors.New("this share is no longer available: it was already opened, it expired, or it was revoked")

// MaxClaimBodyBytes allows a 4 MiB bundle through both JSON base64 layers:
// secret values in the encrypted payload and ciphertext in the claim response.
const MaxClaimBodyBytes = 8 << 20

const maxRemoteDisplayBytes = 512

// remoteDisplay bounds untrusted diagnostic text and removes terminal controls,
// including C0/C1, escape sequences' introducers, and Unicode format controls.
func remoteDisplay(s string) string {
	var b strings.Builder
	for _, r := range s {
		if !unicode.IsPrint(r) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > maxRemoteDisplayBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// ClaimError is a protocol or local decryption failure. Use errors.Is for its cause.
type ClaimError struct {
	Code         string
	AttemptsLeft int
	Burned       bool
	Message      string
	cause        error
}

func (e *ClaimError) Error() string { return e.Message }
func (e *ClaimError) Unwrap() error { return e.cause }

// Receiver fetches and decrypts shares. Custom clients supply their own transport policy.
type Receiver struct {
	Client        *http.Client
	AllowLoopback bool // explicitly enable local shares, including HTTP
}
type Info struct {
	Password     bool
	ExpiresAt    time.Time
	AttemptsLeft int
}

func (r Receiver) client() *http.Client {
	var c http.Client
	if r.Client != nil {
		c = *r.Client
	} else {
		c.Timeout = 30 * time.Second
		tr := http.DefaultTransport.(*http.Transport).Clone()
		// Direct dialing lets us validate destination IPs even if proxy variables are set.
		tr.Proxy = nil
		tr.DialContext = r.dialContext
		c.Transport = tr
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}
func (r Receiver) parse(link string) (string, string, string, error) {
	base, id, key, err := parseLink(link)
	if err != nil {
		return "", "", "", err
	}
	u, _ := url.Parse(base)
	host := strings.ToLower(u.Hostname())
	ip := net.ParseIP(host)
	loop := host == "localhost" || (ip != nil && ip.IsLoopback())
	if loop && !r.AllowLoopback {
		return "", "", "", badLinkError("loopback shares are disabled")
	}
	if u.Scheme != "https" && !(loop && r.AllowLoopback) {
		return "", "", "", badLinkError("share links require HTTPS")
	}
	if ip != nil && !allowedIP(ip, r.AllowLoopback) {
		return "", "", "", badLinkError("share host is not a public address")
	}
	return base, id, key, nil
}

// Special-use destinations are never share origins, even when an IANA entry
// permits global routing (for example translation, benchmarking or anycast).
var blockedPrefixes = func() []netip.Prefix {
	var prefixes []netip.Prefix
	for _, cidr := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
		"192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"192.175.48.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
		"224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
		"2001::/23", "2001:db8::/32", "2002::/16", "2620:4f:8000::/48", "3fff::/20",
		"fc00::/7", "fe80::/10", "ff00::/8",
	} {
		prefixes = append(prefixes, netip.MustParsePrefix(cidr))
	}
	return prefixes
}()

func allowedIP(ip net.IP, allowLoopback bool) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	a = a.Unmap()
	if a.IsLoopback() {
		return allowLoopback
	}
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLinkLocalUnicast() {
		return false
	}
	// Only the currently allocated IPv6 global-unicast space is public.
	if a.Is6() && !netip.MustParsePrefix("2000::/3").Contains(a) {
		return false
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(a) {
			return false
		}
	}
	return true
}
func (r Receiver) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("share host has no addresses")
	}
	// Check every result first, so a mixed public/private DNS answer fails closed.
	for _, ip := range ips {
		if !allowedIP(ip.IP, r.AllowLoopback) {
			return nil, errors.New("share host resolved to a blocked address")
		}
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	for _, ip := range ips {
		var conn net.Conn
		conn, err = d.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
		if err == nil {
			return conn, nil
		}
	}
	return nil, err
}
func goneStatus(status int) bool {
	switch status {
	case 404, 410, 421, 502, 503, 530:
		return true
	}
	return false
}

var errResponseTooLarge = errors.New("share response exceeds size limit")

func readBounded(body io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errResponseTooLarge
	}
	return data, nil
}
func (r Receiver) Inspect(ctx context.Context, link string) (Info, error) {
	base, id, _, err := r.parse(link)
	if err != nil {
		return Info{}, err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", base+"/"+id+"/meta", nil)
	if err != nil {
		return Info{}, err
	}
	resp, err := r.client().Do(req)
	if err != nil {
		return Info{}, fmt.Errorf("reach the share: %w", err)
	}
	defer resp.Body.Close()
	data, err := readBounded(resp.Body, 64<<10)
	if err != nil {
		return Info{}, err
	}
	if goneStatus(resp.StatusCode) {
		return Info{}, ErrGone
	}
	if resp.StatusCode != 200 {
		return Info{}, fmt.Errorf("the share answered %s", remoteDisplay(resp.Status))
	}
	var m metaResponse
	if err := json.Unmarshal(data, &m); err != nil {
		return Info{}, fmt.Errorf("unexpected answer from the share: %w", err)
	}
	return Info{Password: m.Password, ExpiresAt: m.ExpiresAt, AttemptsLeft: max(m.AttemptsLeft, 0)}, nil
}

// Claimed holds decrypted data and the recipient lease. Ack only after saving successfully.
type Claimed struct {
	Payload  Payload
	receiver Receiver
	endpoint string
	request  claimRequest
}

func (c *Claimed) finish(ctx context.Context, action string) error {
	body, _ := json.Marshal(c.request)
	status, e, err := c.receiver.post(ctx, c.endpoint+"/"+action, body, nil)
	if err != nil {
		return err
	}
	if status == 204 {
		return nil
	}
	return protocolError(status, e)
}
func (c *Claimed) Ack(ctx context.Context) error     { return c.finish(ctx, "ack") }
func (c *Claimed) Release(ctx context.Context) error { return c.finish(ctx, "release") }

// Claim derives password keys once, decrypts, and leaves acknowledgement to the caller.
func (r Receiver) Claim(ctx context.Context, link, password string) (*Claimed, error) {
	base, id, key, err := r.parse(link)
	if err != nil {
		return nil, err
	}
	info, err := r.Inspect(ctx, link)
	if err != nil {
		return nil, err
	}
	if info.Password && NormalizePassword(password) == "" {
		return nil, ErrPasswordRequired
	}
	if !info.Password {
		password = ""
	}
	keys, err := DeriveKeys(id, key, password)
	if err != nil {
		return nil, err
	}
	defer clear(keys.Encryption)
	defer clear(keys.Claim)
	defer clear(keys.LinkAuth)
	clientID, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	req := claimRequest{LinkAuth: b64.EncodeToString(keys.LinkAuth), Claim: b64.EncodeToString(keys.Claim), ClientID: clientID}
	body, _ := json.Marshal(req)
	var out claimResponse
	endpoint := base + "/" + id
	status, e, err := r.post(ctx, endpoint+"/claim", body, &out)
	if err != nil && (status == 0 || status == 200) && !errors.Is(err, errResponseTooLarge) && ctx.Err() == nil {
		// An accepted claim may have lost or truncated its response. Reuse the
		// exact proof and client ID so the sender returns the existing lease.
		// A client's per-request timeout may wrap DeadlineExceeded even when
		// the caller's context is still live and the retry can recover.
		status, e, err = r.post(ctx, endpoint+"/claim", body, &out)
	}
	if err != nil {
		return nil, err
	}
	if status != 200 {
		return nil, protocolError(status, e)
	}
	if !ValidToken(out.Lease) {
		return nil, errors.New("share returned an invalid lease")
	}
	req.Lease = out.Lease
	c := &Claimed{receiver: r, endpoint: endpoint, request: req}
	blob, err := b64.Strict().DecodeString(out.Blob)
	if err == nil {
		c.Payload, err = openWith(id, keys.Encryption, blob)
	}
	if err != nil {
		releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		c.Release(releaseCtx)
		return nil, &ClaimError{Code: "decrypt_failed", Message: "unable to decrypt share data", cause: err}
	}
	return c, nil
}
func (r Receiver) Receive(ctx context.Context, link, password string) (Payload, error) {
	c, err := r.Claim(ctx, link, password)
	if err != nil {
		return Payload{}, err
	}
	if err := c.Ack(ctx); err != nil {
		c.Payload.Clear()
		return Payload{}, err
	}
	return c.Payload, nil
}
func protocolError(status int, e errorResponse) error {
	cause := errors.New("share request failed")
	if status == 403 {
		cause = ErrWrongKey
	}
	if goneStatus(status) {
		cause = ErrGone
	}
	msg := remoteDisplay(e.Error)
	if msg == "" {
		msg = fmt.Sprintf("the share answered %d", status)
	}
	left := 0
	if e.AttemptsLeft != nil {
		left = max(*e.AttemptsLeft, 0)
	}
	code := remoteDisplay(e.Code)
	if code == "" && goneStatus(status) {
		code = "gone"
	}
	return &ClaimError{Code: code, AttemptsLeft: left, Burned: e.Burned, Message: msg, cause: cause}
}
func (r Receiver) post(ctx context.Context, target string, body []byte, dst any) (int, errorResponse, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", target, bytes.NewReader(body))
	if err != nil {
		return 0, errorResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client().Do(req)
	if err != nil {
		return 0, errorResponse{}, fmt.Errorf("reach the share: %w", err)
	}
	defer resp.Body.Close()
	limit := int64(64 << 10)
	if resp.StatusCode == 200 && dst != nil {
		limit = MaxClaimBodyBytes
	}
	data, err := readBounded(resp.Body, limit)
	if err != nil {
		return resp.StatusCode, errorResponse{}, err
	}
	var e errorResponse
	if resp.StatusCode == 200 && dst != nil {
		if err := json.Unmarshal(data, dst); err != nil {
			return resp.StatusCode, e, fmt.Errorf("unexpected answer from the share: %w", err)
		}
	} else if resp.StatusCode >= 400 {
		json.Unmarshal(data, &e)
	}
	return resp.StatusCode, e, nil
}
