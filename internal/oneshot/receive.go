package oneshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// ErrPasswordRequired means the share needs a password that wasn't given.
var ErrPasswordRequired = errors.New("this share needs a password")

// ErrGone means the share was already claimed, expired or was revoked.
var ErrGone = errors.New("this share is no longer available: it was already opened, it expired, or it was revoked")

// Receiver fetches and decrypts shares. The decrypting code runs here, not in
// a page served through the tunnel, so the tunnel can't read the value.
type Receiver struct {
	Client *http.Client // a client with a 30s timeout when nil
}

// Info is what a share's status endpoint says before claiming.
type Info struct {
	Password     bool
	ExpiresAt    time.Time
	AttemptsLeft int
}

func (r Receiver) client() *http.Client {
	if r.Client != nil {
		return r.Client
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// Inspect reads the share's status without claiming it.
func (r Receiver) Inspect(ctx context.Context, link string) (Info, error) {
	base, id, _, err := parseLink(link)
	if err != nil {
		return Info{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/"+id+"/meta", nil)
	if err != nil {
		return Info{}, err
	}
	resp, err := r.client().Do(req)
	if err != nil {
		return Info{}, fmt.Errorf("reach the share: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusGone, http.StatusNotFound, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusMisdirectedRequest:
		return Info{}, ErrGone
	default:
		return Info{}, fmt.Errorf("the share answered %s", resp.Status)
	}
	var m metaResponse
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		return Info{}, fmt.Errorf("unexpected answer from the share: %w", err)
	}
	return Info{Password: m.Password, ExpiresAt: m.ExpiresAt, AttemptsLeft: m.AttemptsLeft}, nil
}

// Receive claims and decrypts the share. It returns ErrPasswordRequired
// without using an attempt when the share has a password and none is given.
func (r Receiver) Receive(ctx context.Context, link, password string) (Payload, error) {
	base, id, fragment, err := parseLink(link)
	if err != nil {
		return Payload{}, err
	}
	info, err := r.Inspect(ctx, link)
	if err != nil {
		return Payload{}, err
	}
	if info.Password && password == "" {
		return Payload{}, ErrPasswordRequired
	}
	if !info.Password {
		password = ""
	}
	claim, err := Claim(id, fragment, password)
	if err != nil {
		return Payload{}, err
	}
	body, _ := json.Marshal(claimRequest{Claim: b64.EncodeToString(claim)})
	var out claimResponse
	status, errResp, err := r.post(ctx, base+"/"+id+"/claim", body, &out)
	if err != nil {
		return Payload{}, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusForbidden:
		if errResp.AttemptsLeft != nil && *errResp.AttemptsLeft == 0 {
			return Payload{}, fmt.Errorf("%w; that was the last attempt and the share is destroyed", ErrWrongKey)
		}
		if errResp.AttemptsLeft != nil {
			return Payload{}, fmt.Errorf("%w (%d attempts left)", ErrWrongKey, *errResp.AttemptsLeft)
		}
		return Payload{}, ErrWrongKey
	case http.StatusGone:
		return Payload{}, ErrGone
	default:
		return Payload{}, fmt.Errorf("the share answered %d: %s", status, errResp.Error)
	}
	blob, err := b64.DecodeString(out.Blob)
	if err != nil {
		return Payload{}, errors.New("unexpected answer from the share")
	}
	p, err := Open(id, fragment, password, blob)
	if err != nil {
		return Payload{}, err
	}
	// Tell the server to shut down now; it would anyway after a grace period.
	r.post(ctx, base+"/"+id+"/ack", body, nil)
	return p, nil
}

func (r Receiver) post(ctx context.Context, url string, body []byte, dst any) (int, errorResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, errorResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client().Do(req)
	if err != nil {
		return 0, errorResponse{}, fmt.Errorf("reach the share: %w", err)
	}
	defer resp.Body.Close()
	var e errorResponse
	if resp.StatusCode == http.StatusOK && dst != nil {
		if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
			return 0, e, fmt.Errorf("unexpected answer from the share: %w", err)
		}
	} else if resp.StatusCode >= 400 {
		json.NewDecoder(resp.Body).Decode(&e)
	}
	return resp.StatusCode, e, nil
}
