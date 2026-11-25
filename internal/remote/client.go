package remote

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/brianineza/mac-secrets/internal/crypto"
	"github.com/brianineza/mac-secrets/internal/public"
)

// ClientConfig is a device's identity, kept in a 0600 file on the device.
type ClientConfig struct {
	URL           string            `json:"url"`
	DeviceID      int64             `json:"device_id"`
	Name          string            `json:"name"`
	Scopes        []string          `json:"scopes"`
	ExpiresAt     time.Time         `json:"expires_at"`
	SigningKey    []byte            `json:"signing_key"`    // PKCS#8 ECDSA P-256
	EncryptionKey []byte            `json:"encryption_key"` // ECDH P-256 private scalar
	Headers       map[string]string `json:"headers,omitempty"`
}

// DefaultConfigPath is <user config dir>/mac-secrets/remote.json
// (~/.config/mac-secrets/remote.json on Linux).
func DefaultConfigPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "mac-secrets", "remote.json"), nil
}

func LoadConfig(path string) (*ClientConfig, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("this machine is not enrolled (%s missing): run mac-secrets device add on the Mac, then mac-secrets remote enroll here", path)
	}
	if err != nil {
		return nil, err
	}
	if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must not be readable by other users (chmod 600 %s)", path, path)
	}
	var c ClientConfig
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// Save writes the config atomically with mode 0600.
func (c *ClientConfig) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".remote-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

type Client struct {
	Config *ClientConfig
	HTTP   *http.Client
	Now    func() time.Time
	// ExtraHeaders are added to every request after Config.Headers (for
	// example a Cloudflare Access service token from the environment).
	ExtraHeaders map[string]string
}

func NewClient(c *ClientConfig) *Client {
	return &Client{Config: c, HTTP: &http.Client{Timeout: 60 * time.Second}, Now: time.Now}
}

type apiError struct {
	Status int
	Msg    string
}

func (e *apiError) Error() string { return e.Msg }

// StatusOf returns the HTTP status of a server error, or 0.
func StatusOf(err error) int {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.Status
	}
	return 0
}

func (c *Client) do(ctx context.Context, path string, body any, signed bool, out any) (nonce string, err error) {
	origin, _, _, err := public.ParseOrigin(c.Config.URL)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range c.Config.Headers {
		req.Header.Set(k, v)
	}
	for k, v := range c.ExtraHeaders {
		req.Header.Set(k, v)
	}
	if signed {
		key, err := x509.ParsePKCS8PrivateKey(c.Config.SigningKey)
		if err != nil {
			return "", fmt.Errorf("signing key: %w", err)
		}
		ek, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return "", errors.New("signing key is not ECDSA")
		}
		nb := make([]byte, 24)
		rand.Read(nb)
		nonce = base64.RawURLEncoding.EncodeToString(nb)
		unix := strconv.FormatInt(c.Now().Unix(), 10)
		digest := sha256.Sum256(SigningString(origin, http.MethodPost, req.URL.RequestURI(), unix, nonce, raw))
		sig, err := ecdsa.SignASN1(rand.Reader, ek, digest[:])
		if err != nil {
			return "", err
		}
		req.Header.Set(HeaderDevice, strconv.FormatInt(c.Config.DeviceID, 10))
		req.Header.Set(HeaderTime, unix)
		req.Header.Set(HeaderNonce, nonce)
		req.Header.Set(HeaderSignature, base64.StdEncoding.EncodeToString(sig))
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &e) != nil || e.Error == "" {
			e.Error = fmt.Sprintf("%s returned %s (is the tunnel up and pointing at mac-secrets serve?)", origin, resp.Status)
		}
		return "", &apiError{Status: resp.StatusCode, Msg: e.Error}
	}
	if err := json.Unmarshal(data, out); err != nil {
		return "", fmt.Errorf("unexpected response from %s: %w", origin, err)
	}
	return nonce, nil
}

// Enroll creates fresh keys, redeems token and returns the new config.
func Enroll(ctx context.Context, url, token string, headers map[string]string) (*ClientConfig, error) {
	origin, _, _, err := public.ParseOrigin(url)
	if err != nil {
		return nil, err
	}
	sign, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	signDER, err := x509.MarshalPKCS8PrivateKey(sign)
	if err != nil {
		return nil, err
	}
	signPub, err := sign.PublicKey.Bytes()
	if err != nil {
		return nil, err
	}
	enc, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	cfg := &ClientConfig{URL: origin, SigningKey: signDER, EncryptionKey: enc.Bytes(), Headers: headers}
	var resp EnrollResponse
	if _, err := NewClient(cfg).do(ctx, "/d/api/enroll", EnrollRequest{Token: token, SigningKey: signPub, EncryptionKey: enc.PublicKey().Bytes()}, false, &resp); err != nil {
		return nil, err
	}
	cfg.DeviceID, cfg.Name, cfg.Scopes, cfg.ExpiresAt = resp.DeviceID, resp.Name, resp.Scopes, resp.ExpiresAt
	return cfg, nil
}

// EnvStatus is one environment the device may read.
type EnvStatus struct {
	Project          string     `json:"project"`
	Name             string     `json:"name"`
	SecretCount      int        `json:"secret_count"`
	UnlockTTLSeconds int        `json:"unlock_ttl_seconds"`
	UnlockedUntil    *time.Time `json:"unlocked_until"`
	Remote           bool       `json:"remote"`
	Status           string     `json:"status"`
}

func (c *Client) Envs(ctx context.Context) ([]EnvStatus, error) {
	var out []EnvStatus
	_, err := c.do(ctx, "/d/api/envs", struct{}{}, true, &out)
	return out, err
}

type SecretInfo struct {
	Name      string    `json:"name"`
	Hint      string    `json:"hint"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (c *Client) Secrets(ctx context.Context, project, env string) ([]SecretInfo, error) {
	var out []SecretInfo
	_, err := c.do(ctx, "/d/api/secrets", deviceTarget{Project: project, Env: env}, true, &out)
	return out, err
}

// Reveal returns values (all secrets when names is empty), decrypted locally.
func (c *Client) Reveal(ctx context.Context, project, env string, names []string) (map[string][]byte, error) {
	var resp struct {
		Envelope crypto.Envelope `json:"envelope"`
	}
	nonce, err := c.do(ctx, "/d/api/reveal", deviceTarget{Project: project, Env: env, Names: names}, true, &resp)
	if err != nil {
		return nil, err
	}
	priv, err := ecdh.P256().NewPrivateKey(c.Config.EncryptionKey)
	if err != nil {
		return nil, fmt.Errorf("encryption key: %w", err)
	}
	plain, err := crypto.OpenEnvelope(priv, resp.Envelope, RevealInfo(c.Config.DeviceID, project, env, nonce), nil)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	var values map[string][]byte
	if err := json.Unmarshal(plain, &values); err != nil {
		return nil, err
	}
	return values, nil
}
