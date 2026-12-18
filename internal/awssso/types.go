// Package awssso implements native AWS IAM Identity Center (SSO) device
// authorization, locked OAuth token refresh, and short-lived STS credential
// vending without touching ~/.aws files on disk.
package awssso

import (
	"fmt"
	"time"
)

const (
	GrantTypeDeviceCode   = "urn:ietf:params:oauth:grant-type:device_code"
	GrantTypeRefreshToken = "refresh_token"
	ClientTypePublic      = "public"
	ScopeAccountAccess    = "sso:account:access"

	// STSRefreshMargin is the minimum remaining lifetime required for a cached
	// STS credential to be vended directly without hitting AWS.
	STSRefreshMargin = 5 * time.Minute

	// AccessTokenRefreshMargin is the minimum remaining lifetime required for
	// an SSO OIDC access token before refreshing via refresh_token.
	AccessTokenRefreshMargin = 2 * time.Minute
)

// CredentialSource records whether credentials came from the local encrypted
// STS cache or required a live AWS refresh.
type CredentialSource string

const (
	SourceCacheHit  CredentialSource = "cache_hit"
	SourceRefreshed CredentialSource = "refreshed"
)

// SessionMeta holds non-secret AWS SSO session metadata.
type SessionMeta struct {
	SessionName           string
	StartURL              string
	SSORegion             string
	ClientSecretExpiresAt time.Time
	AccessExpiresAt       time.Time
}

// SessionTokens holds secret OIDC client credentials and OAuth tokens sealed
// inside local_aws_sso_sessions.ciphertext.
type SessionTokens struct {
	ClientID              string    `json:"client_id"`
	ClientSecret          string    `json:"client_secret"`
	ClientSecretExpiresAt time.Time `json:"client_secret_expires_at"`
	AccessToken           string    `json:"access_token"`
	RefreshToken          string    `json:"refresh_token"`
	AccessExpiresAt       time.Time `json:"access_expires_at"`
}

// STSCredentials holds short-lived AWS STS credentials sealed inside
// local_aws_sso_sts_cache.ciphertext.
type STSCredentials struct {
	AccessKeyID     string    `json:"access_key_id"`
	SecretAccessKey string    `json:"secret_access_key"`
	SessionToken    string    `json:"session_token"`
	Expiration      time.Time `json:"expiration"`
}

// Binding describes the AWS SSO session, account, role, and target region
// bound to a mac-secrets environment.
type Binding struct {
	SessionName string
	StartURL    string
	SSORegion   string
	AccountID   string
	RoleName    string
	Region      string
}

// LoginPrompt carries device authorization details displayed to the user.
type LoginPrompt struct {
	VerificationURI         string
	VerificationURIComplete string
	UserCode                string
	ExpiresIn               time.Duration
}

// SessionExpiredError indicates that an AWS SSO session's refresh token or
// registered client has expired or been revoked and requires re-authentication.
type SessionExpiredError struct {
	Session string
	Cause   error
}

func (e *SessionExpiredError) Error() string {
	return fmt.Sprintf("AWS SSO session %q expired. Run: mac-secrets aws-sso login %s", e.Session, e.Session)
}

func (e *SessionExpiredError) Unwrap() error { return e.Cause }

// SessionNotFoundError indicates that no device-local login exists for a bound
// session on this Mac.
type SessionNotFoundError struct {
	Session   string
	StartURL  string
	SSORegion string
}

func (e *SessionNotFoundError) Error() string {
	if e.StartURL != "" && e.SSORegion != "" {
		return fmt.Sprintf("AWS SSO session %q is not logged in on this Mac. Run: mac-secrets aws-sso login %s --start-url %s --region %s",
			e.Session, e.Session, e.StartURL, e.SSORegion)
	}
	return fmt.Sprintf("AWS SSO session %q is not logged in on this Mac. Run: mac-secrets aws-sso login %s --start-url <url> --region <region>",
		e.Session, e.Session)
}
