package awssso

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sso"
	ssotypes "github.com/aws/aws-sdk-go-v2/service/sso/types"
	"github.com/aws/aws-sdk-go-v2/service/ssooidc"
	ssooidctypes "github.com/aws/aws-sdk-go-v2/service/ssooidc/types"
	smithy "github.com/aws/smithy-go"

	"github.com/brianineza/mac-secrets/internal/store"
)

// Storage persists encrypted device-local AWS SSO sessions and STS credentials.
type Storage interface {
	LoadSession(session string) (SessionMeta, SessionTokens, error)
	SaveSession(meta SessionMeta, tokens SessionTokens, clearSTSCache, logLogin bool) error
	LoadSTSCache(session, accountID, roleName string) (STSCredentials, error)
	SaveSTSCache(session, accountID, roleName string, creds STSCredentials) error
}

// Manager coordinates AWS SSO login, locked OAuth token refresh, and STS
// credential caching.
type Manager struct {
	Storage Storage
	Clients ClientFactory
	LockDir string
	Now     func() time.Time
	Sleep   func(ctx context.Context, d time.Duration) error
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) sleep(ctx context.Context, d time.Duration) error {
	if m.Sleep != nil {
		return m.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (m *Manager) oidcClient(region string) OIDCClient {
	if m.Clients.NewOIDC != nil {
		return m.Clients.NewOIDC(region)
	}
	return DefaultClientFactory().NewOIDC(region)
}

func (m *Manager) ssoClient(region string) SSOClient {
	if m.Clients.NewSSO != nil {
		return m.Clients.NewSSO(region)
	}
	return DefaultClientFactory().NewSSO(region)
}

// ValidateStartURL checks that startURL is a well-formed HTTPS URL.
func ValidateStartURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("invalid --start-url %q: must be an https:// URL", raw)
	}
	return raw, nil
}

// Login runs the AWS SSO OIDC Device Authorization flow, invokes onPrompt so
// the caller can open the browser and print the verification URL/code, polls
// CreateToken until authorized, and persists the encrypted session tokens.
func (m *Manager) Login(ctx context.Context, session, startURL, ssoRegion string, onPrompt func(LoginPrompt)) (SessionTokens, error) {
	if !store.ValidName(session) {
		return SessionTokens{}, fmt.Errorf("invalid AWS SSO session name %q: use letters, digits, dots, dashes and underscores", session)
	}
	startURL, err := ValidateStartURL(startURL)
	if err != nil {
		return SessionTokens{}, err
	}
	ssoRegion = strings.TrimSpace(ssoRegion)
	if ssoRegion == "" {
		return SessionTokens{}, errors.New("AWS SSO --region is required")
	}

	oidc := m.oidcClient(ssoRegion)

	reg, err := oidc.RegisterClient(ctx, &ssooidc.RegisterClientInput{
		ClientName: aws.String("mac-secrets-" + session),
		ClientType: aws.String(ClientTypePublic),
		Scopes:     []string{ScopeAccountAccess},
		GrantTypes: []string{GrantTypeDeviceCode, GrantTypeRefreshToken},
		IssuerUrl:  aws.String(startURL),
	})
	if err != nil {
		return SessionTokens{}, fmt.Errorf("register AWS SSO OIDC client: %w", err)
	}
	if aws.ToString(reg.ClientId) == "" || aws.ToString(reg.ClientSecret) == "" {
		return SessionTokens{}, errors.New("AWS SSO RegisterClient returned empty client credentials")
	}

	authOut, err := oidc.StartDeviceAuthorization(ctx, &ssooidc.StartDeviceAuthorizationInput{
		ClientId:     reg.ClientId,
		ClientSecret: reg.ClientSecret,
		StartUrl:     aws.String(startURL),
	})
	if err != nil {
		return SessionTokens{}, fmt.Errorf("start AWS SSO device authorization: %w", err)
	}
	if aws.ToString(authOut.DeviceCode) == "" {
		return SessionTokens{}, errors.New("AWS SSO StartDeviceAuthorization returned an empty device code")
	}

	expiresIn := time.Duration(authOut.ExpiresIn) * time.Second
	if expiresIn <= 0 {
		expiresIn = 10 * time.Minute
	}
	interval := time.Duration(authOut.Interval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}

	if onPrompt != nil {
		onPrompt(LoginPrompt{
			VerificationURI:         aws.ToString(authOut.VerificationUri),
			VerificationURIComplete: aws.ToString(authOut.VerificationUriComplete),
			UserCode:                aws.ToString(authOut.UserCode),
			ExpiresIn:               expiresIn,
		})
	}

	deadline := m.now().Add(expiresIn)
	var tokOut *ssooidc.CreateTokenOutput
	for {
		if !m.now().Before(deadline) {
			return SessionTokens{}, errors.New("AWS SSO device authorization timed out; run login again")
		}
		if err := m.sleep(ctx, interval); err != nil {
			return SessionTokens{}, err
		}
		out, err := oidc.CreateToken(ctx, &ssooidc.CreateTokenInput{
			ClientId:     reg.ClientId,
			ClientSecret: reg.ClientSecret,
			GrantType:    aws.String(GrantTypeDeviceCode),
			DeviceCode:   authOut.DeviceCode,
		})
		if err == nil {
			tokOut = out
			break
		}
		if isAuthPendingError(err) {
			continue
		}
		if isSlowDownError(err) {
			interval += 5 * time.Second
			continue
		}
		if isExpiredTokenError(err) {
			return SessionTokens{}, errors.New("AWS SSO device authorization expired; run login again")
		}
		if isAccessDeniedError(err) {
			return SessionTokens{}, errors.New("AWS SSO login was denied")
		}
		return SessionTokens{}, fmt.Errorf("complete AWS SSO login: %w", err)
	}

	accessToken := aws.ToString(tokOut.AccessToken)
	if accessToken == "" {
		return SessionTokens{}, errors.New("AWS SSO CreateToken returned an empty access token")
	}
	now := m.now().UTC()
	accessExp := now.Add(time.Duration(tokOut.ExpiresIn) * time.Second)
	var clientSecretExp time.Time
	if reg.ClientSecretExpiresAt > 0 {
		clientSecretExp = time.Unix(reg.ClientSecretExpiresAt, 0).UTC()
	}

	tokens := SessionTokens{
		ClientID:              aws.ToString(reg.ClientId),
		ClientSecret:          aws.ToString(reg.ClientSecret),
		ClientSecretExpiresAt: clientSecretExp,
		AccessToken:           accessToken,
		RefreshToken:          aws.ToString(tokOut.RefreshToken),
		AccessExpiresAt:       accessExp,
	}
	meta := SessionMeta{
		SessionName:           session,
		StartURL:              startURL,
		SSORegion:             ssoRegion,
		ClientSecretExpiresAt: clientSecretExp,
		AccessExpiresAt:       accessExp,
	}

	unlock, err := lockSession(m.LockDir, session)
	if err != nil {
		return SessionTokens{}, err
	}
	defer unlock()

	if err := m.Storage.SaveSession(meta, tokens, true, true); err != nil {
		return SessionTokens{}, err
	}
	return tokens, nil
}

// GetCredentials returns valid short-lived AWS STS credentials for binding.
// It checks the encrypted device-local STS cache first (>5m remaining), and on
// a miss acquires a per-session local lock, re-checks the cache, refreshes the
// OAuth access token (<2m remaining) while atomically persisting any rotated
// refresh token, fetches role credentials, and updates the STS cache.
func (m *Manager) GetCredentials(ctx context.Context, binding Binding) (STSCredentials, CredentialSource, error) {
	if cached, err := m.Storage.LoadSTSCache(binding.SessionName, binding.AccountID, binding.RoleName); err == nil {
		if cached.Expiration.Sub(m.now()) > STSRefreshMargin {
			return cached, SourceCacheHit, nil
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return STSCredentials{}, "", err
	}

	unlock, err := lockSession(m.LockDir, binding.SessionName)
	if err != nil {
		return STSCredentials{}, "", err
	}
	defer unlock()

	// Double-check cache after acquiring the lock: another parallel invocation
	// may have just refreshed credentials for this session/account/role.
	if cached, err := m.Storage.LoadSTSCache(binding.SessionName, binding.AccountID, binding.RoleName); err == nil {
		if cached.Expiration.Sub(m.now()) > STSRefreshMargin {
			return cached, SourceCacheHit, nil
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return STSCredentials{}, "", err
	}

	meta, tokens, err := m.Storage.LoadSession(binding.SessionName)
	if errors.Is(err, store.ErrNotFound) {
		return STSCredentials{}, "", &SessionNotFoundError{
			Session:   binding.SessionName,
			StartURL:  binding.StartURL,
			SSORegion: binding.SSORegion,
		}
	}
	if err != nil {
		return STSCredentials{}, "", err
	}

	ssoRegion := meta.SSORegion
	if ssoRegion == "" {
		ssoRegion = binding.SSORegion
	}
	if ssoRegion == "" {
		return STSCredentials{}, "", fmt.Errorf("AWS SSO session %q has no SSO region configured", binding.SessionName)
	}

	refreshToken := func() error {
		now := m.now().UTC()
		if tokens.RefreshToken == "" {
			return &SessionExpiredError{Session: binding.SessionName}
		}
		if !tokens.ClientSecretExpiresAt.IsZero() && !now.Before(tokens.ClientSecretExpiresAt) {
			return &SessionExpiredError{Session: binding.SessionName}
		}
		oidc := m.oidcClient(ssoRegion)
		out, err := oidc.CreateToken(ctx, &ssooidc.CreateTokenInput{
			ClientId:     aws.String(tokens.ClientID),
			ClientSecret: aws.String(tokens.ClientSecret),
			GrantType:    aws.String(GrantTypeRefreshToken),
			RefreshToken: aws.String(tokens.RefreshToken),
		})
		if err != nil {
			if isSessionExpiredOIDCError(err) {
				return &SessionExpiredError{Session: binding.SessionName, Cause: err}
			}
			return fmt.Errorf("refresh AWS SSO session %q: %w", binding.SessionName, err)
		}
		accessToken := aws.ToString(out.AccessToken)
		if accessToken == "" {
			return fmt.Errorf("refresh AWS SSO session %q: CreateToken returned an empty access token", binding.SessionName)
		}
		tokens.AccessToken = accessToken
		if rt := aws.ToString(out.RefreshToken); rt != "" {
			tokens.RefreshToken = rt
		}
		tokens.AccessExpiresAt = m.now().UTC().Add(time.Duration(out.ExpiresIn) * time.Second)
		meta.AccessExpiresAt = tokens.AccessExpiresAt

		// Atomically persist rotated refresh_token + access_token immediately
		// before calling GetRoleCredentials so a transient SSO failure never
		// loses a single-use rotated refresh token.
		return m.Storage.SaveSession(meta, tokens, false, false)
	}

	refreshedAccess := false
	if tokens.AccessExpiresAt.Sub(m.now()) < AccessTokenRefreshMargin {
		if err := refreshToken(); err != nil {
			return STSCredentials{}, "", err
		}
		refreshedAccess = true
	}

	ssoClient := m.ssoClient(ssoRegion)
	roleOut, err := ssoClient.GetRoleCredentials(ctx, &sso.GetRoleCredentialsInput{
		AccessToken: aws.String(tokens.AccessToken),
		AccountId:   aws.String(binding.AccountID),
		RoleName:    aws.String(binding.RoleName),
	})
	if err != nil && isSSOUnauthorizedError(err) && !refreshedAccess {
		// Access token may have been invalidated server-side or due to clock
		// skew; attempt one OAuth refresh and retry GetRoleCredentials once.
		if rerr := refreshToken(); rerr != nil {
			return STSCredentials{}, "", rerr
		}
		refreshedAccess = true
		roleOut, err = ssoClient.GetRoleCredentials(ctx, &sso.GetRoleCredentialsInput{
			AccessToken: aws.String(tokens.AccessToken),
			AccountId:   aws.String(binding.AccountID),
			RoleName:    aws.String(binding.RoleName),
		})
	}
	if err != nil {
		if isSSOUnauthorizedError(err) {
			return STSCredentials{}, "", &SessionExpiredError{Session: binding.SessionName, Cause: err}
		}
		return STSCredentials{}, "", fmt.Errorf("get AWS STS role credentials for %s/%s: %w", binding.AccountID, binding.RoleName, err)
	}
	if roleOut == nil || roleOut.RoleCredentials == nil {
		return STSCredentials{}, "", fmt.Errorf("get AWS STS role credentials for %s/%s: empty response", binding.AccountID, binding.RoleName)
	}

	rc := roleOut.RoleCredentials
	if aws.ToString(rc.AccessKeyId) == "" || aws.ToString(rc.SecretAccessKey) == "" || aws.ToString(rc.SessionToken) == "" {
		return STSCredentials{}, "", fmt.Errorf("get AWS STS role credentials for %s/%s: incomplete credentials", binding.AccountID, binding.RoleName)
	}
	creds := STSCredentials{
		AccessKeyID:     aws.ToString(rc.AccessKeyId),
		SecretAccessKey: aws.ToString(rc.SecretAccessKey),
		SessionToken:    aws.ToString(rc.SessionToken),
		Expiration:      time.UnixMilli(rc.Expiration).UTC(),
	}
	if err := m.Storage.SaveSTSCache(binding.SessionName, binding.AccountID, binding.RoleName, creds); err != nil {
		return STSCredentials{}, "", err
	}
	return creds, SourceRefreshed, nil
}

func isAuthPendingError(err error) bool {
	var target *ssooidctypes.AuthorizationPendingException
	if errors.As(err, &target) {
		return true
	}
	return apiErrorCode(err) == "AuthorizationPendingException"
}

func isSlowDownError(err error) bool {
	var target *ssooidctypes.SlowDownException
	if errors.As(err, &target) {
		return true
	}
	return apiErrorCode(err) == "SlowDownException"
}

func isExpiredTokenError(err error) bool {
	var target *ssooidctypes.ExpiredTokenException
	if errors.As(err, &target) {
		return true
	}
	return apiErrorCode(err) == "ExpiredTokenException"
}

func isAccessDeniedError(err error) bool {
	var target *ssooidctypes.AccessDeniedException
	if errors.As(err, &target) {
		return true
	}
	return apiErrorCode(err) == "AccessDeniedException"
}

func isSessionExpiredOIDCError(err error) bool {
	var (
		invalidGrant       *ssooidctypes.InvalidGrantException
		expiredToken       *ssooidctypes.ExpiredTokenException
		unauthorizedClient *ssooidctypes.UnauthorizedClientException
		invalidClient      *ssooidctypes.InvalidClientException
		accessDenied       *ssooidctypes.AccessDeniedException
	)
	if errors.As(err, &invalidGrant) ||
		errors.As(err, &expiredToken) ||
		errors.As(err, &unauthorizedClient) ||
		errors.As(err, &invalidClient) ||
		errors.As(err, &accessDenied) {
		return true
	}
	switch apiErrorCode(err) {
	case "InvalidGrantException", "ExpiredTokenException", "UnauthorizedClientException", "InvalidClientException", "AccessDeniedException":
		return true
	}
	return false
}

func isSSOUnauthorizedError(err error) bool {
	var target *ssotypes.UnauthorizedException
	if errors.As(err, &target) {
		return true
	}
	return apiErrorCode(err) == "UnauthorizedException"
}

func apiErrorCode(err error) string {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		return apiErr.ErrorCode()
	}
	return ""
}
