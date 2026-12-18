package awssso

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sso"
	ssotypes "github.com/aws/aws-sdk-go-v2/service/sso/types"
	"github.com/aws/aws-sdk-go-v2/service/ssooidc"
	ssooidctypes "github.com/aws/aws-sdk-go-v2/service/ssooidc/types"

	"github.com/brianineza/mac-secrets/internal/store"
)

type memStorage struct {
	mu       sync.Mutex
	sessions map[string]struct {
		meta   SessionMeta
		tokens SessionTokens
	}
	sts map[string]STSCredentials
}

func newMemStorage() *memStorage {
	return &memStorage{
		sessions: make(map[string]struct {
			meta   SessionMeta
			tokens SessionTokens
		}),
		sts: make(map[string]STSCredentials),
	}
}

func stsKey(session, account, role string) string {
	return session + "|" + account + "|" + role
}

func (s *memStorage) LoadSession(session string) (SessionMeta, SessionTokens, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.sessions[session]
	if !ok {
		return SessionMeta{}, SessionTokens{}, store.ErrNotFound
	}
	return v.meta, v.tokens, nil
}

func (s *memStorage) SaveSession(meta SessionMeta, tokens SessionTokens, clearSTSCache, _ bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[meta.SessionName] = struct {
		meta   SessionMeta
		tokens SessionTokens
	}{meta: meta, tokens: tokens}
	if clearSTSCache {
		prefix := meta.SessionName + "|"
		for k := range s.sts {
			if strings.HasPrefix(k, prefix) {
				delete(s.sts, k)
			}
		}
	}
	return nil
}

func (s *memStorage) LoadSTSCache(session, accountID, roleName string) (STSCredentials, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.sts[stsKey(session, accountID, roleName)]
	if !ok {
		return STSCredentials{}, store.ErrNotFound
	}
	return v, nil
}

func (s *memStorage) SaveSTSCache(session, accountID, roleName string, creds STSCredentials) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sts[stsKey(session, accountID, roleName)] = creds
	return nil
}

type mockOIDC struct {
	mu               sync.Mutex
	registerFn       func(context.Context, *ssooidc.RegisterClientInput) (*ssooidc.RegisterClientOutput, error)
	startDeviceFn    func(context.Context, *ssooidc.StartDeviceAuthorizationInput) (*ssooidc.StartDeviceAuthorizationOutput, error)
	createTokenFn    func(context.Context, *ssooidc.CreateTokenInput) (*ssooidc.CreateTokenOutput, error)
	registerCalls    int
	startDeviceCalls int
	createTokenCalls int
	seenRefreshToks  []string
}

func (m *mockOIDC) RegisterClient(ctx context.Context, params *ssooidc.RegisterClientInput, _ ...func(*ssooidc.Options)) (*ssooidc.RegisterClientOutput, error) {
	m.mu.Lock()
	m.registerCalls++
	fn := m.registerFn
	m.mu.Unlock()
	return fn(ctx, params)
}

func (m *mockOIDC) StartDeviceAuthorization(ctx context.Context, params *ssooidc.StartDeviceAuthorizationInput, _ ...func(*ssooidc.Options)) (*ssooidc.StartDeviceAuthorizationOutput, error) {
	m.mu.Lock()
	m.startDeviceCalls++
	fn := m.startDeviceFn
	m.mu.Unlock()
	return fn(ctx, params)
}

func (m *mockOIDC) CreateToken(ctx context.Context, params *ssooidc.CreateTokenInput, _ ...func(*ssooidc.Options)) (*ssooidc.CreateTokenOutput, error) {
	m.mu.Lock()
	m.createTokenCalls++
	if params.RefreshToken != nil {
		m.seenRefreshToks = append(m.seenRefreshToks, *params.RefreshToken)
	}
	fn := m.createTokenFn
	m.mu.Unlock()
	return fn(ctx, params)
}

type mockSSO struct {
	mu          sync.Mutex
	getRoleFn   func(context.Context, *sso.GetRoleCredentialsInput) (*sso.GetRoleCredentialsOutput, error)
	getRoleHits int
}

func (m *mockSSO) GetRoleCredentials(ctx context.Context, params *sso.GetRoleCredentialsInput, _ ...func(*sso.Options)) (*sso.GetRoleCredentialsOutput, error) {
	m.mu.Lock()
	m.getRoleHits++
	fn := m.getRoleFn
	m.mu.Unlock()
	return fn(ctx, params)
}

func TestDeviceLoginFlowWithPollingAndSlowDown(t *testing.T) {
	baseTime := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	now := baseTime
	var sleeps []time.Duration

	st := newMemStorage()
	var regIn *ssooidc.RegisterClientInput
	pollAttempt := 0
	oidc := &mockOIDC{
		registerFn: func(_ context.Context, in *ssooidc.RegisterClientInput) (*ssooidc.RegisterClientOutput, error) {
			regIn = in
			return &ssooidc.RegisterClientOutput{
				ClientId:              aws.String("cid-1"),
				ClientSecret:          aws.String("csec-1"),
				ClientSecretExpiresAt: baseTime.Add(90 * 24 * time.Hour).Unix(),
			}, nil
		},
		startDeviceFn: func(_ context.Context, in *ssooidc.StartDeviceAuthorizationInput) (*ssooidc.StartDeviceAuthorizationOutput, error) {
			if aws.ToString(in.ClientId) != "cid-1" || aws.ToString(in.ClientSecret) != "csec-1" {
				t.Fatalf("unexpected client creds: %+v", in)
			}
			return &ssooidc.StartDeviceAuthorizationOutput{
				DeviceCode:              aws.String("dev-code-1"),
				UserCode:                aws.String("ABCD-EFGH"),
				VerificationUri:         aws.String("https://device.sso.us-east-1.amazonaws.com/"),
				VerificationUriComplete: aws.String("https://device.sso.us-east-1.amazonaws.com/?user_code=ABCD-EFGH"),
				ExpiresIn:               600,
				Interval:                2,
			}, nil
		},
		createTokenFn: func(_ context.Context, in *ssooidc.CreateTokenInput) (*ssooidc.CreateTokenOutput, error) {
			pollAttempt++
			if aws.ToString(in.GrantType) != GrantTypeDeviceCode || aws.ToString(in.DeviceCode) != "dev-code-1" {
				t.Fatalf("unexpected CreateToken input: %+v", in)
			}
			switch pollAttempt {
			case 1:
				return nil, &ssooidctypes.AuthorizationPendingException{Message: aws.String("pending")}
			case 2:
				return nil, &ssooidctypes.SlowDownException{Message: aws.String("slow down")}
			default:
				return &ssooidc.CreateTokenOutput{
					AccessToken:  aws.String("access-1"),
					RefreshToken: aws.String("refresh-1"),
					ExpiresIn:    3600,
				}, nil
			}
		},
	}

	mgr := &Manager{
		Storage: st,
		Clients: ClientFactory{NewOIDC: func(string) OIDCClient { return oidc }},
		LockDir: t.TempDir(),
		Now:     func() time.Time { return now },
		Sleep: func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			now = now.Add(d)
			return nil
		},
	}

	var prompted LoginPrompt
	tokens, err := mgr.Login(context.Background(), "work", "https://d-1234567890.awsapps.com/start", "us-east-1", func(p LoginPrompt) {
		prompted = p
	})
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}

	if aws.ToString(regIn.ClientType) != "public" {
		t.Fatalf("clientType = %q, want public", aws.ToString(regIn.ClientType))
	}
	if len(regIn.Scopes) != 1 || regIn.Scopes[0] != "sso:account:access" {
		t.Fatalf("scopes = %v", regIn.Scopes)
	}
	if len(regIn.GrantTypes) != 2 || regIn.GrantTypes[0] != GrantTypeDeviceCode || regIn.GrantTypes[1] != GrantTypeRefreshToken {
		t.Fatalf("grantTypes = %v", regIn.GrantTypes)
	}
	if prompted.UserCode != "ABCD-EFGH" || !strings.Contains(prompted.VerificationURIComplete, "ABCD-EFGH") {
		t.Fatalf("unexpected prompt: %+v", prompted)
	}
	// Poll 1 slept 2s -> pending; Poll 2 slept 2s -> slow_down (+5s); Poll 3 slept 7s -> token.
	wantSleeps := []time.Duration{2 * time.Second, 2 * time.Second, 7 * time.Second}
	if len(sleeps) != len(wantSleeps) {
		t.Fatalf("sleeps = %v, want %v", sleeps, wantSleeps)
	}
	for i := range wantSleeps {
		if sleeps[i] != wantSleeps[i] {
			t.Fatalf("sleep[%d] = %v, want %v", i, sleeps[i], wantSleeps[i])
		}
	}

	if tokens.AccessToken != "access-1" || tokens.RefreshToken != "refresh-1" || tokens.ClientID != "cid-1" || tokens.ClientSecret != "csec-1" {
		t.Fatalf("unexpected tokens: %+v", tokens)
	}

	meta, saved, err := st.LoadSession("work")
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if meta.StartURL != "https://d-1234567890.awsapps.com/start" || meta.SSORegion != "us-east-1" {
		t.Fatalf("unexpected meta: %+v", meta)
	}
	if saved.RefreshToken != "refresh-1" || saved.AccessToken != "access-1" {
		t.Fatalf("unexpected saved tokens: %+v", saved)
	}
}

func TestSTSCacheHitAvoidsAWS(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	st := newMemStorage()
	want := STSCredentials{
		AccessKeyID:     "ASIAEXAMPLEKEY",
		SecretAccessKey: "secret-key",
		SessionToken:    "session-tok",
		Expiration:      now.Add(10 * time.Minute), // > 5m margin
	}
	_ = st.SaveSTSCache("work", "123456789012", "Admin", want)

	oidc := &mockOIDC{
		createTokenFn: func(context.Context, *ssooidc.CreateTokenInput) (*ssooidc.CreateTokenOutput, error) {
			t.Fatal("CreateToken should not be called on cache hit")
			return nil, nil
		},
	}
	ssoMock := &mockSSO{
		getRoleFn: func(context.Context, *sso.GetRoleCredentialsInput) (*sso.GetRoleCredentialsOutput, error) {
			t.Fatal("GetRoleCredentials should not be called on cache hit")
			return nil, nil
		},
	}

	mgr := &Manager{
		Storage: st,
		Clients: ClientFactory{
			NewOIDC: func(string) OIDCClient { return oidc },
			NewSSO:  func(string) SSOClient { return ssoMock },
		},
		LockDir: t.TempDir(),
		Now:     func() time.Time { return now },
	}

	got, src, err := mgr.GetCredentials(context.Background(), Binding{
		SessionName: "work",
		AccountID:   "123456789012",
		RoleName:    "Admin",
		Region:      "us-east-1",
	})
	if err != nil {
		t.Fatalf("GetCredentials: %v", err)
	}
	if src != SourceCacheHit {
		t.Fatalf("source = %q, want %q", src, SourceCacheHit)
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestConcurrentLockedRefreshOnlyRefreshesOnce(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	st := newMemStorage()
	_ = st.SaveSession(SessionMeta{
		SessionName:           "work",
		StartURL:              "https://d-1234567890.awsapps.com/start",
		SSORegion:             "us-east-1",
		ClientSecretExpiresAt: now.Add(30 * 24 * time.Hour),
		AccessExpiresAt:       now.Add(1 * time.Minute), // < 2m -> triggers refresh
	}, SessionTokens{
		ClientID:              "cid-1",
		ClientSecret:          "csec-1",
		ClientSecretExpiresAt: now.Add(30 * 24 * time.Hour),
		AccessToken:           "expired-access",
		RefreshToken:          "rt-1",
		AccessExpiresAt:       now.Add(1 * time.Minute),
	}, false, false)

	// Simulate a single-use rotating refresh token server: second use of rt-1 fails!
	var activeRefreshMu sync.Mutex
	activeRefresh := "rt-1"
	var refreshCount atomic.Int32
	var getRoleCount atomic.Int32

	oidc := &mockOIDC{
		createTokenFn: func(_ context.Context, in *ssooidc.CreateTokenInput) (*ssooidc.CreateTokenOutput, error) {
			if aws.ToString(in.GrantType) != GrantTypeRefreshToken {
				return nil, fmt.Errorf("unexpected grant %q", aws.ToString(in.GrantType))
			}
			// Small delay so competing goroutines pile up on the session lock.
			time.Sleep(25 * time.Millisecond)

			activeRefreshMu.Lock()
			defer activeRefreshMu.Unlock()
			if aws.ToString(in.RefreshToken) != activeRefresh {
				return nil, &ssooidctypes.InvalidGrantException{Message: aws.String("refresh token already spent")}
			}
			n := refreshCount.Add(1)
			activeRefresh = fmt.Sprintf("rt-%d", n+1)
			return &ssooidc.CreateTokenOutput{
				AccessToken:  aws.String(fmt.Sprintf("access-%d", n+1)),
				RefreshToken: aws.String(activeRefresh),
				ExpiresIn:    3600,
			}, nil
		},
	}

	ssoMock := &mockSSO{
		getRoleFn: func(_ context.Context, in *sso.GetRoleCredentialsInput) (*sso.GetRoleCredentialsOutput, error) {
			if aws.ToString(in.AccessToken) != "access-2" {
				return nil, &ssotypes.UnauthorizedException{Message: aws.String("stale access token")}
			}
			time.Sleep(15 * time.Millisecond)
			getRoleCount.Add(1)
			return &sso.GetRoleCredentialsOutput{
				RoleCredentials: &ssotypes.RoleCredentials{
					AccessKeyId:     aws.String("ASIAFRESH123"),
					SecretAccessKey: aws.String("fresh-secret"),
					SessionToken:    aws.String("fresh-session"),
					Expiration:      now.Add(time.Hour).UnixMilli(),
				},
			}, nil
		},
	}

	mgr := &Manager{
		Storage: st,
		Clients: ClientFactory{
			NewOIDC: func(string) OIDCClient { return oidc },
			NewSSO:  func(string) SSOClient { return ssoMock },
		},
		LockDir: t.TempDir(),
		Now:     func() time.Time { return now },
	}

	const N = 16
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make([]error, N)
	sources := make([]CredentialSource, N)
	creds := make([]STSCredentials, N)

	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			creds[idx], sources[idx], errs[idx] = mgr.GetCredentials(context.Background(), Binding{
				SessionName: "work",
				AccountID:   "123456789012",
				RoleName:    "Admin",
				Region:      "us-east-1",
			})
		}(i)
	}
	close(start)
	wg.Wait()

	refreshedSources := 0
	cacheHits := 0
	for i := 0; i < N; i++ {
		if errs[i] != nil {
			t.Fatalf("caller %d failed: %v", i, errs[i])
		}
		if creds[i].AccessKeyID != "ASIAFRESH123" {
			t.Fatalf("caller %d got unexpected key %q", i, creds[i].AccessKeyID)
		}
		switch sources[i] {
		case SourceRefreshed:
			refreshedSources++
		case SourceCacheHit:
			cacheHits++
		default:
			t.Fatalf("caller %d unexpected source %q", i, sources[i])
		}
	}

	if got := refreshCount.Load(); got != 1 {
		t.Fatalf("CreateToken refresh calls = %d, want 1", got)
	}
	if got := getRoleCount.Load(); got != 1 {
		t.Fatalf("GetRoleCredentials calls = %d, want 1", got)
	}
	if refreshedSources != 1 || cacheHits != N-1 {
		t.Fatalf("sources: refreshed=%d cache_hit=%d, want 1 and %d", refreshedSources, cacheHits, N-1)
	}

	// Verify rotated refresh token was persisted.
	_, saved, err := st.LoadSession("work")
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if saved.RefreshToken != "rt-2" || saved.AccessToken != "access-2" {
		t.Fatalf("saved tokens = %+v, want access-2 / rt-2", saved)
	}
}

func TestRotatedRefreshTokenPersistenceAcrossRefreshes(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	st := newMemStorage()
	_ = st.SaveSession(SessionMeta{
		SessionName:           "work",
		StartURL:              "https://d-1234567890.awsapps.com/start",
		SSORegion:             "us-east-1",
		ClientSecretExpiresAt: now.Add(30 * 24 * time.Hour),
		AccessExpiresAt:       now.Add(-time.Minute),
	}, SessionTokens{
		ClientID:              "cid-1",
		ClientSecret:          "csec-1",
		ClientSecretExpiresAt: now.Add(30 * 24 * time.Hour),
		AccessToken:           "access-0",
		RefreshToken:          "rt-0",
		AccessExpiresAt:       now.Add(-time.Minute),
	}, false, false)

	step := 0
	oidc := &mockOIDC{
		createTokenFn: func(_ context.Context, in *ssooidc.CreateTokenInput) (*ssooidc.CreateTokenOutput, error) {
			wantRT := fmt.Sprintf("rt-%d", step)
			if aws.ToString(in.RefreshToken) != wantRT {
				return nil, fmt.Errorf("got refresh token %q, want %q", aws.ToString(in.RefreshToken), wantRT)
			}
			step++
			return &ssooidc.CreateTokenOutput{
				AccessToken:  aws.String(fmt.Sprintf("access-%d", step)),
				RefreshToken: aws.String(fmt.Sprintf("rt-%d", step)),
				ExpiresIn:    1800, // 30m
			}, nil
		},
	}
	ssoMock := &mockSSO{
		getRoleFn: func(_ context.Context, in *sso.GetRoleCredentialsInput) (*sso.GetRoleCredentialsOutput, error) {
			return &sso.GetRoleCredentialsOutput{
				RoleCredentials: &ssotypes.RoleCredentials{
					AccessKeyId:     aws.String("ASIA-" + aws.ToString(in.AccessToken)),
					SecretAccessKey: aws.String("sec"),
					SessionToken:    aws.String("tok"),
					Expiration:      now.Add(20 * time.Minute).UnixMilli(),
				},
			}, nil
		},
	}

	mgr := &Manager{
		Storage: st,
		Clients: ClientFactory{
			NewOIDC: func(string) OIDCClient { return oidc },
			NewSSO:  func(string) SSOClient { return ssoMock },
		},
		LockDir: t.TempDir(),
		Now:     func() time.Time { return now },
	}
	binding := Binding{SessionName: "work", AccountID: "123456789012", RoleName: "Admin", Region: "us-east-1"}

	// Refresh 1: rt-0 -> rt-1
	c1, src1, err := mgr.GetCredentials(context.Background(), binding)
	if err != nil || src1 != SourceRefreshed || c1.AccessKeyID != "ASIA-access-1" {
		t.Fatalf("first refresh: creds=%+v src=%q err=%v", c1, src1, err)
	}

	// Advance clock past both STS cache (20m) and access token (30m).
	now = now.Add(35 * time.Minute)

	// Refresh 2: must send rt-1 and persist rt-2!
	c2, src2, err := mgr.GetCredentials(context.Background(), binding)
	if err != nil || src2 != SourceRefreshed || c2.AccessKeyID != "ASIA-access-2" {
		t.Fatalf("second refresh: creds=%+v src=%q err=%v", c2, src2, err)
	}

	_, saved, err := st.LoadSession("work")
	if err != nil {
		t.Fatal(err)
	}
	if saved.RefreshToken != "rt-2" || saved.AccessToken != "access-2" {
		t.Fatalf("saved = %+v, want rt-2 / access-2", saved)
	}
}

func TestExpiredRefreshTokenReturnsActionableError(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name      string
		tokens    SessionTokens
		createErr error
	}{
		{
			name: "invalid_grant",
			tokens: SessionTokens{
				ClientID:              "cid",
				ClientSecret:          "csec",
				ClientSecretExpiresAt: now.Add(24 * time.Hour),
				AccessToken:           "old",
				RefreshToken:          "revoked-rt",
				AccessExpiresAt:       now.Add(-time.Minute),
			},
			createErr: &ssooidctypes.InvalidGrantException{Message: aws.String("Invalid grant provided")},
		},
		{
			name: "expired_token",
			tokens: SessionTokens{
				ClientID:              "cid",
				ClientSecret:          "csec",
				ClientSecretExpiresAt: now.Add(24 * time.Hour),
				AccessToken:           "old",
				RefreshToken:          "expired-rt",
				AccessExpiresAt:       now.Add(-time.Minute),
			},
			createErr: &ssooidctypes.ExpiredTokenException{Message: aws.String("Token expired")},
		},
		{
			name: "client_secret_expired",
			tokens: SessionTokens{
				ClientID:              "cid",
				ClientSecret:          "csec",
				ClientSecretExpiresAt: now.Add(-time.Hour),
				AccessToken:           "old",
				RefreshToken:          "rt",
				AccessExpiresAt:       now.Add(-time.Minute),
			},
		},
		{
			name: "missing_refresh_token",
			tokens: SessionTokens{
				ClientID:              "cid",
				ClientSecret:          "csec",
				ClientSecretExpiresAt: now.Add(24 * time.Hour),
				AccessToken:           "old",
				RefreshToken:          "",
				AccessExpiresAt:       now.Add(-time.Minute),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := newMemStorage()
			_ = st.SaveSession(SessionMeta{
				SessionName:           "work",
				StartURL:              "https://d-1234567890.awsapps.com/start",
				SSORegion:             "us-east-1",
				ClientSecretExpiresAt: tc.tokens.ClientSecretExpiresAt,
				AccessExpiresAt:       tc.tokens.AccessExpiresAt,
			}, tc.tokens, false, false)

			oidc := &mockOIDC{
				createTokenFn: func(context.Context, *ssooidc.CreateTokenInput) (*ssooidc.CreateTokenOutput, error) {
					return nil, tc.createErr
				},
			}
			mgr := &Manager{
				Storage: st,
				Clients: ClientFactory{NewOIDC: func(string) OIDCClient { return oidc }},
				LockDir: t.TempDir(),
				Now:     func() time.Time { return now },
			}
			_, _, err := mgr.GetCredentials(context.Background(), Binding{
				SessionName: "work",
				AccountID:   "123456789012",
				RoleName:    "Admin",
				Region:      "us-east-1",
			})
			var expErr *SessionExpiredError
			if !errors.As(err, &expErr) {
				t.Fatalf("err = %v (%T), want *SessionExpiredError", err, err)
			}
			want := `AWS SSO session "work" expired. Run: mac-secrets aws-sso login work`
			if err.Error() != want {
				t.Fatalf("err.Error() = %q, want %q", err.Error(), want)
			}
		})
	}
}

func TestUnauthorizedGetRoleRetriesOnceWithRefresh(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	st := newMemStorage()
	_ = st.SaveSession(SessionMeta{
		SessionName:           "work",
		StartURL:              "https://d-1234567890.awsapps.com/start",
		SSORegion:             "us-east-1",
		ClientSecretExpiresAt: now.Add(24 * time.Hour),
		AccessExpiresAt:       now.Add(30 * time.Minute), // looks valid locally, but revoked server-side
	}, SessionTokens{
		ClientID:              "cid",
		ClientSecret:          "csec",
		ClientSecretExpiresAt: now.Add(24 * time.Hour),
		AccessToken:           "revoked-access",
		RefreshToken:          "rt-1",
		AccessExpiresAt:       now.Add(30 * time.Minute),
	}, false, false)

	oidc := &mockOIDC{
		createTokenFn: func(_ context.Context, in *ssooidc.CreateTokenInput) (*ssooidc.CreateTokenOutput, error) {
			return &ssooidc.CreateTokenOutput{
				AccessToken:  aws.String("fresh-access"),
				RefreshToken: aws.String("rt-2"),
				ExpiresIn:    3600,
			}, nil
		},
	}
	ssoMock := &mockSSO{
		getRoleFn: func(_ context.Context, in *sso.GetRoleCredentialsInput) (*sso.GetRoleCredentialsOutput, error) {
			if aws.ToString(in.AccessToken) == "revoked-access" {
				return nil, &ssotypes.UnauthorizedException{Message: aws.String("Session token not found or invalid")}
			}
			return &sso.GetRoleCredentialsOutput{
				RoleCredentials: &ssotypes.RoleCredentials{
					AccessKeyId:     aws.String("ASIARETRIED"),
					SecretAccessKey: aws.String("sec"),
					SessionToken:    aws.String("tok"),
					Expiration:      now.Add(time.Hour).UnixMilli(),
				},
			}, nil
		},
	}

	mgr := &Manager{
		Storage: st,
		Clients: ClientFactory{
			NewOIDC: func(string) OIDCClient { return oidc },
			NewSSO:  func(string) SSOClient { return ssoMock },
		},
		LockDir: t.TempDir(),
		Now:     func() time.Time { return now },
	}
	creds, src, err := mgr.GetCredentials(context.Background(), Binding{
		SessionName: "work",
		AccountID:   "123456789012",
		RoleName:    "Admin",
		Region:      "us-east-1",
	})
	if err != nil {
		t.Fatalf("GetCredentials: %v", err)
	}
	if src != SourceRefreshed || creds.AccessKeyID != "ASIARETRIED" {
		t.Fatalf("got creds=%+v src=%q", creds, src)
	}
	if oidc.createTokenCalls != 1 || ssoMock.getRoleHits != 2 {
		t.Fatalf("calls: createToken=%d getRole=%d", oidc.createTokenCalls, ssoMock.getRoleHits)
	}
}
