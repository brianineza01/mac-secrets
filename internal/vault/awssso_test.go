package vault

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sso"
	ssotypes "github.com/aws/aws-sdk-go-v2/service/sso/types"
	"github.com/aws/aws-sdk-go-v2/service/ssooidc"
	ssooidctypes "github.com/aws/aws-sdk-go-v2/service/ssooidc/types"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/awssso"
	"github.com/brianineza/mac-secrets/internal/keychain"
	"github.com/brianineza/mac-secrets/internal/store"
)

type vaultMockOIDC struct {
	mu              sync.Mutex
	activeRefresh   string
	refreshCalls    atomic.Int32
	registerExpires time.Time
}

func (m *vaultMockOIDC) RegisterClient(_ context.Context, _ *ssooidc.RegisterClientInput, _ ...func(*ssooidc.Options)) (*ssooidc.RegisterClientOutput, error) {
	return &ssooidc.RegisterClientOutput{
		ClientId:              aws.String("cid-v"),
		ClientSecret:          aws.String("csec-v"),
		ClientSecretExpiresAt: m.registerExpires.Unix(),
	}, nil
}

func (m *vaultMockOIDC) StartDeviceAuthorization(_ context.Context, _ *ssooidc.StartDeviceAuthorizationInput, _ ...func(*ssooidc.Options)) (*ssooidc.StartDeviceAuthorizationOutput, error) {
	return &ssooidc.StartDeviceAuthorizationOutput{
		DeviceCode: aws.String("dc"),
		UserCode:   aws.String("UC"),
		ExpiresIn:  300,
		Interval:   1,
	}, nil
}

func (m *vaultMockOIDC) CreateToken(_ context.Context, in *ssooidc.CreateTokenInput, _ ...func(*ssooidc.Options)) (*ssooidc.CreateTokenOutput, error) {
	if aws.ToString(in.GrantType) == awssso.GrantTypeDeviceCode {
		m.mu.Lock()
		m.activeRefresh = "rt-1"
		m.mu.Unlock()
		return &ssooidc.CreateTokenOutput{
			AccessToken:  aws.String("at-1"),
			RefreshToken: aws.String("rt-1"),
			ExpiresIn:    60, // expires in 1m (< 2m margin -> triggers refresh immediately on GetCredentials)
		}, nil
	}
	time.Sleep(20 * time.Millisecond)
	m.mu.Lock()
	defer m.mu.Unlock()
	if aws.ToString(in.RefreshToken) != m.activeRefresh {
		return nil, &ssooidctypes.InvalidGrantException{Message: aws.String("refresh token double-spent")}
	}
	n := m.refreshCalls.Add(1)
	m.activeRefresh = fmt.Sprintf("rt-%d", n+1)
	return &ssooidc.CreateTokenOutput{
		AccessToken:  aws.String(fmt.Sprintf("at-%d", n+1)),
		RefreshToken: aws.String(m.activeRefresh),
		ExpiresIn:    3600,
	}, nil
}

type vaultMockSSO struct {
	now   func() time.Time
	calls atomic.Int32
}

func (m *vaultMockSSO) GetRoleCredentials(_ context.Context, in *sso.GetRoleCredentialsInput, _ ...func(*sso.Options)) (*sso.GetRoleCredentialsOutput, error) {
	time.Sleep(10 * time.Millisecond)
	m.calls.Add(1)
	return &sso.GetRoleCredentialsOutput{
		RoleCredentials: &ssotypes.RoleCredentials{
			AccessKeyId:     aws.String("ASIA-" + aws.ToString(in.RoleName)),
			SecretAccessKey: aws.String("secret-" + aws.ToString(in.RoleName)),
			SessionToken:    aws.String("token-" + aws.ToString(in.RoleName)),
			Expiration:      m.now().Add(time.Hour).UnixMilli(),
		},
	}, nil
}

// TestVaultConcurrentRunDifferentRolesShareSingleRefresh verifies that parallel
// RevealForRun calls across two different roles sharing one AWS SSO session
// never double-spend the rotating refresh token (exactly 1 CreateToken refresh).
func TestVaultConcurrentRunDifferentRolesShareSingleRefresh(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.db")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }

	oidc := &vaultMockOIDC{registerExpires: now.Add(30 * 24 * time.Hour)}
	ssoMock := &vaultMockSSO{now: func() time.Time { return now }}
	v := &Vault{
		Store:   s,
		Keys:    keychain.NewMemory(),
		Auth:    &auth.Fake{},
		Service: "test",
		AWSSSOClients: awssso.ClientFactory{
			NewOIDC: func(string) awssso.OIDCClient { return oidc },
			NewSSO:  func(string) awssso.SSOClient { return ssoMock },
		},
		AWSSSOSleep: func(context.Context, time.Duration) error { return nil },
	}

	if _, err := v.LoginAWSSSO(context.Background(), "work", "https://d-1234567890.awsapps.com/start", "us-east-1", nil); err != nil {
		t.Fatalf("login: %v", err)
	}

	if _, err := s.CreateProject("app", []string{"dev", "staging"}); err != nil {
		t.Fatal(err)
	}
	devEnv, err := s.GetEnv("app", "dev")
	if err != nil {
		t.Fatal(err)
	}
	stgEnv, err := s.GetEnv("app", "staging")
	if err != nil {
		t.Fatal(err)
	}

	// Unlock both envs ahead of time so concurrent RevealForRun calls run silently.
	devEnv, err = v.SetUnlockPolicy(devEnv, "1h")
	if err != nil {
		t.Fatal(err)
	}
	stgEnv, err = v.SetUnlockPolicy(stgEnv, "1h")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.UnlockMany([]store.Env{devEnv, stgEnv}, ""); err != nil {
		t.Fatal(err)
	}

	if _, err := v.BindAWSSSO(devEnv, "work", "111111111111", "DevRole", "us-east-1", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := v.BindAWSSSO(stgEnv, "work", "222222222222", "StagingRole", "us-west-2", "", ""); err != nil {
		t.Fatal(err)
	}

	const N = 8
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make([]error, N)
	for i := 0; i < N; i++ {
		wg.Add(1)
		env := devEnv
		if i%2 == 1 {
			env = stgEnv
		}
		go func(idx int, target store.Env) {
			defer wg.Done()
			<-start
			res, err := v.RevealForRun(context.Background(), []store.Env{target}, nil)
			if err != nil {
				errs[idx] = err
				return
			}
			if len(res) != 1 || res[0].AWS == nil {
				errs[idx] = fmt.Errorf("missing AWS creds for %s", target.Path())
			}
		}(i, env)
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d failed: %v", i, err)
		}
	}
	if got := oidc.refreshCalls.Load(); got != 1 {
		t.Fatalf("CreateToken refresh calls across 2 roles = %d, want 1", got)
	}
	if got := ssoMock.calls.Load(); got != 2 {
		t.Fatalf("GetRoleCredentials calls across 2 roles = %d, want 2", got)
	}
}
