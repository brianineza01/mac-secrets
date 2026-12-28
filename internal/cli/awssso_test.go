package cli

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sso"
	ssotypes "github.com/aws/aws-sdk-go-v2/service/sso/types"
	"github.com/aws/aws-sdk-go-v2/service/ssooidc"
	ssooidctypes "github.com/aws/aws-sdk-go-v2/service/ssooidc/types"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/awssso"
	"github.com/brianineza/mac-secrets/internal/store"
)

type cliMockOIDC struct {
	mu           sync.Mutex
	registerFn   func(context.Context, *ssooidc.RegisterClientInput) (*ssooidc.RegisterClientOutput, error)
	deviceAuthFn func(context.Context, *ssooidc.StartDeviceAuthorizationInput) (*ssooidc.StartDeviceAuthorizationOutput, error)
	tokenFn      func(context.Context, *ssooidc.CreateTokenInput) (*ssooidc.CreateTokenOutput, error)
	tokenCalls   int
}

func (m *cliMockOIDC) RegisterClient(ctx context.Context, in *ssooidc.RegisterClientInput, _ ...func(*ssooidc.Options)) (*ssooidc.RegisterClientOutput, error) {
	return m.registerFn(ctx, in)
}

func (m *cliMockOIDC) StartDeviceAuthorization(ctx context.Context, in *ssooidc.StartDeviceAuthorizationInput, _ ...func(*ssooidc.Options)) (*ssooidc.StartDeviceAuthorizationOutput, error) {
	return m.deviceAuthFn(ctx, in)
}

func (m *cliMockOIDC) CreateToken(ctx context.Context, in *ssooidc.CreateTokenInput, _ ...func(*ssooidc.Options)) (*ssooidc.CreateTokenOutput, error) {
	m.mu.Lock()
	m.tokenCalls++
	fn := m.tokenFn
	m.mu.Unlock()
	return fn(ctx, in)
}

type cliMockSSO struct {
	mu        sync.Mutex
	getRoleFn func(context.Context, *sso.GetRoleCredentialsInput) (*sso.GetRoleCredentialsOutput, error)
	calls     int
}

func (m *cliMockSSO) GetRoleCredentials(ctx context.Context, in *sso.GetRoleCredentialsInput, _ ...func(*sso.Options)) (*sso.GetRoleCredentialsOutput, error) {
	m.mu.Lock()
	m.calls++
	fn := m.getRoleFn
	m.mu.Unlock()
	return fn(ctx, in)
}

func (h *harness) runWithAWS(clients awssso.ClientFactory, openBrowser func(string) error, args ...string) (string, string, error) {
	var out, errb bytes.Buffer
	app := &App{
		Stdin:         strings.NewReader(""),
		Stdout:        &out,
		Stderr:        &errb,
		Getenv:        func(k string) string { return h.env[k] },
		Environ:       func() []string { return []string{"PATH=/bin", "AWS_REGION=old-region", "AWS_SDK_LOAD_CONFIG=1"} },
		Now:           func() time.Time { return h.now },
		LookPath:      func(s string) (string, error) { return "/bin/" + s, nil },
		Exec:          func(path string, argv, env []string) error { h.execd = append(append([]string{path}, argv...), env...); return nil },
		OpenBrowser:   openBrowser,
		Auth:          h.auth,
		Keys:          h.keys,
		AWSSSOClients: clients,
		AWSSSOSleep:   func(context.Context, time.Duration) error { return nil },
	}
	defer app.Close()
	root := NewRootCmd(app)
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), errb.String(), err
}

func TestAWSSSOLoginBindRunCacheUnlockAndAudit(t *testing.T) {
	h := newHarness(t)
	h.now = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	h.ok("", "project", "add", "infra", "-E", "prod,dev")
	h.ok("", "-p", "infra/prod", "add", "APP_ENV", "production")

	var openedURL string
	oidc := &cliMockOIDC{
		registerFn: func(_ context.Context, _ *ssooidc.RegisterClientInput) (*ssooidc.RegisterClientOutput, error) {
			return &ssooidc.RegisterClientOutput{
				ClientId:              aws.String("client-id-secret"),
				ClientSecret:          aws.String("client-secret-value"),
				ClientSecretExpiresAt: h.now.Add(30 * 24 * time.Hour).Unix(),
			}, nil
		},
		deviceAuthFn: func(_ context.Context, _ *ssooidc.StartDeviceAuthorizationInput) (*ssooidc.StartDeviceAuthorizationOutput, error) {
			return &ssooidc.StartDeviceAuthorizationOutput{
				DeviceCode:              aws.String("dev-code"),
				UserCode:                aws.String("WXYZ-1234"),
				VerificationUri:         aws.String("https://device.sso.us-east-1.amazonaws.com/"),
				VerificationUriComplete: aws.String("https://device.sso.us-east-1.amazonaws.com/?user_code=WXYZ-1234"),
				ExpiresIn:               300,
				Interval:                1,
			}, nil
		},
		tokenFn: func(_ context.Context, in *ssooidc.CreateTokenInput) (*ssooidc.CreateTokenOutput, error) {
			if aws.ToString(in.GrantType) == awssso.GrantTypeDeviceCode {
				return &ssooidc.CreateTokenOutput{
					AccessToken:  aws.String("sso-access-token-1"),
					RefreshToken: aws.String("sso-refresh-token-1"),
					ExpiresIn:    3600,
				}, nil
			}
			return &ssooidc.CreateTokenOutput{
				AccessToken:  aws.String("sso-access-token-2"),
				RefreshToken: aws.String("sso-refresh-token-2"),
				ExpiresIn:    3600,
			}, nil
		},
	}
	ssoMock := &cliMockSSO{
		getRoleFn: func(_ context.Context, in *sso.GetRoleCredentialsInput) (*sso.GetRoleCredentialsOutput, error) {
			return &sso.GetRoleCredentialsOutput{
				RoleCredentials: &ssotypes.RoleCredentials{
					AccessKeyId:     aws.String("ASIAVENDEDKEY001"),
					SecretAccessKey: aws.String("super-secret-aws-key-001"),
					SessionToken:    aws.String("super-secret-session-token-001"),
					Expiration:      h.now.Add(1 * time.Hour).UnixMilli(),
				},
			}, nil
		},
	}
	clients := awssso.ClientFactory{
		NewOIDC: func(string) awssso.OIDCClient { return oidc },
		NewSSO:  func(string) awssso.SSOClient { return ssoMock },
	}

	// 1. Login opens browser and prints URL + user code to stderr, never tokens.
	_, stderr, err := h.runWithAWS(clients, func(u string) error {
		openedURL = u
		return nil
	}, "aws-sso", "login", "work", "--start-url", "https://d-1234567890.awsapps.com/start", "--region", "us-east-1")
	if err != nil {
		t.Fatalf("login failed: %v (stderr: %s)", err, stderr)
	}
	if openedURL != "https://device.sso.us-east-1.amazonaws.com/?user_code=WXYZ-1234" {
		t.Fatalf("openedURL = %q", openedURL)
	}
	if !strings.Contains(stderr, "WXYZ-1234") || strings.Contains(stderr, "sso-access-token-1") || strings.Contains(stderr, "sso-refresh-token-1") {
		t.Fatalf("unexpected login stderr: %s", stderr)
	}

	// 2. Bind to infra/prod.
	_, stderr, err = h.runWithAWS(clients, nil, "-p", "infra", "-e", "prod", "aws-sso", "bind",
		"--session", "work", "--account", "123456789012", "--role", "PowerUserAccess", "--region", "eu-west-1")
	if err != nil {
		t.Fatalf("bind failed: %v (stderr: %s)", err, stderr)
	}
	if !strings.Contains(stderr, "Bound infra/prod") {
		t.Fatalf("bind stderr = %q", stderr)
	}

	// 3. First run on `always` env: prompts once, calls GetRoleCredentials, injects all 5 AWS vars + APP_ENV.
	h.auth.Reasons = nil
	_, stderr, err = h.runWithAWS(clients, nil, "-p", "infra", "-e", "prod", "run", "--", "aws")
	if err != nil {
		t.Fatalf("first run failed: %v (stderr: %s)", err, stderr)
	}
	for _, wantEnv := range []string{
		"APP_ENV=production",
		"AWS_ACCESS_KEY_ID=ASIAVENDEDKEY001",
		"AWS_SECRET_ACCESS_KEY=super-secret-aws-key-001",
		"AWS_SESSION_TOKEN=super-secret-session-token-001",
		"AWS_REGION=eu-west-1",
		"AWS_SDK_LOAD_CONFIG=0",
	} {
		if !slices.Contains(h.execd, wantEnv) {
			t.Fatalf("missing %q in exec env: %v", wantEnv, h.execd)
		}
	}
	if slices.Contains(h.execd, "AWS_REGION=old-region") || slices.Contains(h.execd, "AWS_SDK_LOAD_CONFIG=1") {
		t.Fatalf("inherited AWS vars not overridden: %v", h.execd)
	}
	if len(h.auth.Reasons) != 1 {
		t.Fatalf("prompts = %v, want 1", h.auth.Reasons)
	}
	if ssoMock.calls != 1 {
		t.Fatalf("GetRoleCredentials calls = %d, want 1", ssoMock.calls)
	}

	// 4. Second run 1 minute later: still prompts (`always` policy), hits STS cache without calling AWS.
	h.now = h.now.Add(1 * time.Minute)
	h.auth.Reasons = nil
	_, _, err = h.runWithAWS(clients, nil, "-p", "infra", "-e", "prod", "run", "--", "aws")
	if err != nil {
		t.Fatalf("second run failed: %v", err)
	}
	if len(h.auth.Reasons) != 1 {
		t.Fatalf("always policy must prompt on cache hit; prompts = %v", h.auth.Reasons)
	}
	if ssoMock.calls != 1 {
		t.Fatalf("expected STS cache hit; GetRoleCredentials calls = %d", ssoMock.calls)
	}

	// 5. Canceled Touch ID refuses to vend even with warm cache and makes no AWS calls.
	h.auth.Err = auth.ErrCanceled
	_, _, err = h.runWithAWS(clients, nil, "-p", "infra", "-e", "prod", "run", "--", "aws")
	if !errors.Is(err, auth.ErrCanceled) {
		t.Fatalf("expected auth.ErrCanceled, got %v", err)
	}
	h.auth.Err = nil

	// 6. Verify --prefix/--lowercase transforms APP_ENV while keeping AWS_* raw.
	_, _, err = h.runWithAWS(clients, nil, "-p", "infra", "-e", "prod", "run", "--prefix", "TF_VAR_", "--lowercase", "--", "terraform")
	if err != nil {
		t.Fatalf("terraform run failed: %v", err)
	}
	if !slices.Contains(h.execd, "TF_VAR_app_env=production") || !slices.Contains(h.execd, "AWS_ACCESS_KEY_ID=ASIAVENDEDKEY001") {
		t.Fatalf("unexpected terraform exec env: %v", h.execd)
	}

	// 7. Verify audit log distinguishes refreshed vs cache_hit and never contains secret values.
	hist := h.ok("", "-p", "infra/prod", "history", "--action", "aws_sso.access")
	if !strings.Contains(hist, "refreshed") || !strings.Contains(hist, "cache_hit") {
		t.Fatalf("history missing refreshed/cache_hit:\n%s", hist)
	}
	for _, secret := range []string{"ASIAVENDEDKEY001", "super-secret-aws-key-001", "super-secret-session-token-001", "sso-access-token-1", "sso-refresh-token-1"} {
		if strings.Contains(hist, secret) {
			t.Fatalf("audit log leaked secret %q:\n%s", secret, hist)
		}
	}

	// 8. Verify device-local tables store ciphertext (no plaintext tokens/keys in SQLite).
	dsn := (&url.URL{Scheme: "file", Path: h.db, RawQuery: "_busy_timeout=5000"}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var sessCT, stsCT []byte
	if err := db.QueryRow(`SELECT ciphertext FROM local_aws_sso_sessions WHERE session_name = 'work'`).Scan(&sessCT); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT ciphertext FROM local_aws_sso_sts_cache WHERE session_name = 'work'`).Scan(&stsCT); err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{"client-secret-value", "sso-access-token-1", "sso-refresh-token-1"} {
		if bytes.Contains(sessCT, []byte(leaked)) {
			t.Fatalf("session ciphertext contains plaintext %q", leaked)
		}
	}
	for _, leaked := range []string{"ASIAVENDEDKEY001", "super-secret-aws-key-001", "super-secret-session-token-001"} {
		if bytes.Contains(stsCT, []byte(leaked)) {
			t.Fatalf("STS cache ciphertext contains plaintext %q", leaked)
		}
	}

	// 9. Status never prompts and shows binding + session + cache info.
	h.auth.Reasons = nil
	statusOut, _, err := h.runWithAWS(clients, nil, "-p", "infra/prod", "aws-sso", "status")
	if err != nil {
		t.Fatalf("aws-sso status: %v", err)
	}
	if len(h.auth.Reasons) != 0 {
		t.Fatalf("aws-sso status prompted: %v", h.auth.Reasons)
	}
	if !strings.Contains(statusOut, "PowerUserAccess") || !strings.Contains(statusOut, "valid") {
		t.Fatalf("unexpected status:\n%s", statusOut)
	}

	allStatus, _, err := h.runWithAWS(clients, nil, "aws-sso", "status", "--all")
	if err != nil {
		t.Fatalf("aws-sso status --all: %v", err)
	}
	if !strings.Contains(allStatus, "infra/prod") || !strings.Contains(allStatus, "work") {
		t.Fatalf("unexpected status --all:\n%s", allStatus)
	}

	// 10. Timed unlock policy on an env with 0 static secrets (AWS SSO binding only).
	h.ok("", "-p", "infra/dev", "env", "policy", "--unlock", "1h")
	_, _, err = h.runWithAWS(clients, nil, "-p", "infra", "-e", "dev", "aws-sso", "bind",
		"--session", "work", "--account", "123456789012", "--role", "ReadOnlyAccess", "--region", "us-west-2")
	if err != nil {
		t.Fatalf("bind dev failed: %v", err)
	}
	h.auth.Reasons = nil
	// First run prompts once to unlock infra/dev for 1h.
	_, _, err = h.runWithAWS(clients, nil, "-p", "infra/dev", "run", "--", "aws")
	if err != nil {
		t.Fatalf("dev first run failed: %v", err)
	}
	if !slices.Equal(h.auth.Reasons, []string{"unlock infra/dev for 1h (reads only)"}) {
		t.Fatalf("dev first run prompts = %v", h.auth.Reasons)
	}
	// Second run is silent (unlocked) and uses STS cache.
	_, _, err = h.runWithAWS(clients, nil, "-p", "infra/dev", "run", "--", "aws")
	if err != nil {
		t.Fatalf("dev second run failed: %v", err)
	}
	if len(h.auth.Reasons) != 1 {
		t.Fatalf("dev second run prompted while unlocked: %v", h.auth.Reasons)
	}
	devHist := h.ok("", "-p", "infra/dev", "history", "--action", "aws_sso.access")
	if !strings.Contains(devHist, "cache_hit") || !strings.Contains(devHist, "unlocked") {
		t.Fatalf("dev history missing cache_hit/unlocked:\n%s", devHist)
	}

	// 11. Unbind removes binding.
	_, _, err = h.runWithAWS(clients, nil, "-p", "infra/dev", "aws-sso", "unbind")
	if err != nil {
		t.Fatalf("unbind failed: %v", err)
	}
	_, _, err = h.runWithAWS(clients, nil, "-p", "infra/dev", "aws-sso", "unbind")
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second unbind expected ErrNotFound, got %v", err)
	}
}

func TestAWSSSOExpiredRefreshTokenCLIError(t *testing.T) {
	h := newHarness(t)
	h.now = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	oidc := &cliMockOIDC{
		registerFn: func(_ context.Context, _ *ssooidc.RegisterClientInput) (*ssooidc.RegisterClientOutput, error) {
			return &ssooidc.RegisterClientOutput{
				ClientId:              aws.String("cid"),
				ClientSecret:          aws.String("csec"),
				ClientSecretExpiresAt: h.now.Add(24 * time.Hour).Unix(),
			}, nil
		},
		deviceAuthFn: func(_ context.Context, _ *ssooidc.StartDeviceAuthorizationInput) (*ssooidc.StartDeviceAuthorizationOutput, error) {
			return &ssooidc.StartDeviceAuthorizationOutput{
				DeviceCode: aws.String("dc"),
				UserCode:   aws.String("CODE"),
				ExpiresIn:  300,
				Interval:   1,
			}, nil
		},
		tokenFn: func(_ context.Context, in *ssooidc.CreateTokenInput) (*ssooidc.CreateTokenOutput, error) {
			if aws.ToString(in.GrantType) == awssso.GrantTypeDeviceCode {
				return &ssooidc.CreateTokenOutput{
					AccessToken:  aws.String("at-1"),
					RefreshToken: aws.String("rt-1"),
					ExpiresIn:    300, // 5m
				}, nil
			}
			return nil, &ssooidctypes.InvalidGrantException{Message: aws.String("refresh token expired")}
		},
	}
	clients := awssso.ClientFactory{
		NewOIDC: func(string) awssso.OIDCClient { return oidc },
		NewSSO:  func(string) awssso.SSOClient { return &cliMockSSO{} },
	}

	if _, _, err := h.runWithAWS(clients, nil, "aws-sso", "login", "corp", "--no-open"); err == nil || !strings.Contains(err.Error(), "--start-url and --region are required") {
		t.Fatalf("first login without flags: err = %v", err)
	}
	if _, _, err := h.runWithAWS(clients, nil, "aws-sso", "login", "corp", "--start-url", "https://d-1234567890.awsapps.com/start", "--region", "us-east-1", "--no-open"); err != nil {
		t.Fatalf("login: %v", err)
	}
	if _, _, err := h.runWithAWS(clients, nil, "aws-sso", "bind", "--session", "corp", "--account", "123456789012", "--role", "Dev", "--region", "us-east-1"); err != nil {
		t.Fatalf("bind: %v", err)
	}

	// Advance past access token expiry so refresh is attempted and fails.
	h.now = h.now.Add(10 * time.Minute)
	_, _, err := h.runWithAWS(clients, nil, "run", "--", "aws")
	if err == nil {
		t.Fatal("expected error for expired refresh token")
	}
	want := `AWS SSO session "corp" expired. Run: mac-secrets aws-sso login corp`
	if got := FormatError(err); got != want {
		t.Fatalf("FormatError(err) = %q, want %q", got, want)
	}

	// The command the error suggests must work as printed.
	var gotURL, gotRegion string
	clients.NewOIDC = func(region string) awssso.OIDCClient { gotRegion = region; return oidc }
	deviceAuth := oidc.deviceAuthFn
	oidc.deviceAuthFn = func(ctx context.Context, in *ssooidc.StartDeviceAuthorizationInput) (*ssooidc.StartDeviceAuthorizationOutput, error) {
		gotURL = aws.ToString(in.StartUrl)
		return deviceAuth(ctx, in)
	}
	_, cmdline, _ := strings.Cut(want, "Run: mac-secrets ")
	if _, _, err := h.runWithAWS(clients, nil, strings.Fields(cmdline)...); err != nil {
		t.Fatalf("suggested login: %v", err)
	}
	if gotURL != "https://d-1234567890.awsapps.com/start" || gotRegion != "us-east-1" {
		t.Fatalf("suggested login used url %q, region %q", gotURL, gotRegion)
	}

	// The new login must make the environment usable again without a new bind.
	clients.NewSSO = func(string) awssso.SSOClient {
		return &cliMockSSO{getRoleFn: func(context.Context, *sso.GetRoleCredentialsInput) (*sso.GetRoleCredentialsOutput, error) {
			return &sso.GetRoleCredentialsOutput{RoleCredentials: &ssotypes.RoleCredentials{
				AccessKeyId:     aws.String("ASIARELOGIN"),
				SecretAccessKey: aws.String("sk"),
				SessionToken:    aws.String("st"),
				Expiration:      h.now.Add(time.Hour).UnixMilli(),
			}}, nil
		}}
	}
	if _, _, err := h.runWithAWS(clients, nil, "run", "--", "aws"); err != nil {
		t.Fatalf("run after suggested login: %v", err)
	}
	if !slices.Contains(h.execd, "AWS_ACCESS_KEY_ID=ASIARELOGIN") {
		t.Fatal("run after suggested login did not inject the new credentials")
	}

	// Explicit empty flags and bad names are errors, never the saved portal.
	gotURL = ""
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"corp", "--start-url=", "--region", "us-east-1"}, "invalid --start-url"},
		{[]string{"corp", "--start-url="}, "invalid --start-url"},
		{[]string{"corp", "--region="}, "--region is required"},
		{[]string{"bad/name"}, "invalid AWS SSO session name"},
	} {
		_, _, err := h.runWithAWS(clients, nil, append([]string{"aws-sso", "login"}, tc.args...)...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("login %v: err = %v, want %q", tc.args, err, tc.want)
		}
	}
	if gotURL != "" {
		t.Errorf("a rejected login still started authorization at %q", gotURL)
	}
}

func TestAWSSSOExistingStaticKeysShadowingTFAndLayering(t *testing.T) {
	h := newHarness(t)
	h.now = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	h.ok("", "project", "add", "infra", "-E", "dev,static")
	// Populate infra/dev with stale static AWS keys + conflicting config vars + a normal secret.
	h.ok("", "-p", "infra/dev", "add", "APP_SECRET", "keep-me")
	h.ok("", "-p", "infra/dev", "add", "AWS_ACCESS_KEY_ID", "AKIASTALE00000000000")
	h.ok("", "-p", "infra/dev", "add", "AWS_SECRET_ACCESS_KEY", "stale-secret-key")
	h.ok("", "-p", "infra/dev", "add", "AWS_SESSION_TOKEN", "stale-session-token")
	h.ok("", "-p", "infra/dev", "add", "AWS_SECURITY_TOKEN", "stale-security-token")
	h.ok("", "-p", "infra/dev", "add", "AWS_CREDENTIAL_EXPIRATION", "2020-01-01T00:00:00Z")
	h.ok("", "-p", "infra/dev", "add", "AWS_DEFAULT_REGION", "ap-south-1")
	h.ok("", "-p", "infra/dev", "add", "AWS_PROFILE", "stale-stored-profile")
	h.ok("", "-p", "infra/dev", "add", "AWS_CONFIG_FILE", "/tmp/stale-config")
	h.ok("", "-p", "infra/dev", "add", "AWS_SHARED_CREDENTIALS_FILE", "/tmp/stale-creds")

	// Populate infra/static with explicit static AWS creds for layering precedence checks.
	h.ok("", "-p", "infra/static", "add", "AWS_ACCESS_KEY_ID", "AKIAEXPLICITSTATIC01")
	h.ok("", "-p", "infra/static", "add", "AWS_SECRET_ACCESS_KEY", "explicit-static-secret")
	h.ok("", "-p", "infra/static", "add", "AWS_REGION", "us-west-1")

	oidc := &cliMockOIDC{
		registerFn: func(_ context.Context, _ *ssooidc.RegisterClientInput) (*ssooidc.RegisterClientOutput, error) {
			return &ssooidc.RegisterClientOutput{
				ClientId:              aws.String("cid"),
				ClientSecret:          aws.String("csec"),
				ClientSecretExpiresAt: h.now.Add(30 * 24 * time.Hour).Unix(),
			}, nil
		},
		deviceAuthFn: func(_ context.Context, _ *ssooidc.StartDeviceAuthorizationInput) (*ssooidc.StartDeviceAuthorizationOutput, error) {
			return &ssooidc.StartDeviceAuthorizationOutput{
				DeviceCode: aws.String("dc"),
				UserCode:   aws.String("CODE"),
				ExpiresIn:  300,
				Interval:   1,
			}, nil
		},
		tokenFn: func(_ context.Context, _ *ssooidc.CreateTokenInput) (*ssooidc.CreateTokenOutput, error) {
			return &ssooidc.CreateTokenOutput{
				AccessToken:  aws.String("at-1"),
				RefreshToken: aws.String("rt-1"),
				ExpiresIn:    3600,
			}, nil
		},
	}
	ssoMock := &cliMockSSO{
		getRoleFn: func(_ context.Context, _ *sso.GetRoleCredentialsInput) (*sso.GetRoleCredentialsOutput, error) {
			return &sso.GetRoleCredentialsOutput{
				RoleCredentials: &ssotypes.RoleCredentials{
					AccessKeyId:     aws.String("ASIAFRESHSSO00000001"),
					SecretAccessKey: aws.String("fresh-sso-secret"),
					SessionToken:    aws.String("fresh-sso-token"),
					Expiration:      h.now.Add(8 * time.Hour).UnixMilli(),
				},
			}, nil
		},
	}
	clients := awssso.ClientFactory{
		NewOIDC: func(string) awssso.OIDCClient { return oidc },
		NewSSO:  func(string) awssso.SSOClient { return ssoMock },
	}

	runWithAmbient := func(args ...string) (string, string, error) {
		var out, errb bytes.Buffer
		h.execd = nil
		app := &App{
			Stdin:  strings.NewReader(""),
			Stdout: &out,
			Stderr: &errb,
			Getenv: func(k string) string { return h.env[k] },
			Environ: func() []string {
				return []string{
					"PATH=/bin",
					"AWS_PROFILE=ambient-profile",
					"AWS_DEFAULT_PROFILE=ambient-default-profile",
					"AWS_DEFAULT_REGION=ap-northeast-1",
					"AWS_REGION=us-east-2",
					"AWS_SECURITY_TOKEN=ambient-sec-token",
					"AWS_CREDENTIAL_EXPIRATION=2021-01-01T00:00:00Z",
					"AWS_CONFIG_FILE=/tmp/ambient-cfg",
					"AWS_SHARED_CREDENTIALS_FILE=/tmp/ambient-creds",
					"AWS_SDK_LOAD_CONFIG=1",
				}
			},
			Now:           func() time.Time { return h.now },
			LookPath:      func(s string) (string, error) { return "/bin/" + s, nil },
			Exec:          func(path string, argv, env []string) error { h.execd = append(append([]string{path}, argv...), env...); return nil },
			Auth:          h.auth,
			Keys:          h.keys,
			AWSSSOClients: clients,
			AWSSSOSleep:   func(context.Context, time.Duration) error { return nil },
		}
		defer app.Close()
		root := NewRootCmd(app)
		root.SetArgs(args)
		err := root.Execute()
		return out.String(), errb.String(), err
	}

	if _, _, err := runWithAmbient("aws-sso", "login", "work", "--start-url", "https://d-1234567890.awsapps.com/start", "--region", "us-east-1", "--no-open"); err != nil {
		t.Fatalf("login: %v", err)
	}

	// 1. Bind warns about existing static AWS_* secrets and shows rm command.
	_, bindStderr, err := runWithAmbient("-p", "infra/dev", "aws-sso", "bind",
		"--session", "work", "--account", "860574615520", "--role", "DevEcrAppAccess", "--region", "eu-north-1")
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	if !strings.Contains(bindStderr, "already stores AWS key(s)") || !strings.Contains(bindStderr, "mac-secrets -p infra/dev rm ") {
		t.Fatalf("bind stderr missing cleanup warning:\n%s", bindStderr)
	}

	// 2. Plain run strips all stale stored + ambient AWS config/cred vars and injects only fresh SSO creds.
	_, runStderr, err := runWithAmbient("-p", "infra/dev", "run", "--", "aws")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !strings.Contains(runStderr, "aws-sso overrides stored secret(s)") {
		t.Fatalf("run stderr missing override note:\n%s", runStderr)
	}
	for _, wantKV := range []string{
		"APP_SECRET=keep-me",
		"AWS_ACCESS_KEY_ID=ASIAFRESHSSO00000001",
		"AWS_SECRET_ACCESS_KEY=fresh-sso-secret",
		"AWS_SESSION_TOKEN=fresh-sso-token",
		"AWS_REGION=eu-north-1",
		"AWS_SDK_LOAD_CONFIG=0",
	} {
		if !slices.Contains(h.execd, wantKV) {
			t.Fatalf("child env missing %q; got %v", wantKV, h.execd)
		}
	}
	for _, kv := range h.execd {
		name, _, _ := strings.Cut(kv, "=")
		for _, forbidden := range []string{
			"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_DEFAULT_REGION",
			"AWS_SECURITY_TOKEN", "AWS_CREDENTIAL_EXPIRATION",
			"AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE",
		} {
			if name == forbidden {
				t.Fatalf("conflicting AWS var leaked into child env: %q", kv)
			}
		}
	}

	// 3. run --tf must NOT leak stale TF_VAR_aws_access_key_id / TF_VAR_aws_secret_access_key.
	if _, _, err := runWithAmbient("-p", "infra/dev", "run", "--tf", "--", "terraform"); err != nil {
		t.Fatalf("run --tf: %v", err)
	}
	if !slices.Contains(h.execd, "TF_VAR_app_secret=keep-me") {
		t.Fatalf("expected TF_VAR_app_secret=keep-me, got %v", h.execd)
	}
	for _, kv := range h.execd {
		if strings.HasPrefix(kv, "TF_VAR_aws_") {
			t.Fatalf("stale static AWS key leaked into TF_VAR: %q", kv)
		}
	}

	// 4. Layered: -e static -e dev (SSO second -> SSO wins).
	if _, _, err := runWithAmbient("-p", "infra", "-e", "static", "-e", "dev", "run", "--", "aws"); err != nil {
		t.Fatalf("layered static+sso: %v", err)
	}
	if !slices.Contains(h.execd, "AWS_ACCESS_KEY_ID=ASIAFRESHSSO00000001") {
		t.Fatalf("expected SSO to win when layered last; got %v", h.execd)
	}

	// 5. Layered: -e dev -e static (explicit static second -> later -e wins, SSO not called).
	callsBefore := ssoMock.calls
	if _, _, err := runWithAmbient("-p", "infra", "-e", "dev", "-e", "static", "run", "--", "aws"); err != nil {
		t.Fatalf("layered sso+static: %v", err)
	}
	if ssoMock.calls != callsBefore {
		t.Fatalf("expected SSO not to be called when overridden by later static env (calls %d -> %d)", callsBefore, ssoMock.calls)
	}
	if !slices.Contains(h.execd, "AWS_ACCESS_KEY_ID=AKIAEXPLICITSTATIC01") || !slices.Contains(h.execd, "AWS_SECRET_ACCESS_KEY=explicit-static-secret") {
		t.Fatalf("expected later static env to win; got %v", h.execd)
	}
}
