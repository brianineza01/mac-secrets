package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/brianineza/mac-secrets/internal/awssso"
	"github.com/brianineza/mac-secrets/internal/crypto"
	"github.com/brianineza/mac-secrets/internal/store"
)

var awsAccountIDRE = regexp.MustCompile(`^[0-9]{12}$`)

func awsSSOSessionAAD(session string) []byte {
	return fmt.Appendf(nil, "mac-secrets:v1|local-aws-sso-session|%s", session)
}

func awsSSOSTSAAD(session, accountID, roleName string) []byte {
	return fmt.Appendf(nil, "mac-secrets:v1|local-aws-sso-sts|%s|%s|%s", session, accountID, roleName)
}

type vaultAWSSSOStorage struct {
	v *Vault
}

func (s *vaultAWSSSOStorage) LoadSession(session string) (awssso.SessionMeta, awssso.SessionTokens, error) {
	row, err := s.v.Store.GetLocalAWSSSOSession(session)
	if err != nil {
		return awssso.SessionMeta{}, awssso.SessionTokens{}, err
	}
	key, err := s.v.masterKey(false)
	if err != nil {
		return awssso.SessionMeta{}, awssso.SessionTokens{}, err
	}
	pt, err := crypto.Open(key, row.Ciphertext, awsSSOSessionAAD(session))
	if err != nil {
		return awssso.SessionMeta{}, awssso.SessionTokens{}, fmt.Errorf("AWS SSO session %q: %w", session, err)
	}
	var tokens awssso.SessionTokens
	if err := json.Unmarshal(pt, &tokens); err != nil {
		return awssso.SessionMeta{}, awssso.SessionTokens{}, fmt.Errorf("AWS SSO session %q: corrupt token payload", session)
	}
	meta := awssso.SessionMeta{
		SessionName:           row.SessionName,
		StartURL:              row.StartURL,
		SSORegion:             row.SSORegion,
		ClientSecretExpiresAt: tokens.ClientSecretExpiresAt,
		AccessExpiresAt:       tokens.AccessExpiresAt,
	}
	return meta, tokens, nil
}

func (s *vaultAWSSSOStorage) SaveSession(meta awssso.SessionMeta, tokens awssso.SessionTokens, clearSTSCache, logLogin bool) error {
	key, err := s.v.masterKey(true)
	if err != nil {
		return err
	}
	pt, err := json.Marshal(tokens)
	if err != nil {
		return err
	}
	ct, err := crypto.Seal(key, pt, awsSSOSessionAAD(meta.SessionName))
	if err != nil {
		return err
	}
	return s.v.Store.SaveLocalAWSSSOSession(store.LocalAWSSSOSession{
		SessionName:           meta.SessionName,
		StartURL:              meta.StartURL,
		SSORegion:             meta.SSORegion,
		ClientSecretExpiresAt: tokens.ClientSecretExpiresAt,
		AccessExpiresAt:       tokens.AccessExpiresAt,
		Ciphertext:            ct,
	}, clearSTSCache, logLogin)
}

func (s *vaultAWSSSOStorage) LoadSTSCache(session, accountID, roleName string) (awssso.STSCredentials, error) {
	row, err := s.v.Store.GetLocalAWSSSOSTSCache(session, accountID, roleName)
	if err != nil {
		return awssso.STSCredentials{}, err
	}
	key, err := s.v.masterKey(false)
	if err != nil {
		return awssso.STSCredentials{}, err
	}
	pt, err := crypto.Open(key, row.Ciphertext, awsSSOSTSAAD(session, accountID, roleName))
	if err != nil {
		return awssso.STSCredentials{}, fmt.Errorf("AWS SSO STS cache for %s/%s/%s: %w", session, accountID, roleName, err)
	}
	var creds awssso.STSCredentials
	if err := json.Unmarshal(pt, &creds); err != nil {
		return awssso.STSCredentials{}, fmt.Errorf("AWS SSO STS cache for %s/%s/%s: corrupt payload", session, accountID, roleName)
	}
	return creds, nil
}

func (s *vaultAWSSSOStorage) SaveSTSCache(session, accountID, roleName string, creds awssso.STSCredentials) error {
	key, err := s.v.masterKey(true)
	if err != nil {
		return err
	}
	pt, err := json.Marshal(creds)
	if err != nil {
		return err
	}
	ct, err := crypto.Seal(key, pt, awsSSOSTSAAD(session, accountID, roleName))
	if err != nil {
		return err
	}
	return s.v.Store.SaveLocalAWSSSOSTSCache(store.LocalAWSSSOSTSCache{
		SessionName: session,
		AccountID:   accountID,
		RoleName:    roleName,
		ExpiresAt:   creds.Expiration,
		Ciphertext:  ct,
	})
}

func (v *Vault) awsSSOManager() *awssso.Manager {
	lockDir := ""
	if p := v.Store.Path(); p != "" {
		lockDir = filepath.Join(filepath.Dir(p), "aws-sso-locks")
	}
	return &awssso.Manager{
		Storage: &vaultAWSSSOStorage{v: v},
		Clients: v.AWSSSOClients,
		LockDir: lockDir,
		Now:     v.Store.Now,
		Sleep:   v.AWSSSOSleep,
	}
}

// LoginAWSSSO authenticates a device-local AWS IAM Identity Center session and
// persists encrypted OIDC/OAuth tokens in local_aws_sso_sessions.
func (v *Vault) LoginAWSSSO(ctx context.Context, session, startURL, ssoRegion string, onPrompt func(awssso.LoginPrompt)) (awssso.SessionTokens, error) {
	return v.awsSSOManager().Login(ctx, session, startURL, ssoRegion, onPrompt)
}

// BindAWSSSO attaches non-secret AWS SSO role metadata to env.
func (v *Vault) BindAWSSSO(env store.Env, session, accountID, roleName, region, startURL, ssoRegion string) (store.AWSSSOBinding, error) {
	e, err := v.currentEnv(env)
	if err != nil {
		return store.AWSSSOBinding{}, err
	}
	session = strings.TrimSpace(session)
	if !store.ValidName(session) {
		return store.AWSSSOBinding{}, fmt.Errorf("invalid AWS SSO session name %q: use letters, digits, dots, dashes and underscores", session)
	}
	accountID = strings.TrimSpace(accountID)
	if !awsAccountIDRE.MatchString(accountID) {
		return store.AWSSSOBinding{}, fmt.Errorf("invalid AWS account ID %q: must be 12 digits", accountID)
	}
	roleName = strings.TrimSpace(roleName)
	if roleName == "" {
		return store.AWSSSOBinding{}, errors.New("AWS SSO --role is required")
	}
	region = strings.TrimSpace(region)
	if region == "" {
		return store.AWSSSOBinding{}, errors.New("AWS --region is required")
	}
	startURL = strings.TrimSpace(startURL)
	ssoRegion = strings.TrimSpace(ssoRegion)

	if startURL == "" || ssoRegion == "" {
		localSess, serr := v.Store.GetLocalAWSSSOSession(session)
		if serr == nil {
			if startURL == "" {
				startURL = localSess.StartURL
			}
			if ssoRegion == "" {
				ssoRegion = localSess.SSORegion
			}
		} else if !errors.Is(serr, store.ErrNotFound) {
			return store.AWSSSOBinding{}, serr
		}
	}
	if startURL != "" {
		startURL, err = awssso.ValidateStartURL(startURL)
		if err != nil {
			return store.AWSSSOBinding{}, err
		}
	}

	b := store.AWSSSOBinding{
		EnvID:       e.ID,
		Project:     e.Project,
		Env:         e.Name,
		SessionName: session,
		StartURL:    startURL,
		SSORegion:   ssoRegion,
		AccountID:   accountID,
		RoleName:    roleName,
		Region:      region,
	}
	if err := v.Store.SetAWSSSOBinding(e, b); err != nil {
		return store.AWSSSOBinding{}, err
	}
	return v.Store.GetAWSSSOBinding(e)
}

// UnbindAWSSSO removes an environment's AWS SSO binding.
func (v *Vault) UnbindAWSSSO(env store.Env) error {
	e, err := v.currentEnv(env)
	if err != nil {
		return err
	}
	return v.Store.DeleteAWSSSOBinding(e)
}

// RunAWSCreds holds vended STS credentials and audit metadata for one bound env.
type RunAWSCreds struct {
	Binding store.AWSSSOBinding
	Creds   awssso.STSCredentials
	Source  awssso.CredentialSource
}

// RunRevealed is one environment's decrypted secrets and optional AWS SSO STS
// credentials returned by RevealForRun.
type RunRevealed struct {
	Env    store.Env
	Values map[string][]byte
	AWS    *RunAWSCreds
}

type runPlan struct {
	env     store.Env
	secrets []store.Secret
	binding *store.AWSSSOBinding
	auth    bool
	grant   int
}

// RevealForRun authorizes and decrypts secrets for `mac-secrets run` across
// envs, respecting each environment's per-env unlock policy, vending/refreshing
// short-lived AWS STS credentials for any bound environment (later env wins
// when layering), and recording fail-closed audit events.
func (v *Vault) RevealForRun(ctx context.Context, envs []store.Env, names []string) ([]RunRevealed, error) {
	if len(envs) == 0 {
		return nil, errors.New("no environment selected")
	}
	plans := make([]runPlan, 0, len(envs))
	seen := map[int64]bool{}
	lastBoundIdx := -1
	for _, env := range envs {
		env, err := v.currentEnv(env)
		if err != nil {
			return nil, err
		}
		if seen[env.ID] {
			continue
		}
		seen[env.ID] = true
		var secrets []store.Secret
		if len(names) == 0 {
			if secrets, err = v.Store.ListSecrets(env, false); err != nil {
				return nil, err
			}
		}
		for _, n := range names {
			if !store.ValidName(n) {
				return nil, fmt.Errorf("invalid secret name %q: use letters, digits, dots, dashes and underscores", n)
			}
			s, err := v.Store.GetSecret(env, n)
			if errors.Is(err, store.ErrNotFound) && len(envs) > 1 {
				continue
			}
			if err != nil {
				return nil, err
			}
			secrets = append(secrets, s)
		}
		var binding *store.AWSSSOBinding
		if b, err := v.Store.GetAWSSSOBinding(env); err == nil {
			binding = &b
			lastBoundIdx = len(plans)
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		plans = append(plans, runPlan{env: env, secrets: secrets, binding: binding})
	}
	if len(envs) > 1 {
		for _, n := range names {
			found := slices.ContainsFunc(plans, func(p runPlan) bool {
				return slices.ContainsFunc(p.secrets, func(s store.Secret) bool { return s.Name == n })
			})
			if !found {
				return nil, fmt.Errorf("secret %q in %s: %w", n, runPlanPaths(plans), store.ErrNotFound)
			}
		}
	}
	// When layering multiple environments, only the last bound environment's
	// AWS SSO credentials will be injected — unless an even later environment
	// explicitly provides static AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY.
	// Drop shadowed earlier bindings so we don't hit AWS unnecessarily.
	staticOverrideAfter := false
	if lastBoundIdx >= 0 {
		for i := lastBoundIdx + 1; i < len(plans); i++ {
			if slices.ContainsFunc(plans[i].secrets, func(s store.Secret) bool {
				return s.Name == "AWS_ACCESS_KEY_ID" || s.Name == "AWS_SECRET_ACCESS_KEY"
			}) {
				staticOverrideAfter = true
				break
			}
		}
	}
	for i := range plans {
		if i != lastBoundIdx || staticOverrideAfter {
			plans[i].binding = nil
		}
	}

	var key []byte
	var access store.UnlockAuth
	var err error
	for i := range plans {
		p := &plans[i]
		if len(p.secrets) == 0 && p.binding == nil {
			continue
		}
		if p.env.UnlockTTLSeconds == 0 {
			p.auth = true
			continue
		}
		if key == nil {
			keyID, kerr := v.KeyID()
			if kerr != nil {
				return nil, kerr
			}
			if keyID != "" {
				key, err = v.masterKey(false)
				if err != nil {
					return nil, err
				}
				access, err = v.unlockAuthForKey(key)
				if err != nil {
					return nil, err
				}
			}
		}
		if len(access.Key) == 0 {
			p.auth, p.grant = true, p.env.UnlockTTLSeconds
			continue
		}
		u, err := v.Store.UnlockedUntil(p.env, access)
		if err != nil {
			return nil, err
		}
		if u == nil {
			p.auth, p.grant = true, p.env.UnlockTTLSeconds
		}
	}

	if reason := runManyReason(plans); reason != "" {
		var project, name string
		var active []runPlan
		for _, p := range plans {
			if len(p.secrets) > 0 || p.binding != nil {
				active = append(active, p)
			}
		}
		if len(active) == 1 {
			project, name = active[0].env.Project, active[0].env.Name
		}
		release, err := v.authenticate(project, name, reason)
		if err != nil {
			return nil, err
		}
		release()
	}

	out := make([]RunRevealed, len(plans))
	for i, p := range plans {
		out[i] = RunRevealed{Env: p.env, Values: make(map[string][]byte, len(p.secrets))}
		if len(p.secrets) > 0 && key == nil {
			if key, err = v.masterKey(false); err != nil {
				return nil, err
			}
		}
		for _, s := range p.secrets {
			pt, err := crypto.Open(key, s.Ciphertext, aad(p.env, s.Name))
			if err != nil {
				return nil, fmt.Errorf("secret %q in %s: %w", s.Name, p.env.Path(), err)
			}
			out[i].Values[s.Name] = pt
		}
		if p.binding != nil {
			creds, source, err := v.awsSSOManager().GetCredentials(ctx, awssso.Binding{
				SessionName: p.binding.SessionName,
				StartURL:    p.binding.StartURL,
				SSORegion:   p.binding.SSORegion,
				AccountID:   p.binding.AccountID,
				RoleName:    p.binding.RoleName,
				Region:      p.binding.Region,
			})
			if err != nil {
				return nil, err
			}
			out[i].AWS = &RunAWSCreds{
				Binding: *p.binding,
				Creds:   creds,
				Source:  source,
			}
		}
	}

	// Fail closed: return plaintext secrets and STS credentials only after
	// every access event and timed unlock grant is committed to the audit log.
	for i, p := range plans {
		if len(p.secrets) == 0 && p.binding == nil {
			continue
		}
		if p.grant > 0 && len(access.Key) == 0 {
			access, err = v.unlockAuth(true)
			if err != nil {
				return nil, err
			}
		}
		revealed := make([]string, len(p.secrets))
		for j, s := range p.secrets {
			revealed[j] = s.Name
		}
		awsDetail := ""
		if out[i].AWS != nil {
			awsDetail = fmt.Sprintf("%s, session=%s, account=%s, role=%s",
				out[i].AWS.Source, p.binding.SessionName, p.binding.AccountID, p.binding.RoleName)
		}
		if err := v.Store.RecordRunReveal(p.env, access, revealed, awsDetail, "run", p.auth, p.grant); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func runPlanPaths(plans []runPlan) string {
	paths := make([]string, len(plans))
	for i, p := range plans {
		paths[i] = p.env.Path()
	}
	return strings.Join(paths, ", ")
}

func runManyReason(plans []runPlan) string {
	var active, grants []runPlan
	var secrets []store.Secret
	prompt := false
	hasAWS := false
	for _, p := range plans {
		if len(p.secrets) == 0 && p.binding == nil {
			continue
		}
		active = append(active, p)
		secrets = append(secrets, p.secrets...)
		prompt = prompt || p.auth
		if p.binding != nil {
			hasAWS = true
		}
		if p.grant > 0 {
			grants = append(grants, p)
		}
	}
	switch {
	case !prompt:
		return ""
	case len(active) == 1 && len(grants) == 1:
		return unlockReason(active[0].env, active[0].grant)
	case len(active) == 1:
		if len(secrets) == 0 && hasAWS {
			return fmt.Sprintf("inject AWS SSO credentials from %s", active[0].env.Path())
		}
		r := revealReason(active[0].env.Path(), secrets, "run")
		if hasAWS {
			r += " and AWS SSO credentials"
		}
		return r
	}
	var reason string
	if len(secrets) == 0 && hasAWS {
		reason = fmt.Sprintf("inject AWS SSO credentials from %s", runPlanPaths(active))
	} else {
		reason = revealReason(runPlanPaths(active), secrets, "run")
		if hasAWS {
			reason += " and AWS SSO credentials"
		}
	}
	if len(grants) > 0 {
		parts := make([]string, len(grants))
		for i, p := range grants {
			parts[i] = p.env.Path() + " for " + store.FormatUnlockPolicy(p.grant)
		}
		reason += " and unlock " + strings.Join(parts, ", ") + " (reads only)"
	}
	return reason
}
