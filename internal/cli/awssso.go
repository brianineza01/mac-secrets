package cli

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/brianineza/mac-secrets/internal/awssso"
	"github.com/brianineza/mac-secrets/internal/store"
)

// awsSSOShadowedKeys are AWS credential and configuration env vars that would
// conflict with or bleed stale values alongside injected AWS SSO STS
// credentials. When AWS SSO is active for `run`, these keys are stripped from
// stored secrets (before --prefix/--tf expansion) and from the inherited
// environment so stale static keys, regions, or profiles cannot leak through.
var awsSSOShadowedKeys = map[string]bool{
	"AWS_ACCESS_KEY_ID":                      true,
	"AWS_SECRET_ACCESS_KEY":                  true,
	"AWS_SESSION_TOKEN":                      true,
	"AWS_SECURITY_TOKEN":                     true,
	"AWS_CREDENTIAL_EXPIRATION":              true,
	"AWS_REGION":                             true,
	"AWS_DEFAULT_REGION":                     true,
	"AWS_PROFILE":                            true,
	"AWS_DEFAULT_PROFILE":                    true,
	"AWS_CONFIG_FILE":                        true,
	"AWS_SHARED_CREDENTIALS_FILE":            true,
	"AWS_SDK_LOAD_CONFIG":                    true,
	"AWS_WEB_IDENTITY_TOKEN_FILE":            true,
	"AWS_ROLE_ARN":                           true,
	"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": true,
	"AWS_CONTAINER_CREDENTIALS_FULL_URI":     true,
}

func hasExplicitStaticAWSCreds(vals map[string][]byte) bool {
	_, hasID := vals["AWS_ACCESS_KEY_ID"]
	_, hasSecret := vals["AWS_SECRET_ACCESS_KEY"]
	return hasID || hasSecret
}

func stripShadowedAWSKeys(merged map[string][]byte) []string {
	var shadowed []string
	for name := range merged {
		if awsSSOShadowedKeys[name] {
			shadowed = append(shadowed, name)
			delete(merged, name)
		}
	}
	sort.Strings(shadowed)
	return shadowed
}

func stripEnvironmentVars(inherited []string, strip map[string]bool) []string {
	result := make([]string, 0, len(inherited))
	for _, kv := range inherited {
		name, _, _ := strings.Cut(kv, "=")
		if !strip[name] {
			result = append(result, kv)
		}
	}
	return result
}

func mergeOutputPairs(base, overrides []outputPair) []outputPair {
	replaced := make(map[string]bool, len(overrides))
	for _, p := range overrides {
		replaced[p.name] = true
	}
	out := make([]outputPair, 0, len(base)+len(overrides))
	for _, p := range base {
		if !replaced[p.name] {
			out = append(out, p)
		}
	}
	return append(out, overrides...)
}

func (a *App) awsSSOCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "aws-sso",
		Short: "Manage AWS IAM Identity Center (SSO) sessions and environment bindings",
		Long: `Authenticate with AWS IAM Identity Center (SSO) and bind roles to environments.

When an environment has an AWS SSO binding, "mac-secrets run" automatically vends
and refreshes short-lived STS credentials in the child process environment with no
~/.aws/config, ~/.aws/credentials, or ~/.aws/sso/cache files on disk.`,
	}
	cmd.AddCommand(
		a.awsSSOLoginCmd(),
		a.awsSSOBindCmd(),
		a.awsSSOUnbindCmd(),
		a.awsSSOStatusCmd(),
	)
	return cmd
}

func (a *App) awsSSOLoginCmd() *cobra.Command {
	var startURL, region string
	var noOpen bool
	cmd := &cobra.Command{
		Use:   "login <session>",
		Short: "Authenticate an AWS SSO session via browser device authorization",
		Long: `Authenticate an AWS SSO session via browser device authorization.

The first login of a session on this Mac needs --start-url and --region. Later
logins reuse the saved values unless you pass new ones.`,
		Example: `  mac-secrets aws-sso login work --start-url https://d-1234567890.awsapps.com/start --region us-east-1
  mac-secrets aws-sso login work    # log in again with the saved URL and region`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := a.Vault()
			if err != nil {
				return err
			}
			session := args[0]
			// Only omitted flags fall back to saved values. An explicit empty
			// value (say, an unset shell variable) is still rejected, and so is
			// an invalid session name.
			needURL, needRegion := !cmd.Flags().Changed("start-url"), !cmd.Flags().Changed("region")
			if store.ValidName(session) && (needURL || needRegion) {
				saved, err := v.Store.GetLocalAWSSSOSession(session)
				if errors.Is(err, store.ErrNotFound) {
					return fmt.Errorf("AWS SSO session %q has no saved login on this Mac: --start-url and --region are required", session)
				}
				if err != nil {
					return err
				}
				if needURL {
					startURL = saved.StartURL
				}
				if needRegion {
					region = saved.SSORegion
				}
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			tokens, err := v.LoginAWSSSO(ctx, session, startURL, region, func(p awssso.LoginPrompt) {
				openURL := p.VerificationURIComplete
				if openURL == "" {
					openURL = p.VerificationURI
				}
				a.note("Verification URL: %s", openURL)
				if p.UserCode != "" {
					a.note("User code: %s", p.UserCode)
				}
				if !noOpen && openURL != "" {
					if a.OpenBrowser == nil {
						a.note("Browser opener unavailable. Open the URL above.")
					} else if err := a.OpenBrowser(openURL); err != nil {
						a.note("Could not open browser: %v. Open the URL above.", err)
					}
				}
				a.note("Waiting for AWS SSO authorization...")
			})
			if err != nil {
				return err
			}
			a.note("Logged in to AWS SSO session %q (region %s, access token expires %s)",
				session, region, fmtTime(tokens.AccessExpiresAt))
			return nil
		},
	}
	cmd.Flags().StringVar(&startURL, "start-url", "", "AWS IAM Identity Center start URL (https://...); defaults to the saved one")
	cmd.Flags().StringVar(&region, "region", "", "AWS region of the IAM Identity Center instance; defaults to the saved one")
	cmd.Flags().BoolVar(&noOpen, "no-open", false, "print the verification URL and code without opening a browser")
	return cmd
}

func (a *App) awsSSOBindCmd() *cobra.Command {
	var session, account, role, region, startURL, ssoRegion string
	cmd := &cobra.Command{
		Use:     "bind",
		Short:   "Bind an AWS SSO session, account and role to the selected environment",
		Example: `  mac-secrets -p myapp -e prod aws-sso bind --session work --account 123456789012 --role AdministratorAccess --region us-east-1`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			v, env, err := a.target()
			if err != nil {
				return err
			}
			b, err := v.BindAWSSSO(env, session, account, role, region, startURL, ssoRegion)
			if err != nil {
				return err
			}
			a.note("Bound %s to AWS SSO session %q (account %s, role %s, region %s)",
				env.Path(), b.SessionName, b.AccountID, b.RoleName, b.Region)
			if existing, lerr := v.Store.ListSecrets(env, false); lerr == nil {
				var shadowed []string
				for _, s := range existing {
					if awsSSOShadowedKeys[s.Name] {
						shadowed = append(shadowed, s.Name)
					}
				}
				if len(shadowed) > 0 {
					sort.Strings(shadowed)
					a.note("Note: %s already stores AWS key(s) that aws-sso will override in run: %s",
						env.Path(), strings.Join(shadowed, ", "))
					a.note("Remove them when ready: mac-secrets -p %s rm %s",
						env.Path(), strings.Join(shadowed, " "))
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&session, "session", "", "AWS SSO session name")
	cmd.Flags().StringVar(&account, "account", "", "12-digit AWS account ID")
	cmd.Flags().StringVar(&role, "role", "", "IAM Identity Center role (permission set) name")
	cmd.Flags().StringVar(&region, "region", "", "default AWS_REGION injected for commands")
	cmd.Flags().StringVar(&startURL, "start-url", "", "override the portal start URL saved on the binding")
	cmd.Flags().StringVar(&ssoRegion, "sso-region", "", "override the SSO region saved on the binding")
	_ = cmd.MarkFlagRequired("session")
	_ = cmd.MarkFlagRequired("account")
	_ = cmd.MarkFlagRequired("role")
	_ = cmd.MarkFlagRequired("region")
	return cmd
}

func (a *App) awsSSOUnbindCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "unbind",
		Short: "Remove the AWS SSO binding from the selected environment",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			v, env, err := a.target()
			if err != nil {
				return err
			}
			if err := v.UnbindAWSSSO(env); err != nil {
				return err
			}
			a.note("Unbound AWS SSO from %s", env.Path())
			return nil
		},
	}
}

func (a *App) awsSSOStatusCmd() *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show AWS SSO bindings, local session state and STS cache expiry (no prompt)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := a.Vault()
			if err != nil {
				return err
			}
			now := v.Store.Now()
			if all {
				return a.printAllAWSSSOStatus(v.Store, now)
			}
			_, env, err := a.target()
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintf(tw, "Environment:\t%s\n", env.Path())
			b, err := v.Store.GetAWSSSOBinding(env)
			if errors.Is(err, store.ErrNotFound) {
				fmt.Fprintf(tw, "Binding:\t(none)\n")
				return tw.Flush()
			}
			if err != nil {
				return err
			}
			fmt.Fprintf(tw, "Session:\t%s\n", b.SessionName)
			fmt.Fprintf(tw, "Account:\t%s\n", b.AccountID)
			fmt.Fprintf(tw, "Role:\t%s\n", b.RoleName)
			fmt.Fprintf(tw, "AWS region:\t%s\n", b.Region)
			if b.StartURL != "" {
				fmt.Fprintf(tw, "Start URL:\t%s\n", b.StartURL)
			}
			if b.SSORegion != "" {
				fmt.Fprintf(tw, "SSO region:\t%s\n", b.SSORegion)
			}
			sess, serr := v.Store.GetLocalAWSSSOSession(b.SessionName)
			if errors.Is(serr, store.ErrNotFound) {
				fmt.Fprintf(tw, "Local session:\tnot logged in on this Mac\n")
			} else if serr != nil {
				return serr
			} else {
				fmt.Fprintf(tw, "Local session:\t%s\n", formatSessionState(sess, now))
			}
			sts, cerr := v.Store.GetLocalAWSSSOSTSCache(b.SessionName, b.AccountID, b.RoleName)
			if errors.Is(cerr, store.ErrNotFound) {
				fmt.Fprintf(tw, "STS cache:\tnot cached\n")
			} else if cerr != nil {
				return cerr
			} else {
				fmt.Fprintf(tw, "STS cache:\t%s\n", formatSTSState(sts, now))
			}
			return tw.Flush()
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "show every binding and local AWS SSO session")
	return cmd
}

func (a *App) printAllAWSSSOStatus(s *store.Store, now time.Time) error {
	sessions, err := s.ListLocalAWSSSOSessions()
	if err != nil {
		return err
	}
	bindings, err := s.ListAWSSSOBindings()
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SESSIONS (local to this Mac):")
	if len(sessions) == 0 {
		fmt.Fprintln(tw, "  (none)")
	} else {
		fmt.Fprintln(tw, "  SESSION\tSSO REGION\tSTART URL\tSTATUS")
		for _, sess := range sessions {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", sess.SessionName, sess.SSORegion, sess.StartURL, formatSessionState(sess, now))
		}
	}
	fmt.Fprintln(tw, "BINDINGS:")
	if len(bindings) == 0 {
		fmt.Fprintln(tw, "  (none)")
	} else {
		fmt.Fprintln(tw, "  ENVIRONMENT\tSESSION\tACCOUNT\tROLE\tREGION\tSTS CACHE")
		for _, b := range bindings {
			stsState := "not cached"
			if sts, err := s.GetLocalAWSSSOSTSCache(b.SessionName, b.AccountID, b.RoleName); err == nil {
				stsState = formatSTSState(sts, now)
			}
			fmt.Fprintf(tw, "  %s/%s\t%s\t%s\t%s\t%s\t%s\n", b.Project, b.Env, b.SessionName, b.AccountID, b.RoleName, b.Region, stsState)
		}
	}
	return tw.Flush()
}

func formatSessionState(sess store.LocalAWSSSOSession, now time.Time) string {
	if !sess.ClientSecretExpiresAt.IsZero() && !now.Before(sess.ClientSecretExpiresAt) {
		return fmt.Sprintf("expired (client secret expired %s)", fmtTime(sess.ClientSecretExpiresAt))
	}
	if sess.AccessExpiresAt.Sub(now) >= awssso.AccessTokenRefreshMargin {
		return fmt.Sprintf("valid (access expires %s)", fmtTime(sess.AccessExpiresAt))
	}
	return fmt.Sprintf("refreshable (access expired %s)", fmtTime(sess.AccessExpiresAt))
}

func formatSTSState(sts store.LocalAWSSSOSTSCache, now time.Time) string {
	rem := sts.ExpiresAt.Sub(now)
	if rem > awssso.STSRefreshMargin {
		return fmt.Sprintf("valid (expires %s)", fmtTime(sts.ExpiresAt))
	}
	if rem > 0 {
		return fmt.Sprintf("expiring soon (%s; will refresh)", fmtTime(sts.ExpiresAt))
	}
	return fmt.Sprintf("expired (%s)", fmtTime(sts.ExpiresAt))
}
