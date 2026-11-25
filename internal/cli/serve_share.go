package cli

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/brianineza/mac-secrets/internal/public"
	"github.com/brianineza/mac-secrets/internal/sharelink"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
	"github.com/spf13/cobra"
)

// EnvShareNotify set to "off" stops serve from posting macOS notifications
// for share requests.
const EnvShareNotify = "MAC_SECRETS_SHARE_NOTIFY"

// shareNotify posts a macOS notification. Title and body go to osascript as
// arguments, never into the script text, because the requester's name comes
// from the internet. Tests replace it.
var shareNotify = func(title, body string) {
	exec.Command("osascript",
		"-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv) sound name \"Glass\"", "-e", "end run",
		title, body).Run()
}

func init() {
	publicFeatures = append(publicFeatures, PublicFeature{Name: "share", Register: func(a *App, v *vault.Vault, s *public.Server) error {
		// New links default to the origin this listener answers on.
		if err := v.Store.SetMeta(store.MetaShareOrigin, s.Origin()); err != nil {
			return err
		}
		opt := sharelink.Options{Logf: func(format string, args ...any) { a.note(format, args...) }}
		if !strings.EqualFold(a.Getenv(EnvShareNotify), "off") {
			opt.Notify = shareNotify
		}
		sharelink.Register(v, s, opt)
		return nil
	}})
	remoteCommands = append(remoteCommands, func(a *App) *cobra.Command { return a.shareCmd() })
}

func (a *App) shareCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "share",
		Short: "Share secrets through a link that you approve with Touch ID",
		Long: `Share one or more secrets, or a whole environment, with someone else.

"share create" prints a link and a password. Send them through different
channels. The recipient opens the link (served by mac-secrets serve), types the
password and their name, and gets a 6-digit code. Their request waits until you
approve it here or in the admin UI; approving always asks for Touch ID, even
while the environment is unlocked. The values are then encrypted to the
recipient's browser, delivered once, and the link is used up.

Listing, denying and revoking never prompt.`,
	}
	cmd.AddCommand(a.shareCreateCmd(), a.shareLsCmd(), a.shareApproveCmd(), a.shareDenyCmd(), a.shareRevokeCmd())
	return cmd
}

// shareOrigin picks the public origin for a new link: the flag, the
// environment variable, then the origin mac-secrets serve last ran with.
func (a *App) shareOrigin(v *vault.Vault, flag string) (string, error) {
	if flag != "" {
		return flag, nil
	}
	if env := a.Getenv(EnvPublicURL); env != "" {
		return env, nil
	}
	saved, ok, err := v.Store.GetMeta(store.MetaShareOrigin)
	if err != nil {
		return "", err
	}
	if !ok || saved == "" {
		return "", errors.New("no public URL yet: pass --public-url, set " + EnvPublicURL + ", or run mac-secrets serve --public-url once")
	}
	return saved, nil
}

func shareTarget(sh store.Share) string {
	if sh.WholeEnv {
		return sh.Env.Path() + " (all)"
	}
	return sh.Env.Path() + ": " + strings.Join(sh.Names, ", ")
}

func (a *App) shareCreateCmd() *cobra.Command {
	var all bool
	var label, publicURL string
	var expires time.Duration
	var uses int
	cmd := &cobra.Command{
		Use:   "create [NAME...]",
		Short: "Create a share link and password (no prompt)",
		Long: `Create a link for the named secrets, or with --all for the whole selected
environment (the secrets it holds when you approve). Nothing is revealed until
you approve a request with Touch ID. Neither the link nor the password is
stored, so copy them now.`,
		Example: `  mac-secrets share create API_KEY --label alice
  mac-secrets -p myapp/staging share create --all --expires 2h`,
		ValidArgsFunction: a.completeSecrets,
		RunE: func(cmd *cobra.Command, args []string) error {
			if all == (len(args) > 0) {
				return errors.New("name the secrets to share, or use --all for the whole environment")
			}
			v, env, err := a.target()
			if err != nil {
				return err
			}
			origin, err := a.shareOrigin(v, publicURL)
			if err != nil {
				return err
			}
			link, err := v.CreateShare(env, vault.ShareOptions{Names: args, WholeEnv: all, Label: label, TTL: expires, MaxUses: uses, Origin: origin})
			if err != nil {
				return err
			}
			sh := link.Share
			usesText := "one use"
			if sh.MaxUses > 1 {
				usesText = fmt.Sprintf("%d uses, each approved separately", sh.MaxUses)
			}
			a.printf("Link:      %s\nPassword:  %s\n", link.URL, link.Password)
			a.printf("Shares:    %s\n", shareTarget(sh))
			a.printf("Expires:   %s (%s)\n", fmtTime(sh.ExpiresAt), usesText)
			a.note("Send the link and the password through different channels.")
			a.note("Requests wait for you: mac-secrets share ls, then mac-secrets share approve <request>.")
			return nil
		},
	}
	f := cmd.Flags()
	f.BoolVar(&all, "all", false, "share the whole environment (resolved when you approve)")
	f.StringVar(&label, "label", "", "who the link is for, shown to you and the recipient")
	f.DurationVar(&expires, "expires", vault.DefaultShareTTL, "link lifetime, from 1m to 168h")
	f.IntVar(&uses, "uses", 1, fmt.Sprintf("how many requests can be approved (1-%d)", vault.MaxShareUses))
	f.StringVar(&publicURL, "public-url", "", "origin of mac-secrets serve (default: "+EnvPublicURL+", then the last serve origin)")
	return cmd
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

func (a *App) shareLsCmd() *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List share links and requests waiting for approval (no prompt)",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := a.Vault()
			if err != nil {
				return err
			}
			shares, err := v.Store.ListShares(all)
			if err != nil {
				return err
			}
			pending, err := v.Store.ListShareRequests(store.ShareRequestFilter{PendingOnly: true})
			if err != nil {
				return err
			}
			now := v.Store.Now()
			if len(pending) > 0 {
				byID := map[string]store.Share{}
				for _, sh := range shares {
					byID[sh.ID] = sh
				}
				a.note("Waiting for approval")
				tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
				fmt.Fprintln(tw, "REQUEST\tFROM\tCODE\tSHARES\tASKED\tIP")
				for _, r := range pending {
					sh, ok := byID[r.ShareID]
					if !ok {
						sh, _ = v.Store.GetShare(r.ShareID)
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", shortID(r.ID), displayText(r.Requester), r.Code, shareTarget(sh), fmtTime(r.CreatedAt), r.ClientIP)
				}
				if err := tw.Flush(); err != nil {
					return err
				}
				a.note("Approve with: mac-secrets share approve <request>  (compare the code with the recipient)")
			}
			if len(shares) == 0 {
				if all {
					a.note("No share links")
				} else {
					a.note("No active share links (use --all for used, expired and revoked ones)")
				}
				return nil
			}
			if len(pending) > 0 {
				a.note("")
			}
			a.note("Share links")
			tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tSHARES\tLABEL\tSTATE\tUSES\tEXPIRES")
			for _, sh := range shares {
				label := displayText(sh.Label)
				if label == "" {
					label = "-"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d/%d\t%s\n", shortID(sh.ID), shareTarget(sh), label, sh.State(now), sh.Uses, sh.MaxUses, fmtTime(sh.ExpiresAt))
			}
			return tw.Flush()
		},
	}
	cmd.Flags().BoolVarP(&all, "all", "a", false, "include used, expired and revoked links")
	return cmd
}

// displayText keeps remote-supplied text from driving the terminal.
func displayText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

func (a *App) shareApproveCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "approve REQUEST",
		Short: "Approve a share request with Touch ID and deliver it",
		Long: `Approve a waiting request (its id or the first characters shown by share ls).
Check that its code matches the one the recipient sees before you approve.
This always asks for Touch ID, even while the environment is unlocked.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := a.Vault()
			if err != nil {
				return err
			}
			r, err := v.Store.FindShareRequest(args[0])
			if err != nil {
				return err
			}
			if r, err = v.ApproveShareRequest(r.ID); err != nil {
				return err
			}
			a.printf("Approved %s for %s (code %s): %s\n", shortID(r.ID), displayText(r.Requester), r.Code, strings.Join(r.Names, ", "))
			a.note("Their page picks it up within seconds; the encrypted copy is deleted once collected or after %s.", store.ShareRequestTTL)
			return nil
		},
	}
}

func (a *App) shareDenyCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "deny REQUEST",
		Short: "Deny a waiting share request (no prompt)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := a.Vault()
			if err != nil {
				return err
			}
			r, err := v.Store.FindShareRequest(args[0])
			if err != nil {
				return err
			}
			if err := v.DenyShareRequest(r.ID); err != nil {
				return err
			}
			a.printf("Denied %s from %s\n", shortID(r.ID), displayText(r.Requester))
			return nil
		},
	}
}

func (a *App) shareRevokeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "revoke SHARE",
		Short: "Stop a share link now (no prompt)",
		Long: `Revoke a link: it stops working, waiting requests are canceled and any
approved but uncollected delivery is deleted. Values already delivered stay
with the recipient; rotate them if that matters.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := a.Vault()
			if err != nil {
				return err
			}
			sh, err := v.Store.FindShare(args[0])
			if err != nil {
				return err
			}
			if sh, err = v.RevokeShare(sh.ID); err != nil {
				return err
			}
			a.printf("Revoked %s (%s)\n", shortID(sh.ID), shareTarget(sh))
			return nil
		},
	}
}
