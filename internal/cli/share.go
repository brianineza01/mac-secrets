package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/brianineza/mac-secrets/internal/dotenv"
	"github.com/brianineza/mac-secrets/internal/oneshot"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
)

type shareLink struct {
	URL       string    `json:"url"`
	Password  string    `json:"password"`
	ExpiresAt time.Time `json:"expires_at"`
	Count     int       `json:"count"`
	Names     []string  `json:"names"`
}

func (a *App) shareCmd() *cobra.Command {
	var ttl time.Duration
	var attempts int
	var tunnelKind, note string
	var noPassword, asJSON, all bool
	cmd := &cobra.Command{
		Use:               "share [key...]",
		Short:             "Share secrets through a short-lived, single-use link",
		Args:              cobra.ArbitraryArgs,
		ValidArgsFunction: a.completeFirstSecret,
		RunE: func(cmd *cobra.Command, args []string) error {
			if ttl < time.Second || ttl > oneshot.MaxTTL {
				return errors.New("--expires must be at least 1s and at most 24h")
			}
			if utf8.RuneCountInString(note) > oneshot.MaxNoteRunes {
				return errors.New("--note must be at most 500 characters")
			}
			if attempts < 1 || attempts > oneshot.MaxMaxAttempts {
				return fmt.Errorf("--attempts must be between 1 and %d", oneshot.MaxMaxAttempts)
			}
			tunnel, err := a.shareTunnel(tunnelKind)
			if err != nil {
				return err
			}

			if all == (len(args) > 0) {
				return errors.New("provide one or more keys, or --all without keys")
			}
			names := slices.Clone(args)
			seen := make(map[string]bool, len(names))
			for _, name := range names {
				if !store.ValidName(name) {
					return invalidKeyError()
				}
				if seen[name] {
					return fmt.Errorf("duplicate key %q", name)
				}
				seen[name] = true
			}
			if len(names) > oneshot.MaxBundleSecrets {
				return fmt.Errorf("cannot share more than %d secrets", oneshot.MaxBundleSecrets)
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			v, env, err := a.target()
			if err != nil {
				return err
			}
			if all {
				secrets, err := v.Store.ListSecrets(env, false)
				if err != nil {
					return err
				}
				if len(secrets) == 0 {
					return fmt.Errorf("no secrets in %s", env.Path())
				}
				if len(secrets) > oneshot.MaxBundleSecrets {
					return fmt.Errorf("cannot share more than %d secrets", oneshot.MaxBundleSecrets)
				}
				names = nil
			}
			values, err := v.RevealForced(env, names, "share")
			if err != nil {
				return err
			}
			defer func() {
				for _, value := range values {
					clear(value)
				}
			}()
			if all {
				for name := range values {
					names = append(names, name)
				}
				slices.Sort(names)
				if len(names) == 0 {
					return fmt.Errorf("no secrets in %s", env.Path())
				}
			}
			payload := oneshot.Payload{Note: note}
			key := ""
			if !all && len(names) == 1 {
				key = names[0]
				payload.Name, payload.Value = key, values[key]
			} else {
				for _, name := range names {
					payload.Secrets = append(payload.Secrets, oneshot.SecretItem{Name: name, Value: values[name]})
				}
				if all {
					payload.Title = oneshot.TruncateTitle(env.Path())
				}
			}
			sealed, err := oneshot.Seal(payload, !noPassword)
			payload.Clear()
			if err != nil {
				return err
			}
			if ctx.Err() != nil {
				return errors.New("share cancelled")
			}

			if tunnelKind == "cloudflare" {
				a.note("Opening a Cloudflare quick tunnel…")
			}
			duration := ttl.String()
			if ttl%time.Second == 0 {
				duration = store.FormatUnlockPolicy(int(ttl / time.Second))
			}
			passwordMode := "password"
			if noPassword {
				passwordMode = "no password"
			}
			createDetail := fmt.Sprintf("expires in %s, %s, %s", duration, passwordMode, tunnelKind)
			redactions := []string{sealed.Key, "[redacted]", sealed.ID, "[redacted]"}
			if sealed.Password != "" {
				redactions = append(redactions, sealed.Password, "[redacted]")
			}
			redact := strings.NewReplacer(redactions...)

			var mu sync.Mutex
			var createErr error
			auditDetail := func(detail string) string {
				if key != "" {
					return detail
				}
				scope := fmt.Sprintf("%d secrets (%s)", len(names), strings.Join(names, ", "))
				if all {
					scope = "all " + scope
				}
				return scope + ", " + detail
			}
			logEvent := func(action, detail string) {
				detail = auditDetail(detail)
				if err := v.Store.LogEvent(action, env, key, detail); err != nil {
					a.note("Could not write %s to the audit log", action)
				}
			}
			share, err := oneshot.Start(ctx, sealed, oneshot.Options{
				TTL:         ttl,
				MaxAttempts: attempts,
				Tunnel:      tunnel,
				Page:        oneshot.Page(),
				KeepAwake:   a.KeepAwake,
				Now:         a.Now,
				OnEvent: func(event oneshot.Event) {
					mu.Lock()
					defer mu.Unlock()

					ip := event.IP
					if net.ParseIP(ip) == nil {
						ip = "unknown address"
					}
					switch event.Kind {
					case oneshot.EventReady:
						createErr = v.Store.LogEvent(store.ActionShareCreate, env, key, auditDetail(createDetail))
					case oneshot.EventVisited:
						a.note("Link opened from %s", ip)
					case oneshot.EventWrong:
						a.note("Wrong password from %s (%d attempts left)", ip, event.AttemptsLeft)
					case oneshot.EventClaimed:
						a.note("Secret sent to %s", ip)
						logEvent(store.ActionShareClaim, "from "+ip)
					case oneshot.EventClosed:
						a.note("Share closed (%s)", event.Reason)
						detail := string(event.Reason)
						if event.Reason == oneshot.ReasonFailed && event.Err != nil {
							detail += ": " + redact.Replace(event.Err.Error())
						}
						logEvent(store.ActionShareClose, detail)
					}
				},
			})
			if err != nil {
				if ctx.Err() != nil {
					return errors.New("share cancelled")
				}
				return fmt.Errorf("start share: %w", err)
			}
			defer func() {
				share.Revoke()
				<-share.Done()
			}()
			// Start emits Ready synchronously before returning.
			if createErr != nil {
				return fmt.Errorf("record share creation: %w", createErr)
			}
			if ctx.Err() != nil {
				return errors.New("share cancelled")
			}

			link := shareLink{URL: share.URL, Password: share.Password, ExpiresAt: share.ExpiresAt, Count: len(names), Names: names}
			if !asJSON {
				if all {
					a.note("Sharing all %d secrets from %s", len(names), env.Path())
				} else {
					a.note("Sharing %d secrets from %s", len(names), env.Path())
				}
			}
			mu.Lock()
			err = link.print(a.Stdout, asJSON, duration)
			mu.Unlock()
			if err != nil {
				return err
			}

			select {
			case <-share.Done():
			case <-ctx.Done():
				share.Revoke()
				<-share.Done()
			}
			reason, err := share.Result()
			switch {
			case reason.Shared():
				return nil
			case reason == oneshot.ReasonExpired:
				return errors.New("the link expired before anyone opened it")
			case reason == oneshot.ReasonBurned:
				return errors.New("too many wrong passwords; the link was destroyed")
			case reason == oneshot.ReasonRevoked:
				return errors.New("share cancelled")
			case err != nil:
				return fmt.Errorf("share failed: %w", err)
			default:
				return fmt.Errorf("share closed: %s", reason)
			}
		},
	}
	flags := cmd.Flags()
	flags.BoolVar(&all, "all", false, "share all secrets in the selected environment")
	flags.DurationVar(&ttl, "expires", oneshot.DefaultTTL, "how long the link stays open (1s–24h)")
	flags.BoolVar(&noPassword, "no-password", false, "share with the link alone")
	flags.IntVar(&attempts, "attempts", oneshot.DefaultMaxAttempts, "wrong passwords allowed before the link is destroyed (1–20)")
	flags.StringVar(&tunnelKind, "tunnel", "cloudflare", "tunnel to use (cloudflare or none for a local link)")
	flags.StringVar(&note, "note", "", "encrypted note to show the recipient")
	flags.BoolVar(&asJSON, "json", false, "print the link, password and expiry as JSON")
	return cmd
}

func (link shareLink) print(w io.Writer, asJSON bool, duration string) error {
	if asJSON {
		return json.NewEncoder(w).Encode(link)
	}
	var text strings.Builder
	fmt.Fprintf(&text, "Link:      %s\n", link.URL)
	if link.Password != "" {
		fmt.Fprintf(&text, "Password:  %s     (send this through a different channel than the link)\n", link.Password)
	}
	fmt.Fprintf(&text, "Expires:   %s (in %s), or as soon as it is opened\n", link.ExpiresAt.Local().Format("15:04"), duration)
	_, err := io.WriteString(w, text.String())
	return err
}

func (a *App) shareTunnel(kind string) (oneshot.Tunnel, error) {
	var tunnel oneshot.Tunnel
	switch kind {
	case "cloudflare":
		tunnel = oneshot.Cloudflared{}
	case "none":
		tunnel = oneshot.Local{}
	default:
		return nil, fmt.Errorf("unknown --tunnel %q: use cloudflare or none", kind)
	}
	if a.NewTunnel != nil {
		return a.NewTunnel(kind)
	}
	return tunnel, nil
}

func keepShareAwake() func() {
	if runtime.GOOS != "darwin" {
		return nil
	}
	cmd := exec.Command("/usr/bin/caffeinate", "-i", "-w", strconv.Itoa(os.Getpid()))
	if err := cmd.Start(); err != nil {
		return nil
	}
	return func() {
		cmd.Process.Kill()
		cmd.Wait()
	}
}

func (a *App) receiveCmd() *cobra.Command {
	var save, allowLocal, overwrite bool
	var name string
	cmd := &cobra.Command{
		Use:               "receive [link|-]",
		Short:             "Open and decrypt a single-use share link locally",
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, args []string) error {
			if overwrite && !save {
				return errors.New("--overwrite requires --save")
			}
			var v *vault.Vault
			var env store.Env
			if cmd.Flags().Changed("as") {
				if !save {
					return errors.New("--as requires --save")
				}
				if !store.ValidName(name) {
					return invalidKeyError()
				}
			}
			if save {
				var err error
				v, env, err = a.target()
				if err != nil {
					return err
				}
			}
			input := bufio.NewReader(a.Stdin)
			link := ""
			if len(args) > 0 {
				link = args[0]
			}
			if link == "" || link == "-" {
				line, err := input.ReadString('\n')
				if err != nil && !errors.Is(err, io.EOF) {
					return fmt.Errorf("read share link: %w", err)
				}
				link = strings.TrimSpace(line)
			}
			claimed, err := a.receiveShare(cmd.Context(), link, allowLocal || a.Getenv("MAC_SECRETS_ALLOW_LOCAL_SHARE") == "1", input)
			if err != nil {
				return err
			}
			payload := claimed.Payload
			defer claimed.Payload.Clear()
			items := payload.Items()
			bundle := payload.IsBundle() || len(items) > 1
			finish := func(f func(context.Context) error) error {
				cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(cmd.Context()), 5*time.Second)
				defer cancel()
				return f(cleanupCtx)
			}
			release := func() {
				if err := finish(claimed.Release); err != nil {
					if errors.Is(err, oneshot.ErrGone) {
						a.note("The share expired before it could be released; the link is now closed and the secret was not printed (--save)")
					} else {
						a.note("Could not release the share; the link may now be closed and the secret was not printed (--save)")
					}
				}
			}

			if bundle && cmd.Flags().Changed("as") {
				release()
				return errors.New("--as can only be used with a single-secret share")
			}
			savedNames := make([]string, 0, len(items))
			if save {
				invalid, conflicts := []string{}, []string{}
				for _, item := range items {
					targetName := item.Name
					if !bundle && name != "" {
						targetName = name
					}
					savedNames = append(savedNames, targetName)
					if !store.ValidName(targetName) {
						invalid = append(invalid, targetName)
						continue
					}
					if !overwrite {
						if _, err := v.Store.GetSecret(env, targetName); err == nil {
							conflicts = append(conflicts, targetName)
						} else if !errors.Is(err, store.ErrNotFound) {
							release()
							return err
						}
					}
				}
				if len(invalid) > 0 {
					release()
					return fmt.Errorf("invalid secret names: %q", invalid)
				}
				if len(conflicts) > 0 {
					release()
					return fmt.Errorf("not saved; secrets already exist in %s: %s; use --overwrite, a different -p/-e, or --as <new-name> for a single secret: %w", env.Path(), strings.Join(conflicts, ", "), store.ErrExists)
				}
				entries := make([]vault.ImportEntry, len(items))
				for i, item := range items {
					entries[i] = vault.ImportEntry{Name: savedNames[i], Value: item.Value}
				}
				if _, err := v.Import(env, entries, vault.ImportOptions{Overwrite: overwrite}); err != nil {
					release()
					return fmt.Errorf("not saved: %w", err)
				}
			} else {
				output := payload.Value
				if bundle {
					entries := make([]dotenv.Entry, 0, len(items))
					for _, item := range items {
						if !store.ValidName(item.Name) {
							release()
							return fmt.Errorf("invalid secret name %q; cannot format as dotenv", item.Name)
						}
						if !utf8.Valid(item.Value) || strings.ContainsRune(string(item.Value), 0) {
							release()
							return fmt.Errorf("cannot print binary secret %q as dotenv; use --save", item.Name)
						}
						entries = append(entries, dotenv.Entry{Key: item.Name, Value: string(item.Value)})
					}
					output = dotenv.Format(entries)
					defer clear(output)
				}
				n, err := a.Stdout.Write(output)
				if err == nil && n != len(output) {
					err = io.ErrShortWrite
				}
				if err != nil {
					release()
					return err
				}
				if a.StdoutTTY && !bundle {
					if _, err := io.WriteString(a.Stdout, "\n"); err != nil {
						release()
						return err
					}
				}
			}
			if err := finish(claimed.Ack); err != nil {
				a.note("Received successfully, but closure confirmation could not be verified with the sender; the share will close automatically shortly")
			}

			if bundle {
				if save {
					a.note("Saved %d secrets to %s: %s", len(items), env.Path(), strings.Join(savedNames, ", "))
				} else {
					a.note("Received %d secrets", len(items))
				}
			} else {
				a.note("Received %q", payload.Name)
			}
			if payload.Note != "" {
				note := strings.Map(func(r rune) rune {
					if unicode.IsPrint(r) || r == '\n' || r == '\t' {
						return r
					}
					return -1
				}, payload.Note)
				a.note("%s", note)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&allowLocal, "allow-local", false, "allow loopback share links (also MAC_SECRETS_ALLOW_LOCAL_SHARE=1)")
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "overwrite existing secrets (requires --save)")
	cmd.Flags().BoolVar(&save, "save", false, "add received secrets to the selected environment")
	cmd.Flags().StringVar(&name, "as", "", "store under this name (requires --save)")
	return cmd
}

func (a *App) receiveShare(ctx context.Context, link string, allowLocal bool, input *bufio.Reader) (*oneshot.Claimed, error) {
	receiver := oneshot.Receiver{AllowLoopback: allowLocal}
	payload, err := receiver.Claim(ctx, link, "")
	if !errors.Is(err, oneshot.ErrPasswordRequired) {
		return payload, err
	}

	if !a.StdinTTY {
		line, readErr := input.ReadBytes('\n')
		defer clear(line)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, fmt.Errorf("read share password: %w", readErr)
		}
		return receiver.Claim(ctx, link, strings.TrimRight(string(line), "\r\n"))
	}

	for {
		password, readErr := a.ReadPassword("Password: ")
		if readErr != nil {
			clear(password)
			return nil, fmt.Errorf("read share password: %w", readErr)
		}
		payload, err = receiver.Claim(ctx, link, string(password))
		clear(password)
		if !errors.Is(err, oneshot.ErrWrongKey) {
			return payload, err
		}
		var claimErr *oneshot.ClaimError
		if !errors.As(err, &claimErr) || claimErr.Code != "wrong_password" || claimErr.Burned || claimErr.AttemptsLeft <= 0 {
			return payload, err
		}
		a.note("%s", capitalize(err.Error()))
	}
}
