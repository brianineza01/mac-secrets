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
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/brianineza/mac-secrets/internal/oneshot"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
)

type shareLink struct {
	URL       string    `json:"url"`
	Password  string    `json:"password"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (a *App) shareCmd() *cobra.Command {
	var ttl time.Duration
	var attempts int
	var tunnelKind, note string
	var noPassword, asJSON bool
	cmd := &cobra.Command{
		Use:               "share <key>",
		Short:             "Share one secret through a short-lived, single-use link",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeFirstSecret,
		RunE: func(cmd *cobra.Command, args []string) error {
			if ttl <= 0 || ttl > oneshot.MaxTTL {
				return errors.New("--expires must be greater than zero and at most 24h")
			}
			if attempts < 1 || attempts > oneshot.MaxMaxAttempts {
				return fmt.Errorf("--attempts must be between 1 and %d", oneshot.MaxMaxAttempts)
			}
			tunnel, err := a.shareTunnel(tunnelKind)
			if err != nil {
				return err
			}

			key := args[0]
			if !store.ValidName(key) {
				return invalidKeyError()
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			v, env, err := a.target()
			if err != nil {
				return err
			}
			values, err := v.Reveal(env, []string{key}, "share")
			if err != nil {
				return err
			}
			value := values[key]
			sealed, err := oneshot.Seal(oneshot.Payload{Name: key, Value: value, Note: note}, !noPassword)
			clear(value)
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
			logEvent := func(action, detail string) {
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
						createErr = v.Store.LogEvent(store.ActionShareCreate, env, key, createDetail)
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

			link := shareLink{URL: share.URL, Password: share.Password, ExpiresAt: share.ExpiresAt}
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
	flags.DurationVar(&ttl, "expires", oneshot.DefaultTTL, "how long the link stays open (maximum 24h)")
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
	var save bool
	var name string
	cmd := &cobra.Command{
		Use:               "receive <link>",
		Short:             "Open and decrypt a single-use share link locally",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, args []string) error {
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
				// Check before claiming: a claimed link can't be opened again.
				if name != "" {
					if _, err := v.Store.GetSecret(env, name); err == nil {
						return fmt.Errorf("secret %q in %s: %w", name, env.Path(), store.ErrExists)
					} else if !errors.Is(err, store.ErrNotFound) {
						return err
					}
				}
			}

			payload, err := a.receiveShare(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			defer clear(payload.Value)

			if save {
				targetName := name
				if targetName == "" {
					targetName = payload.Name
				}
				if err := v.Add(env, targetName, payload.Value, vault.Options{}); err != nil {
					// The link is used up now, so don't lose the value.
					a.Stdout.Write(payload.Value)
					if a.StdoutTTY {
						io.WriteString(a.Stdout, "\n")
					}
					return fmt.Errorf("not saved (the value is printed above; the link is used up): %w", err)
				}
			} else {
				if _, err := a.Stdout.Write(payload.Value); err != nil {
					return err
				}
				if a.StdoutTTY {
					if _, err := io.WriteString(a.Stdout, "\n"); err != nil {
						return err
					}
				}
			}
			a.note("Received %q", payload.Name)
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
	cmd.Flags().BoolVar(&save, "save", false, "add the received secret to the selected environment")
	cmd.Flags().StringVar(&name, "as", "", "store under this name (requires --save)")
	return cmd
}

func (a *App) receiveShare(ctx context.Context, link string) (oneshot.Payload, error) {
	receiver := oneshot.Receiver{}
	payload, err := receiver.Receive(ctx, link, "")
	if !errors.Is(err, oneshot.ErrPasswordRequired) {
		return payload, err
	}

	if !a.StdinTTY {
		line, readErr := bufio.NewReader(a.Stdin).ReadBytes('\n')
		defer clear(line)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return oneshot.Payload{}, fmt.Errorf("read share password: %w", readErr)
		}
		return receiver.Receive(ctx, link, strings.TrimRight(string(line), "\r\n"))
	}

	for {
		password, readErr := a.ReadPassword("Password: ")
		if readErr != nil {
			clear(password)
			return oneshot.Payload{}, fmt.Errorf("read share password: %w", readErr)
		}
		payload, err = receiver.Receive(ctx, link, string(password))
		clear(password)
		if !errors.Is(err, oneshot.ErrWrongKey) {
			return payload, err
		}
		info, inspectErr := receiver.Inspect(ctx, link)
		if inspectErr != nil || info.AttemptsLeft <= 0 {
			return payload, err
		}
		a.note("%s", capitalize(err.Error()))
	}
}
