package cli

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/brianineza/mac-secrets/internal/oneshot"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
	"github.com/brianineza/mac-secrets/internal/web"
	"github.com/spf13/cobra"
)

func openBrowser(url string) error { return exec.Command("open", url).Run() }

func (a *App) uiCmd() *cobra.Command {
	var port int
	var noOpen bool
	var idle time.Duration
	var shareTunnel string
	cmd := &cobra.Command{Use: "ui", Short: "Open the local web UI", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if port < 0 || port > 65535 {
			return fmt.Errorf("port must be between 0 and 65535")
		}
		if idle < 0 {
			return fmt.Errorf("idle-timeout must not be negative")
		}
		clearAfter := 45 * time.Second
		if raw := a.Getenv(EnvClipTime); raw != "" {
			var err error
			clearAfter, err = time.ParseDuration(raw)
			if err != nil || clearAfter < 0 {
				return fmt.Errorf("invalid %s duration", EnvClipTime)
			}
		}
		v, err := a.Vault()
		if err != nil {
			return err
		}
		listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			return err
		}
		defer listener.Close()
		project, env, err := a.selection()
		if err != nil {
			return err
		}
		path, err := a.resolvedDBPath()
		if err != nil {
			return err
		}
		shares, err := a.uiShares(v, shareTunnel)
		if err != nil {
			return err
		}
		defer shares.Close() // closing the UI revokes its live shares
		server, err := web.New(v, web.Config{DBPath: path, Project: project, Env: env, Clipboard: a.Clipboard, LaunchClipboardClear: a.LaunchClipboardClear, ClearAfter: clearAfter, LookupEnv: a.lookupEnv, Shares: shares}, "http://"+listener.Addr().String())
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if _, err := fmt.Fprintln(a.Stderr, server.LoginURL()); err != nil {
			return err
		}
		if !noOpen {
			if a.OpenBrowser == nil {
				return fmt.Errorf("browser opener is unavailable; use --no-open")
			}
			if err := a.OpenBrowser(server.LoginURL()); err != nil {
				a.note("Could not open browser: %v. Open the link above.", err)
			}
		}
		return server.Run(ctx, listener, idle)
	}}
	cmd.Flags().IntVar(&port, "port", 0, "loopback port (0 selects a random port)")
	cmd.Flags().BoolVar(&noOpen, "no-open", false, "print the login link without opening a browser")
	cmd.Flags().StringVar(&shareTunnel, "share-tunnel", "cloudflare", "tunnel for share links made in the UI (cloudflare or none for local links)")
	cmd.Flags().DurationVar(&idle, "idle-timeout", 15*time.Minute, "stop after no requests for this duration (0 disables)")
	return cmd
}

// uiShares runs the web UI's share links through Cloudflare quick tunnels and
// records them in the audit log like the share command does.
func (a *App) uiShares(v *vault.Vault, kind string) (*oneshot.Manager, error) {
	tunnel, err := a.shareTunnel(kind)
	if err != nil {
		return nil, err
	}
	return &oneshot.Manager{
		Options: oneshot.Options{Tunnel: tunnel, Page: oneshot.Page(), KeepAwake: a.KeepAwake, Now: a.Now},
		OnEvent: func(l oneshot.Label, e oneshot.Event) {
			env := store.Env{Project: l.Project, Name: l.Env}
			switch e.Kind {
			case oneshot.EventReady:
				v.Store.LogEvent(store.ActionShareCreate, env, l.Name, "web UI, "+kind)
			case oneshot.EventClaimed:
				v.Store.LogEvent(store.ActionShareClaim, env, l.Name, "from "+e.IP)
			case oneshot.EventClosed:
				detail := string(e.Reason)
				if e.Err != nil && e.Reason == oneshot.ReasonFailed {
					detail += ": " + e.Err.Error()
				}
				v.Store.LogEvent(store.ActionShareClose, env, l.Name, detail)
			}
		},
	}, nil
}
