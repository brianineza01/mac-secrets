package cli

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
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
	var idle, tabTimeout time.Duration
	var shareTunnel string
	cmd := &cobra.Command{Use: "ui", Short: "Open the local web UI", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if port < 0 || port > 65535 {
			return fmt.Errorf("port must be between 0 and 65535")
		}
		if idle < 0 {
			return fmt.Errorf("idle-timeout must not be negative")
		}
		if tabTimeout < 0 {
			return fmt.Errorf("tab-timeout must not be negative")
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
		vaultMu := &sync.Mutex{}
		shares, closeShares, err := a.uiShares(v, shareTunnel, vaultMu)
		if err != nil {
			return err
		}
		defer closeShares() // revoke shares, then drain their ordered audit writes
		transport := "cloudflared"
		if shareTunnel == "none" {
			transport = "none"
		}
		config := web.Config{DBPath: path, Project: project, Env: env, Clipboard: a.Clipboard, LaunchClipboardClear: a.LaunchClipboardClear, ClearAfter: clearAfter, TabTimeout: tabTimeout, LookupEnv: a.lookupEnv, Shares: shares, ShareTunnel: transport, VaultMutex: vaultMu, Receiver: oneshot.Receiver{AllowLoopback: shareTunnel == "none" || a.Getenv("MAC_SECRETS_ALLOW_LOCAL_SHARE") == "1"}}
		if a.audit != nil {
			config.Audit = *a.audit
		}
		if e, err := a.engine(); err == nil {
			config.Sync = e
		}
		server, err := web.New(v, config, "http://"+listener.Addr().String())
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
	cmd.Flags().DurationVar(&tabTimeout, "tab-timeout", 2*time.Minute, "warn, then close a browser tab left untouched for this duration (0 disables)")
	return cmd
}

// uiShares runs the web UI's share links through Cloudflare quick tunnels and
// records them in the audit log like the share command does.
func (a *App) uiShares(v *vault.Vault, kind string, vaultMu *sync.Mutex) (*oneshot.Manager, func(), error) {
	tunnel, err := a.shareTunnel(kind)
	if err != nil {
		return nil, nil, err
	}
	type auditEvent struct {
		label oneshot.Label
		event oneshot.Event
	}
	queue := make(chan auditEvent, 256)
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		for job := range queue {
			l, e := job.label, job.event
			vaultMu.Lock()
			env := store.Env{Project: l.Project, Name: l.Env}
			logEvent := func(action, detail string) {
				key := l.Name
				if l.AllEnv || l.Count > 1 {
					key = ""
					scope := fmt.Sprintf("%d secrets (%s)", l.Count, strings.Join(l.Names, ", "))
					if l.AllEnv {
						scope = "all " + scope
					}
					detail = scope + ", " + detail
				}
				if err := v.Store.LogEvent(action, env, key, detail); err != nil {
					a.note("Could not write %s to the audit log", action)
				}
			}
			ip := e.IP
			if net.ParseIP(ip) == nil {
				ip = "unknown address"
			}
			switch e.Kind {
			case oneshot.EventReady:
				logEvent(store.ActionShareCreate, "web UI, "+kind)
			case oneshot.EventClaimed:
				logEvent(store.ActionShareClaim, "from "+ip)
			case oneshot.EventClosed:
				detail := string(e.Reason)
				if e.Err != nil && e.Reason == oneshot.ReasonFailed {
					detail += ": share transport failed (details redacted)"
				}
				logEvent(store.ActionShareClose, detail)
			}
			vaultMu.Unlock()
		}
	}()
	var queueMu sync.Mutex
	var queueClosed bool
	m := &oneshot.Manager{
		Options: oneshot.Options{Tunnel: tunnel, Page: oneshot.Page(), KeepAwake: a.KeepAwake, Now: a.Now},
		OnEvent: func(l oneshot.Label, e oneshot.Event) {
			switch e.Kind {
			case oneshot.EventReady, oneshot.EventClaimed, oneshot.EventClosed:
				queueMu.Lock()
				if !queueClosed {
					queue <- auditEvent{label: l, event: e}
				}
				queueMu.Unlock()
			}
		},
	}
	var once sync.Once
	return m, func() {
		once.Do(func() {
			m.Close()
			queueMu.Lock()
			queueClosed = true
			close(queue)
			queueMu.Unlock()
			<-drained
		})
	}, nil
}
