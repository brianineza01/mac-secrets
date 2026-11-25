package cli

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/brianineza/mac-secrets/internal/public"
	"github.com/brianineza/mac-secrets/internal/vault"
	"github.com/spf13/cobra"
)

// PublicFeature mounts one feature's routes on the public listener. Features
// register from init() in their own file (serve_<feature>.go), so features
// developed in parallel never edit the same lines.
type PublicFeature struct {
	Name     string
	Register func(a *App, v *vault.Vault, s *public.Server) error
}

var publicFeatures []PublicFeature

// remoteCommands are extra top-level commands in the "Remote access and
// sharing" help group, also registered from init().
var remoteCommands []func(*App) *cobra.Command

func (a *App) serveCmd() *cobra.Command {
	var publicURL, listen, ipHeader string
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Serve remote access and share links for a tunnel",
		Long: `Runs the public listener on a loopback address for a tunnel such as
Cloudflare Tunnel or Tailscale Serve to expose under --public-url. It
never serves the admin UI. Keep it running (for example with launchd).`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if publicURL == "" {
				publicURL = a.Getenv(EnvPublicURL)
			}
			if publicURL == "" {
				return errors.New("--public-url is required (or set " + EnvPublicURL + ")")
			}
			host, _, err := net.SplitHostPort(listen)
			if err != nil {
				return fmt.Errorf("--listen: %w", err)
			}
			if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
				return errors.New("--listen must be a loopback address; expose it through a tunnel")
			}
			v, err := a.Vault()
			if err != nil {
				return err
			}
			srv, err := public.New(public.Config{PublicURL: publicURL, ClientIPHeader: ipHeader, Now: a.Now})
			if err != nil {
				return err
			}
			var names []string
			for _, f := range publicFeatures {
				if err := f.Register(a, v, srv); err != nil {
					return fmt.Errorf("%s: %w", f.Name, err)
				}
				names = append(names, f.Name)
			}
			listener, err := net.Listen("tcp", listen)
			if err != nil {
				return err
			}
			defer listener.Close()
			a.note("Serving %s on http://%s (features: %v)", srv.Origin(), listener.Addr(), names)
			a.note("Point your tunnel at http://%s; only %s is answered.", listener.Addr(), srv.Origin())
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return srv.Run(ctx, listener)
		},
	}
	f := cmd.Flags()
	f.StringVar(&publicURL, "public-url", "", "origin the tunnel serves, e.g. https://secrets.example.com (env: "+EnvPublicURL+")")
	f.StringVar(&listen, "listen", "127.0.0.1:8787", "loopback address for the tunnel to connect to")
	f.StringVar(&ipHeader, "client-ip-header", "CF-Connecting-IP", "header carrying the visitor's IP from the tunnel (empty: use the peer address)")
	return cmd
}
