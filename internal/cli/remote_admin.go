package cli

import (
	"errors"
	"fmt"
	"strconv"
	"text/tabwriter"
	"time"

	"github.com/brianineza/mac-secrets/internal/public"
	"github.com/brianineza/mac-secrets/internal/remote"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
	"github.com/spf13/cobra"
)

// Owner-side remote access: passkeys for the browser, devices for machines
// like a VPS, and the per-environment switch. Served by `mac-secrets serve`.

func init() {
	publicFeatures = append(publicFeatures, PublicFeature{Name: "remote", Register: func(a *App, v *vault.Vault, s *public.Server) error {
		if err := v.Store.SetMeta(store.MetaPublicURL, s.Origin()); err != nil {
			return err
		}
		_, err := remote.Register(v, s, a.Now)
		return err
	}})
	remoteCommands = append(remoteCommands, (*App).passkeyCmd, (*App).deviceCmd, (*App).remoteCmd)
}

// publicURL is the origin links are printed for: the flag, the environment
// variable, or what serve last used.
func (a *App) publicURL(v *vault.Vault, flag string) (string, error) {
	raw := flag
	if raw == "" {
		raw = a.Getenv(EnvPublicURL)
	}
	if raw == "" {
		saved, _, err := v.Store.GetMeta(store.MetaPublicURL)
		if err != nil {
			return "", err
		}
		raw = saved
	}
	if raw == "" {
		return "", errors.New("no public URL yet: pass --public-url or start mac-secrets serve once")
	}
	origin, _, _, err := public.ParseOrigin(raw)
	return origin, err
}

func (a *App) envRemoteCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "remote [on|off]",
		Short: "Show or change whether the selected environment allows remote access",
		Long: `Remote access lets your passkeys (in a browser) and enrolled devices read
this environment through mac-secrets serve. Turning it on asks for Touch ID;
turning it off never does. Devices can only read environments with a timed
unlock policy, and only while they are unlocked.`,
		Args:      cobra.MaximumNArgs(1),
		ValidArgs: []string{"on", "off"},
		RunE: func(cmd *cobra.Command, args []string) error {
			v, env, err := a.target()
			if err != nil {
				return err
			}
			if len(args) == 1 {
				switch args[0] {
				case "on", "off":
				default:
					return fmt.Errorf("expected on or off, got %q", args[0])
				}
				if err := v.SetRemoteAccess(env, args[0] == "on"); err != nil {
					return err
				}
			}
			on, err := v.RemoteEnabled(env)
			if err != nil {
				return err
			}
			state := "off"
			if on {
				state = "on"
			}
			_, err = fmt.Fprintln(a.Stdout, state)
			return err
		},
	}
}

func (a *App) passkeyCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "passkey", Aliases: []string{"passkeys"}, Short: "Manage passkeys for remote access in a browser"}
	var name, url string
	add := &cobra.Command{
		Use:   "add",
		Short: "Create a one-time link (10 minutes) that adds a passkey",
		Long: `Asks for Touch ID, then prints a link on the public URL. Open it on the
phone or computer that should hold the passkey; mac-secrets serve must be
running behind your tunnel.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := a.Vault()
			if err != nil {
				return err
			}
			origin, err := a.publicURL(v, url)
			if err != nil {
				return err
			}
			token, en, err := v.InvitePasskey(name)
			if err != nil {
				return err
			}
			a.note("Open this link within 10 minutes (until %s) to add passkey %q:", en.ExpiresAt.Local().Format("15:04"), en.Name)
			_, err = fmt.Fprintf(a.Stdout, "%s/r/enroll#%s\n", origin, token)
			return err
		},
	}
	add.Flags().StringVarP(&name, "name", "n", "passkey", "label for this passkey, e.g. iphone")
	add.Flags().StringVar(&url, "public-url", "", "public origin (default: "+EnvPublicURL+" or the one serve last used)")

	ls := &cobra.Command{Use: "ls", Aliases: []string{"list"}, Short: "List passkeys", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		v, err := a.Vault()
		if err != nil {
			return err
		}
		ra, err := v.RemoteAuth()
		if err != nil {
			return err
		}
		keys, err := v.Store.ListPasskeys(ra)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tSITE\tPRF\tADDED\tLAST USED\tSTATE")
		for _, p := range keys {
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", p.ID, p.Name, p.RPID, yesNo(p.PRF), fmtTime(p.CreatedAt), fmtTimePtr(p.LastUsedAt), state(p.Valid, p.RevokedAt))
		}
		return tw.Flush()
	}}

	rm := &cobra.Command{Use: "rm <id>", Aliases: []string{"revoke", "remove"}, Short: "Revoke a passkey (no prompt; signs it out)", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		v, err := a.Vault()
		if err != nil {
			return err
		}
		id, err := strconv.ParseInt(args[0], 10, 64)
		if err != nil {
			return fmt.Errorf("passkey id must be a number (see mac-secrets passkey ls)")
		}
		if err := v.Store.RevokePasskey(id); err != nil {
			return err
		}
		a.note("Revoked passkey %d", id)
		return nil
	}}
	cmd.AddCommand(add, ls, rm)
	return cmd
}

func (a *App) deviceCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "device", Aliases: []string{"devices"}, Short: "Manage devices (e.g. a VPS) that read secrets remotely"}
	var name, url string
	var envs []string
	var ttl time.Duration
	add := &cobra.Command{
		Use:   "add",
		Short: "Create a one-time enrollment (15 minutes) for a device",
		Long: `Asks for Touch ID, then prints the command to run on the device. The
device may read only the --env environments, only while each allows remote
access (env remote on), has a timed unlock policy and is unlocked.`,
		Example: `  mac-secrets device add --name vps --env myapp/ai
  # then on the VPS:
  mac-secrets remote enroll https://secrets.example.com <token>`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := a.Vault()
			if err != nil {
				return err
			}
			origin, err := a.publicURL(v, url)
			if err != nil {
				return err
			}
			if len(envs) == 0 {
				_, env, err := a.target()
				if err != nil {
					return err
				}
				envs = []string{env.Path()}
			}
			var scopes []store.Env
			for _, raw := range envs {
				p, e, ok := cutPath(raw)
				if !ok {
					return fmt.Errorf("--env must be project/env, got %q", raw)
				}
				env, err := v.Store.GetEnv(p, e)
				if err != nil {
					return err
				}
				scopes = append(scopes, env)
			}
			token, en, err := v.InviteDevice(name, scopes, ttl)
			if err != nil {
				return err
			}
			for _, env := range scopes {
				if on, _ := v.RemoteEnabled(env); !on {
					a.note("Note: %s does not allow remote access yet: mac-secrets -p %s env remote on", env.Path(), env.Path())
				}
				if env.UnlockTTLSeconds == 0 {
					a.note("Note: %s asks for Touch ID on every read, so the device cannot read it: mac-secrets -p %s env policy --unlock timed", env.Path(), env.Path())
				}
			}
			a.note("Run this on the device within 15 minutes (until %s):", en.ExpiresAt.Local().Format("15:04"))
			_, err = fmt.Fprintf(a.Stdout, "mac-secrets remote enroll %s %s\n", origin, token)
			return err
		},
	}
	add.Flags().StringVarP(&name, "name", "n", "device", "label for the device, e.g. vps")
	add.Flags().StringSliceVar(&envs, "env", nil, "project/env the device may read (repeatable; default: the selected environment)")
	add.Flags().DurationVar(&ttl, "expires", vault.DefaultDeviceTTL, "how long the device stays enrolled (1h to 8760h)")
	add.Flags().StringVar(&url, "public-url", "", "public origin (default: "+EnvPublicURL+" or the one serve last used)")

	ls := &cobra.Command{Use: "ls", Aliases: []string{"list"}, Short: "List devices", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		v, err := a.Vault()
		if err != nil {
			return err
		}
		ra, err := v.RemoteAuth()
		if err != nil {
			return err
		}
		devices, err := v.Store.ListDevices(ra)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tREADS\tADDED\tEXPIRES\tLAST USED\tSTATE")
		for _, d := range devices {
			paths := ""
			for i, s := range d.Scopes {
				if i > 0 {
					paths += ","
				}
				paths += s.Path()
			}
			st := state(d.Valid, d.RevokedAt)
			if st == "invalid" && d.RevokedAt == nil && !time.Now().Before(d.ExpiresAt) {
				st = "expired"
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", d.ID, d.Name, paths, fmtTime(d.CreatedAt), fmtTime(d.ExpiresAt), fmtTimePtr(d.LastUsedAt), st)
		}
		return tw.Flush()
	}}

	rm := &cobra.Command{Use: "rm <id>", Aliases: []string{"revoke", "remove"}, Short: "Revoke a device (no prompt)", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		v, err := a.Vault()
		if err != nil {
			return err
		}
		id, err := strconv.ParseInt(args[0], 10, 64)
		if err != nil {
			return fmt.Errorf("device id must be a number (see mac-secrets device ls)")
		}
		if err := v.Store.RevokeDevice(id); err != nil {
			return err
		}
		a.note("Revoked device %d", id)
		return nil
	}}
	cmd.AddCommand(add, ls, rm)
	return cmd
}

func cutPath(s string) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			return s[:i], s[i+1:], i > 0 && i < len(s)-1
		}
	}
	return "", "", false
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func fmtTimePtr(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return fmtTime(*t)
}

func state(valid bool, revoked *time.Time) string {
	switch {
	case revoked != nil:
		return "revoked"
	case valid:
		return "active"
	default:
		return "invalid"
	}
}
