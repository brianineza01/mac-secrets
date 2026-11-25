package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/brianineza/mac-secrets/internal/remote"
	"github.com/spf13/cobra"
)

// Device side: `mac-secrets remote ...` runs on a machine without the vault
// (a VPS, Linux included) and reads through the Mac's public listener.

// EnvRemoteConfig overrides where the device identity is stored.
const EnvRemoteConfig = "MAC_SECRETS_REMOTE_CONFIG"

func (a *App) remoteConfigPath() (string, error) {
	if p := a.Getenv(EnvRemoteConfig); p != "" {
		return p, nil
	}
	return remote.DefaultConfigPath()
}

func (a *App) remoteClient() (*remote.Client, error) {
	path, err := a.remoteConfigPath()
	if err != nil {
		return nil, err
	}
	cfg, err := remote.LoadConfig(path)
	if err != nil {
		return nil, err
	}
	c := remote.NewClient(cfg)
	if a.Now != nil {
		c.Now = a.Now
	}
	// A Cloudflare Access service token can come from the environment
	// instead of the config file.
	if id, secret := a.Getenv("CF_ACCESS_CLIENT_ID"), a.Getenv("CF_ACCESS_CLIENT_SECRET"); id != "" && secret != "" {
		c.ExtraHeaders = map[string]string{"CF-Access-Client-Id": id, "CF-Access-Client-Secret": secret}
	}
	return c, nil
}

// remoteTarget picks project/env from -p/-e (or their variables), else the
// device's only scope.
func (a *App) remoteTarget(c *remote.Client) (string, string, error) {
	p, e := a.selection()
	if p != "" && e != "" {
		return p, e, nil
	}
	if p == "" && e == "" && len(c.Config.Scopes) == 1 {
		project, env, _ := strings.Cut(c.Config.Scopes[0], "/")
		return project, env, nil
	}
	return "", "", fmt.Errorf("choose an environment with -p project/env (this device may read: %s)", strings.Join(c.Config.Scopes, ", "))
}

func parseHeaders(raw []string) (map[string]string, error) {
	out := map[string]string{}
	for _, h := range raw {
		k, v, ok := strings.Cut(h, ":")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || k == "" || strings.ContainsAny(k, " \r\n") || strings.ContainsAny(v, "\r\n") {
			return nil, fmt.Errorf("--header must look like 'Name: value', got %q", h)
		}
		out[k] = v
	}
	return out, nil
}

func (a *App) remoteCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "remote",
		Short: "Read secrets from your Mac on another machine (e.g. a VPS)",
		Long: `Run these on an enrolled device. The Mac must run mac-secrets serve behind a
tunnel. Values are encrypted to this device's key end to end, so the tunnel
only sees ciphertext. Reads work while the environment is unlocked: unlock it
on the Mac (mac-secrets unlock) or from a browser with a passkey.`,
	}

	var headers []string
	var force bool
	enroll := &cobra.Command{
		Use:   "enroll <public-url> <token>",
		Short: "Enroll this machine with a token from mac-secrets device add",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := a.remoteConfigPath()
			if err != nil {
				return err
			}
			if !force {
				if _, err := remote.LoadConfig(path); err == nil {
					return fmt.Errorf("already enrolled (%s); pass --force to replace it", path)
				}
			}
			h, err := parseHeaders(headers)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), time.Minute)
			defer cancel()
			cfg, err := remote.Enroll(ctx, args[0], args[1], h)
			if err != nil {
				return err
			}
			if err := cfg.Save(path); err != nil {
				return err
			}
			a.note("Enrolled as device %q (#%d) until %s; may read %s", cfg.Name, cfg.DeviceID, cfg.ExpiresAt.Local().Format("2006-01-02"), strings.Join(cfg.Scopes, ", "))
			a.note("Identity saved to %s", path)
			return nil
		},
	}
	enroll.Flags().StringArrayVar(&headers, "header", nil, "extra header for every request, e.g. 'CF-Access-Client-Id: …' (repeatable)")
	enroll.Flags().BoolVar(&force, "force", false, "replace an existing enrollment")

	status := &cobra.Command{Use: "status", Short: "Show this device and whether each environment is readable", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		c, err := a.remoteClient()
		if err != nil {
			return err
		}
		envs, err := c.Envs(cmd.Context())
		if err != nil {
			return err
		}
		a.printf("Device %q (#%d) at %s, enrolled until %s\n", c.Config.Name, c.Config.DeviceID, c.Config.URL, c.Config.ExpiresAt.Local().Format("2006-01-02"))
		tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ENVIRONMENT\tSECRETS\tSTATUS")
		for _, e := range envs {
			st := map[string]string{
				"ready":    "readable",
				"locked":   "locked (unlock on the Mac or with a passkey)",
				"always":   "needs Touch ID on every read (set a timed policy)",
				"disabled": "remote access off (env remote on)",
				"missing":  "removed or re-created on the Mac",
			}[e.Status]
			if e.Status == "ready" && e.UnlockedUntil != nil {
				st += " until " + e.UnlockedUntil.Local().Format("15:04")
			}
			fmt.Fprintf(tw, "%s/%s\t%d\t%s\n", e.Project, e.Name, e.SecretCount, st)
		}
		return tw.Flush()
	}}

	ls := &cobra.Command{Use: "ls", Aliases: []string{"list"}, Short: "List secret names in an environment", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		c, err := a.remoteClient()
		if err != nil {
			return err
		}
		p, e, err := a.remoteTarget(c)
		if err != nil {
			return err
		}
		list, err := c.Secrets(cmd.Context(), p, e)
		if err != nil {
			return err
		}
		if !a.StdoutTTY {
			for _, s := range list {
				a.printf("%s\n", s.Name)
			}
			return nil
		}
		tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tHINT\tUPDATED")
		for _, s := range list {
			hint := "-"
			if s.Hint != "" {
				hint = s.Hint + "…"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\n", s.Name, hint, fmtTime(s.UpdatedAt))
		}
		return tw.Flush()
	}}

	show := &cobra.Command{Use: "show <name>", Short: "Print one secret's value", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		c, err := a.remoteClient()
		if err != nil {
			return err
		}
		p, e, err := a.remoteTarget(c)
		if err != nil {
			return err
		}
		vals, err := c.Reveal(cmd.Context(), p, e, args)
		if err != nil {
			return err
		}
		val, ok := vals[args[0]]
		if !ok {
			return errors.New("secret not returned")
		}
		if _, err := a.Stdout.Write(val); err != nil {
			return err
		}
		if a.StdoutTTY {
			fmt.Fprintln(a.Stdout)
		}
		return nil
	}}

	var keys []string
	var prefix string
	var lower, tf bool
	run := &cobra.Command{
		Use:     "run [flags] -- <command> [args]...",
		Short:   "Run a command with an environment's secrets as env vars",
		Example: `  mac-secrets remote -p myapp/ai run -- claude`,
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := a.LookPath(args[0])
			if err != nil {
				return err
			}
			c, err := a.remoteClient()
			if err != nil {
				return err
			}
			p, e, err := a.remoteTarget(c)
			if err != nil {
				return err
			}
			vals, err := c.Reveal(cmd.Context(), p, e, keys)
			if err != nil {
				return err
			}
			pairs, err := a.mapSecrets(vals, prefix, lower, tf, func(name string) bool {
				return (prefix == "" && !lower) || shellIdent.MatchString(name)
			}, "environment variable")
			if err != nil {
				return err
			}
			return a.Exec(path, args, mergeEnvironment(a.Environ(), pairs))
		},
	}
	run.Flags().StringSliceVarP(&keys, "key", "k", nil, "only inject these keys (default: all)")
	run.Flags().StringVar(&prefix, "prefix", "", "prepend this to each variable name (after --lowercase)")
	run.Flags().BoolVar(&lower, "lowercase", false, "lowercase names before applying --prefix")
	run.Flags().BoolVar(&tf, "tf", false, "also add TF_VAR_ copies of lowercase secret names")

	cmd.AddCommand(enroll, status, ls, show, run)
	return cmd
}
