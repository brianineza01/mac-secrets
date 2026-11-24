package cli

import (
	"fmt"
	"time"

	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/spf13/cobra"
)

func (a *App) envPolicyCmd() *cobra.Command {
	var unlock string
	cmd := &cobra.Command{Use: "policy [env]", Short: "Show or change an environment's read unlock policy", Args: cobra.MaximumNArgs(1), ValidArgsFunction: a.completeEnvs,
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := a.Vault()
			if err != nil {
				return err
			}
			p, e := a.selection()
			if len(args) != 0 {
				e = args[0]
			}
			env, err := v.Resolve(p, e)
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("unlock") {
				env, err = v.SetUnlockPolicy(env, unlock)
				if err != nil {
					return err
				}
			}
			_, err = fmt.Fprintln(a.Stdout, store.FormatUnlockPolicy(env.UnlockTTLSeconds))
			return err
		}}
	cmd.Flags().StringVar(&unlock, "unlock", "", "always (Touch ID on every read), timed (4h), or a duration from 1m to 24h")
	return cmd
}

func (a *App) unlockCmd() *cobra.Command {
	var duration string
	cmd := &cobra.Command{Use: "unlock", Short: "Authenticate to unlock the selected environment for reads", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("for") && duration == "" {
				return fmt.Errorf("--for requires a duration")
			}
			v, env, err := a.target()
			if err != nil {
				return err
			}
			until, err := v.Unlock(env, duration)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(a.Stdout, "Unlocked %s until %s\n", env.Path(), until.Local().Format(time.RFC3339))
			return err
		}}
	cmd.Flags().StringVar(&duration, "for", "", "duration (defaults to the environment's policy)")
	return cmd
}

func (a *App) lockCmd() *cobra.Command {
	var all bool
	cmd := &cobra.Command{Use: "lock", Short: "Revoke read unlocks without authentication", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := a.Vault()
			if err != nil {
				return err
			}
			var env *store.Env
			if !all {
				_, e, err := a.target()
				if err != nil {
					return err
				}
				env = &e
			}
			locked, err := v.Lock(env)
			if err != nil {
				return err
			}
			if len(locked) == 0 {
				_, err = fmt.Fprintln(a.Stdout, "Nothing was unlocked")
				return err
			}
			for _, path := range locked {
				if _, err := fmt.Fprintln(a.Stdout, "Locked "+path); err != nil {
					return err
				}
			}
			return nil
		}}
	cmd.Flags().BoolVar(&all, "all", false, "lock every environment")
	return cmd
}
