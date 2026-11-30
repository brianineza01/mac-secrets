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
			var p, e string
			if len(args) != 0 {
				project, _ := a.selections()
				p, e, err = splitEntry(project, args[0])
			} else {
				p, e, err = a.selection()
			}
			if err != nil {
				return err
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
	cmd := &cobra.Command{Use: "unlock", Short: "Authenticate once to unlock the selected environments for reads", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("for") && duration == "" {
				return fmt.Errorf("--for requires a duration")
			}
			v, envs, err := a.targets()
			if err != nil {
				return err
			}
			unlocked, err := v.UnlockMany(envs, duration)
			if err != nil {
				return err
			}
			for _, u := range unlocked {
				if _, err := fmt.Fprintf(a.Stdout, "Unlocked %s until %s\n", u.Env.Path(), u.Until.Local().Format(time.RFC3339)); err != nil {
					return err
				}
			}
			return nil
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
			var locked []string
			if all {
				if locked, err = v.Lock(nil); err != nil {
					return err
				}
			} else {
				_, envs, err := a.targets()
				if err != nil {
					return err
				}
				for _, e := range envs {
					paths, err := v.Lock(&e)
					if err != nil {
						return err
					}
					locked = append(locked, paths...)
				}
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
