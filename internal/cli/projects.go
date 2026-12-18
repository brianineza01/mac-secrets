package cli

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"

	"github.com/spf13/cobra"
)

func (a *App) projectCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "project",
		Aliases: []string{"projects"},
		Short:   "Create, list and remove projects",
	}

	var envs []string
	add := &cobra.Command{
		Use:     "add <name>",
		Aliases: []string{"create"},
		Short:   "Create a project (with a \"default\" environment unless -E is given)",
		Example: `  mac-secrets project add myapp -E dev -E staging -E prod`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := a.Vault()
			if err != nil {
				return err
			}
			p, err := v.Store.CreateProject(args[0], envs)
			if err != nil {
				return err
			}
			list, _ := v.Store.ListEnvs(p.Name)
			var names []string
			for _, e := range list {
				names = append(names, e.Name)
			}
			a.note("Created project %q with environments: %s", p.Name, strings.Join(names, ", "))
			return nil
		},
	}
	add.Flags().StringSliceVarP(&envs, "environment", "E", nil, "environments to create (repeatable or comma-separated)")

	ls := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List projects",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := a.Vault()
			if err != nil {
				return err
			}
			ps, err := v.Store.ListProjects()
			if err != nil {
				return err
			}
			if !a.StdoutTTY {
				for _, p := range ps {
					a.printf("%s\n", p.Name)
				}
				return nil
			}
			cur, _ := v.Current()
			tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "\tPROJECT\tENVIRONMENTS\tCREATED")
			for _, p := range ps {
				mark := ""
				if p.Name == cur.Project {
					mark = "*"
				}
				envs, _ := v.Store.ListEnvs(p.Name)
				var names []string
				for _, e := range envs {
					names = append(names, e.Name)
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", mark, p.Name, strings.Join(names, ", "), fmtTime(p.CreatedAt))
			}
			return tw.Flush()
		},
	}

	var force bool
	rm := &cobra.Command{
		Use:               "rm <name>",
		Aliases:           []string{"remove", "delete"},
		Short:             "Remove a project, its environments and secrets",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeProjects,
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := a.Vault()
			if err != nil {
				return err
			}
			envs, err := v.Store.ListEnvs(args[0])
			if err != nil {
				return err
			}
			n := 0
			for _, e := range envs {
				n += e.SecretCount
			}
			if n > 0 && !force {
				return fmt.Errorf("project %q still holds %d secret(s); pass --force to remove them too", args[0], n)
			}
			if err := v.RemoveProject(args[0]); err != nil {
				return err
			}
			a.note("Removed project %q (%d secret(s))", args[0], n)
			return nil
		},
	}
	rm.Flags().BoolVarP(&force, "force", "f", false, "remove even if it still holds secrets")

	cmd.AddCommand(add, ls, rm)
	return cmd
}

// envProject opens the vault and returns the project env commands act on.
func (a *App) envProject() (string, error) {
	v, err := a.Vault()
	if err != nil {
		return "", err
	}
	if p, _ := a.selections(); p != "" {
		return p, nil
	}
	cur, err := v.Current()
	if err != nil {
		return "", err
	}
	if cur.Project == "" {
		return "", fmt.Errorf(`no project selected: run "mac-secrets use <project>" or pass --project`)
	}
	return cur.Project, nil
}

func (a *App) envCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "env",
		Aliases: []string{"envs", "environment"},
		Short:   "Create, list and remove environments of a project",
	}

	add := &cobra.Command{
		Use:     "add <name>...",
		Aliases: []string{"create"},
		Short:   "Create environments in the selected project",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			project, err := a.envProject()
			if err != nil {
				return err
			}
			for _, name := range args {
				e, err := a.vault.Store.CreateEnv(project, name)
				if err != nil {
					return err
				}
				a.note("Created environment %s", e.Path())
			}
			return nil
		},
	}

	var all bool
	ls := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List environments of the selected project (or --all)",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			project := ""
			if !all {
				var err error
				if project, err = a.envProject(); err != nil {
					return err
				}
			}
			v, err := a.Vault()
			if err != nil {
				return err
			}
			envs, err := v.Store.ListEnvs(project)
			if err != nil {
				return err
			}
			if !a.StdoutTTY {
				for _, e := range envs {
					if all {
						a.printf("%s\n", e.Path())
					} else {
						a.printf("%s\n", e.Name)
					}
				}
				return nil
			}
			cur, _ := v.Current()
			tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "\tENVIRONMENT\tSECRETS\tCREATED\tPOLICY\tUNLOCKED")
			for _, e := range envs {
				mark := ""
				if e.Project == cur.Project && e.Name == cur.Env {
					mark = "*"
				}
				until, err := v.UnlockedUntil(e)
				if err != nil {
					return err
				}
				unlocked := "-"
				if until != nil {
					unlocked = "until " + until.Local().Format("15:04:05")
				}
				fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\n", mark, e.Path(), e.SecretCount, fmtTime(e.CreatedAt), store.FormatUnlockPolicy(e.UnlockTTLSeconds), unlocked)
			}
			return tw.Flush()
		},
	}
	ls.Flags().BoolVar(&all, "all", false, "list environments of every project")

	var force bool
	rm := &cobra.Command{
		Use:               "rm <name>",
		Aliases:           []string{"remove", "delete"},
		Short:             "Remove an environment and its secrets",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeEnvs,
		RunE: func(cmd *cobra.Command, args []string) error {
			project, err := a.envProject()
			if err != nil {
				return err
			}
			e, err := a.vault.Store.GetEnv(project, args[0])
			if err != nil {
				return err
			}
			if e.SecretCount > 0 && !force {
				return fmt.Errorf("environment %s still holds %d secret(s); pass --force to remove them too", e.Path(), e.SecretCount)
			}
			if err := a.vault.RemoveEnv(project, e.Name); err != nil {
				return err
			}
			a.note("Removed environment %s (%d secret(s))", e.Path(), e.SecretCount)
			return nil
		},
	}
	rm.Flags().BoolVarP(&force, "force", "f", false, "remove even if it still holds secrets")

	cmd.AddCommand(add, ls, rm, a.envPolicyCmd())
	return cmd
}

func (a *App) useCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "use <project>[/<env>] [env]",
		Short: "Switch the current project and environment",
		Long: `Save the default project and environment for later commands.

If no environment is given, the current environment name is kept when the
project has one with that name, or the project's only environment is used.
Override per command with -p/-e or MAC_SECRETS_PROJECT/MAC_SECRETS_ENV.`,
		Example: `  mac-secrets use myapp dev
  mac-secrets use myapp/prod`,
		Args: cobra.RangeArgs(1, 2),
		ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			if len(args) == 0 {
				return a.completeProjects(cmd, args, toComplete)
			}
			a.project = args[0]
			return a.completeEnvs(cmd, args, toComplete)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := a.Vault()
			if err != nil {
				return err
			}
			project, env, _ := strings.Cut(args[0], "/")
			if len(args) == 2 {
				env = args[1]
			}
			e, err := v.Use(project, env)
			if err != nil {
				return err
			}
			a.note("Now using %s", e.Path())
			return nil
		},
	}
}

func (a *App) statusCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "status",
		Aliases: []string{"context", "doctor"},
		Short:   "Show the database, current context, master key and auth availability",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := a.resolvedDBPath()
			if err != nil {
				return err
			}
			v, err := a.Vault()
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintf(tw, "Database:\t%s\n", path)

			cur, _ := v.Current()
			saved := "(none)"
			if cur.Project != "" {
				saved = cur.Project + "/" + cur.Env
			}
			fmt.Fprintf(tw, "Saved context:\t%s\n", saved)
			if _, envs, err := a.targets(); err != nil {
				fmt.Fprintf(tw, "Active:\t%s\n", err)
			} else {
				for _, env := range envs {
					if err := a.printActive(tw, v, env); err != nil {
						return err
					}
				}
			}

			if session := a.Getenv(EnvSession); session != "" {
				if injected := a.Getenv(EnvInjected); injected != "" || environmentHas(a.Environ(), EnvInjected) {
					fmt.Fprintf(tw, "Session:\t%s (%d injected)\n", session, len(strings.Fields(injected)))
				} else {
					fmt.Fprintf(tw, "Session:\t%s\n", session)
				}
			}
			total, _ := v.Store.CountSecrets()
			fmt.Fprintf(tw, "Secrets (all projects):\t%d\n", total)

			service := a.Getenv(EnvService)
			if service == "" {
				service = "mac-secrets"
			}
			id, _ := v.KeyID()
			if id == "" {
				fmt.Fprintf(tw, "Master key:\tnot created yet (created on first add, or run \"mac-secrets init\")\n")
			} else {
				fmt.Fprintf(tw, "Master key:\tKeychain service %q, account %q\n", service, id)
			}

			st, err := a.Auth.Status()
			switch {
			case err != nil:
				fmt.Fprintf(tw, "Authentication:\terror: %v\n", err)
			case !st.Available:
				fmt.Fprintf(tw, "Authentication:\tunavailable: %s\n", st.Detail)
			case st.Biometry != "":
				fmt.Fprintf(tw, "Authentication:\t%s, with password fallback\n", st.Biometry)
			default:
				fmt.Fprintf(tw, "Authentication:\taccount password (no biometrics available)\n")
			}
			return tw.Flush()
		},
	}
}

func (a *App) initCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "Create the database and its master key in the Keychain",
		Long: `Create the database and the master key in your login Keychain.

This is optional: both are created automatically on first use.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := a.resolvedDBPath()
			if err != nil {
				return err
			}
			v, err := a.Vault()
			if err != nil {
				return err
			}
			id, created, err := v.Init()
			if err != nil {
				return err
			}
			if created {
				a.note("Created master key %q in the login Keychain", id)
			} else {
				a.note("Master key %q already exists", id)
			}
			a.note("Database: %s", path)
			return nil
		},
	}
}

// printActive writes one selected environment's status rows.
func (a *App) printActive(tw io.Writer, v *vault.Vault, env store.Env) error {
	fmt.Fprintf(tw, "Active:\t%s (%d secret(s))\n", env.Path(), env.SecretCount)
	fmt.Fprintf(tw, "Unlock policy:\t%s\n", store.FormatUnlockPolicy(env.UnlockTTLSeconds))
	until, err := v.UnlockedUntil(env)
	if err != nil {
		return err
	}
	unlocked := "-"
	if until != nil {
		unlocked = until.Local().Format(time.RFC3339)
	}
	fmt.Fprintf(tw, "Unlocked until:\t%s\n", unlocked)
	if b, err := v.Store.GetAWSSSOBinding(env); err == nil {
		fmt.Fprintf(tw, "AWS SSO:\t%s (account %s, role %s, region %s)\n", b.SessionName, b.AccountID, b.RoleName, b.Region)
	}
	return nil
}
