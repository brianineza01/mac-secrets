package cli

import (
	"errors"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/brianineza/mac-secrets/internal/store"
)

// NewRootCmd builds the command tree bound to app.
func NewRootCmd(app *App) *cobra.Command {
	root := &cobra.Command{
		Use:   "mac-secrets",
		Short: "Secrets manager for macOS, unlocked with Touch ID",
		Long: `mac-secrets stores secrets per project and environment in an encrypted
SQLite database. The encryption key lives in your login Keychain, and every
environment defaults to Touch ID or your password on every read. Timed unlock
policies can allow reads without another prompt until the grant expires.

Listing names, hints and history never prompts.`,
		Example: `  mac-secrets add API_KEY                 # prompts for the value
  pbpaste | mac-secrets add TOKEN         # value from stdin
  mac-secrets add DB_PASS -g -l 40        # generate a random value
  mac-secrets show API_KEY
  mac-secrets cp API_KEY
  mac-secrets ls
  mac-secrets project add myapp -E dev -E staging -E prod
  mac-secrets use myapp dev
  mac-secrets -e prod run -- ./server     # inject secrets as env vars`,
		Version:           Version,
		SilenceUsage:      true,
		SilenceErrors:     true,
		CompletionOptions: cobra.CompletionOptions{HiddenDefaultCmd: false},
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			app.beginAudit(cmd)
			app.syncBefore(cmd)
		},
		PersistentPostRun: func(cmd *cobra.Command, args []string) { app.syncAfter(cmd) },
	}
	root.SetIn(app.Stdin)
	root.SetOut(app.Stdout)
	root.SetErr(app.Stderr)

	pf := root.PersistentFlags()
	pf.StringVarP(&app.project, "project", "p", "", "project to use (or project/env; env: "+EnvProject+")")
	pf.StringSliceVarP(&app.env, "env", "e", nil, "environment to use; repeat or comma-separate to layer several, later wins (<env> or <project>/<env>; env: "+EnvEnv+")")
	pf.StringVar(&app.dbPath, "db", "", "database path (env: "+EnvDB+")")
	root.RegisterFlagCompletionFunc("project", app.completeProjects)
	root.RegisterFlagCompletionFunc("env", app.completeEnvs)

	root.AddGroup(
		&cobra.Group{ID: "secrets", Title: "Secrets:"},
		&cobra.Group{ID: "context", Title: "Projects and environments:"},
	)
	for _, c := range []*cobra.Command{
		app.addCmd(), app.updateCmd(), app.setCmd(), app.showCmd(), app.cpCmd(), app.shareCmd(), app.receiveCmd(),
		app.rmCmd(), app.renameCmd(), app.lsCmd(), app.historyCmd(), app.exportCmd(), app.importCmd(), app.runCmd(),
		app.generateCmd(), app.shellCmd(), app.hookCmd(), app.injectCmd(), app.ejectCmd(), app.awsSSOCmd(),
	} {
		c.GroupID = "secrets"
		root.AddCommand(c)
	}
	for _, c := range []*cobra.Command{app.projectCmd(), app.envCmd(), app.useCmd(), app.statusCmd(), app.initCmd(), app.unlockCmd(), app.lockCmd()} {
		c.GroupID = "context"
		root.AddCommand(c)
	}
	root.AddGroup(&cobra.Group{ID: "sync", Title: "Sync between Macs:"})
	for _, c := range []*cobra.Command{app.syncCmd(), app.keyCmd()} {
		c.GroupID = "sync"
		root.AddCommand(c)
	}
	root.AddCommand(app.uiCmd(), app.clipboardClearCmd(), app.injectScriptCmd())
	return root
}

// FormatError turns internal errors into CLI messages.
func FormatError(err error) string {
	msg := capitalize(err.Error())
	if errors.Is(err, store.ErrExists) || errors.Is(err, store.ErrNotFound) {
		msg += "."
	}
	return msg
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// ---- completion ----

func (a *App) completeSecrets(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	_, envs, err := a.targets()
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var out []string
	for _, env := range envs {
		secs, _ := a.vault.Store.ListSecrets(env, false)
		for _, s := range secs {
			if !slices.Contains(out, s.Name) {
				out = append(out, s.Name)
			}
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func (a *App) completeProjects(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	v, err := a.Vault()
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	ps, _ := v.Store.ListProjects()
	var out []string
	for _, p := range ps {
		out = append(out, p.Name)
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func (a *App) completeEnvs(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	v, err := a.Vault()
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	p, _ := a.selections()
	if p == "" {
		cur, _ := v.Current()
		p = cur.Project
	}
	// -e takes a comma-separated list whose entries may be project/env.
	head, last := "", toComplete
	if i := strings.LastIndex(toComplete, ","); i >= 0 {
		head, last = toComplete[:i+1], toComplete[i+1:]
	}
	if project, _, ok := strings.Cut(last, "/"); ok {
		p, head = project, head+project+"/"
	}
	envs, _ := v.Store.ListEnvs(p)
	var out []string
	for _, e := range envs {
		out = append(out, head+e.Name)
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}
