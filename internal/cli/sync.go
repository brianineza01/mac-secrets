package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/brianineza/mac-secrets/internal/keychain"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
	"github.com/brianineza/mac-secrets/internal/vaultsync"
)

// How long a command waits for the network around its own work. The agent
// does the rest in the background.
const (
	pullBudget  = 2 * time.Second
	pushBudget  = 4 * time.Second
	agentPeriod = 60 * time.Second
)

func (a *App) engine() (*vaultsync.Engine, error) {
	v, err := a.Vault()
	if err != nil {
		return nil, err
	}
	path, err := a.resolvedDBPath()
	if err != nil {
		return nil, err
	}
	return &vaultsync.Engine{Vault: v, NewBucket: a.NewBucket, LockPath: path + ".sync.lock"}, nil
}

// ---- input ----

// readLine reads one line, prompting on a terminal.
func (a *App) readLine(prompt string) (string, error) {
	if a.lines == nil {
		a.lines = bufio.NewReader(a.Stdin)
	}
	if a.StdinTTY {
		fmt.Fprint(a.Stderr, prompt)
	}
	line, err := a.lines.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		if errors.Is(err, io.EOF) {
			return "", nil
		}
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// readSecretLine reads one line without echo on a terminal.
func (a *App) readSecretLine(prompt string) (string, error) {
	if a.StdinTTY {
		b, err := a.ReadPassword(prompt)
		return strings.TrimSpace(string(b)), err
	}
	return a.readLine(prompt)
}

func (a *App) require(value *string, prompt, flag string) error {
	if *value != "" {
		return nil
	}
	if !a.StdinTTY {
		return fmt.Errorf("%s is required: pass %s", strings.TrimSuffix(strings.ToLower(prompt), ": "), flag)
	}
	v, err := a.readLine(prompt)
	if err != nil {
		return err
	}
	if v == "" {
		return fmt.Errorf("%s is required", strings.TrimSuffix(strings.ToLower(prompt), ": "))
	}
	*value = v
	return nil
}

// ---- automatic sync around commands ----

// noSync lists top-level commands that never pull or push around
// themselves: sync and key manage it, and the rest don't use the vault or
// run unattended.
var noSync = map[string]bool{"sync": true, "key": true, "generate": true, "help": true, "completion": true,
	"__complete": true, "clipboard-clear": true, "inject-script": true, "hook": true, "ui": true}

func topCommand(cmd *cobra.Command) string {
	for cmd.HasParent() && cmd.Parent().HasParent() {
		cmd = cmd.Parent()
	}
	return cmd.Name()
}

// syncBefore applies other Macs' changes before a command runs, within a
// short budget. Failures are left for "sync status" and the agent.
func (a *App) syncBefore(cmd *cobra.Command) {
	// receive promises not to read any configuration unless it saves.
	if top := topCommand(cmd); noSync[top] || top == "receive" {
		return
	}
	path, err := a.resolvedDBPath()
	if err != nil {
		return
	}
	if _, err := os.Stat(path); err != nil {
		return // don't create a database just to look for sync settings
	}
	e, err := a.engine()
	if err != nil {
		return
	}
	if on, _ := e.Enabled(); !on {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), pullBudget)
	defer cancel()
	e.Pull(ctx)
}

// syncAfter uploads what the command changed.
func (a *App) syncAfter(cmd *cobra.Command) {
	if a.vault == nil || noSync[topCommand(cmd)] {
		return
	}
	if on, _ := a.vault.Store.SyncEnabled(); !on {
		return
	}
	if p, err := a.vault.Store.SyncPending(); err != nil || p.Total() == 0 {
		return
	}
	e, err := a.engine()
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), pushBudget)
	defer cancel()
	e.Push(ctx)
}

// ---- commands ----

func (a *App) syncCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Keep this vault in step with your other Macs",
		Long: `Sync keeps this vault in step with other Macs through a Cloudflare R2 bucket
(or any S3-compatible storage). Everything uploaded is encrypted on this Mac:
names, hints, history and policies with a sync key carried in the connection
code, and values additionally with the master key, which is never uploaded.

Start with "sync setup" on one Mac, then "sync join" on the other. Changes
upload after every command, and a background agent checks for changes from
the other Mac every minute.`,
	}
	cmd.AddCommand(a.syncSetupCmd(), a.syncJoinCmd(), a.syncStatusCmd(), a.syncNowCmd(), a.syncConflictsCmd(),
		a.syncResolveCmd(), a.syncCodeCmd(), a.syncRotateCmd(), a.syncLeaveCmd(), a.syncAgentCmd())
	return cmd
}

func (a *App) syncSetupCmd() *cobra.Command {
	var o vaultsync.SetupOptions
	var account string
	var noAgent bool
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Start syncing this vault and print the code for the other Mac",
		Long: `Setup uploads this vault to an R2 bucket and prints a connection code for
your other Macs. Create the bucket and an R2 API token with Object Read & Write
on it first. The secret access key is read without echo, or from standard
input when it is not a terminal (pass the other settings as flags then).`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e, err := a.engine()
			if err != nil {
				return err
			}
			if on, err := e.Enabled(); err != nil {
				return err
			} else if on {
				return errors.New(`sync is already set up on this Mac: "mac-secrets sync code" prints the connection code, "mac-secrets sync leave" stops syncing`)
			}
			if o.Endpoint == "" {
				if err := a.require(&account, "Cloudflare account ID: ", "--account or --endpoint"); err != nil {
					return err
				}
				o.Endpoint = vaultsync.R2Endpoint(account)
			}
			if err := a.require(&o.Bucket, "R2 bucket: ", "--bucket"); err != nil {
				return err
			}
			if err := a.require(&o.AccessKeyID, "Access key ID: ", "--access-key-id"); err != nil {
				return err
			}
			secret, err := a.readSecretLine("Secret access key: ")
			if err != nil {
				return err
			}
			if secret == "" {
				return errors.New("secret access key is required")
			}
			o.SecretAccessKey = secret
			if o.DeviceName == "" {
				o.DeviceName = a.deviceName()
			}
			a.note("Encrypting and uploading this vault…")
			conn, err := e.Setup(context.Background(), o)
			if err != nil {
				return err
			}
			st, _ := e.Status()
			a.note("Sync is on for %q. Uploaded %s.", o.DeviceName, vaultSummary(a.vault))
			a.installAgent(noAgent)
			a.note("\nConnection code for your other Mac. Save it in Passwords: it opens every name,\nhint and history entry in this vault, but no values.\n")
			a.printf("%s\n", conn.Code())
			a.note("\nNext, on the other Mac: mac-secrets sync join")
			if st.Enabled {
				a.note("Values also need the master key: run \"mac-secrets key export\" here.")
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&account, "account", "", "Cloudflare account ID (sets the R2 endpoint)")
	f.StringVar(&o.Endpoint, "endpoint", "", "S3 API endpoint URL instead of --account")
	f.StringVar(&o.Bucket, "bucket", "", "bucket name")
	f.StringVar(&o.AccessKeyID, "access-key-id", "", "access key ID of the bucket token")
	f.StringVar(&o.DeviceName, "name", "", "this Mac's name on the other Macs (default: the computer name)")
	f.BoolVar(&noAgent, "no-agent", false, "don't install the background sync agent")
	return cmd
}

func (a *App) deviceName() string {
	if a.DeviceName != nil {
		if n := a.DeviceName(); n != "" {
			return n
		}
	}
	return "Mac"
}

func vaultSummary(v *vault.Vault) string {
	if v == nil {
		return "the vault"
	}
	ps, _ := v.Store.ListProjects()
	n, _ := v.Store.CountSecrets()
	return fmt.Sprintf("%s in %s", plural(n, "secret"), plural(len(ps), "project"))
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func (a *App) syncJoinCmd() *cobra.Command {
	var name string
	var noAgent bool
	cmd := &cobra.Command{
		Use:   "join",
		Short: "Join a vault synced from another Mac",
		Long: `Join reads the connection code printed by "sync setup" on the other Mac, then
the master key from "key export" there (press Enter to add it later with
"key import"). Both are read without echo, or as the first two lines of
standard input when it is not a terminal.

Secrets already on this Mac are merged: they are re-encrypted with the shared
master key (so it is required then) and uploaded. A name that exists on both
Macs keeps the other Mac's value; this Mac's is kept as a conflict.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			code, err := a.readSecretLine("Connection code: ")
			if err != nil {
				return err
			}
			conn, err := vaultsync.ParseCode(code)
			if err != nil {
				return err
			}
			keyText, err := a.readSecretLine("Master key (paste, or press Enter to add it later): ")
			if err != nil {
				return err
			}
			var mk *vault.MasterKey
			if keyText != "" {
				k, err := vaultsync.ParseMasterKeyCode(keyText)
				if err != nil {
					return err
				}
				mk = &k
			}
			if name == "" {
				name = a.deviceName()
			}
			e, err := a.engine()
			if err != nil {
				return err
			}
			a.note("Downloading the synced vault…")
			res, err := e.Join(context.Background(), conn, mk, name)
			if err != nil {
				return err
			}
			if res.Reencrypted > 0 {
				a.note("Re-encrypted %s from this Mac with the shared master key.", plural(res.Reencrypted, "secret"))
			}
			a.note("Joined as %q. This Mac now has %s.", name, vaultSummary(a.vault))
			a.installAgent(noAgent)
			if res.Pulled.Conflicts > 0 {
				a.note("%s: run \"mac-secrets sync conflicts\".", plural(res.Pulled.Conflicts, "conflict"))
			}
			if res.NeedsKey {
				a.note("Values can't be read here yet: run \"mac-secrets key export\" on the other Mac, then \"mac-secrets key import\" here.")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "this Mac's name on the other Macs (default: the computer name)")
	cmd.Flags().BoolVar(&noAgent, "no-agent", false, "don't install the background sync agent")
	return cmd
}

func relTime(t, now time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s ago", max(0, int(d.Seconds())))
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	}
	return fmtTime(t)
}

func (a *App) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *App) syncStatusCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show sync settings, devices and anything waiting (no network)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e, err := a.engine()
			if err != nil {
				return err
			}
			st, err := e.Status()
			if err != nil {
				return err
			}
			installed, loaded := a.agentStatus()
			if asJSON {
				enc := json.NewEncoder(a.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(struct {
					vaultsync.Status
					AgentInstalled bool `json:"agent_installed"`
					AgentLoaded    bool `json:"agent_loaded"`
				}{st, installed, loaded})
			}
			if !st.Enabled {
				a.printf("Sync        off\n")
				a.note(`Start with "mac-secrets sync setup", or "mac-secrets sync join" with a code from another Mac.`)
				return nil
			}
			now := a.now()
			tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintf(tw, "Sync\ton · bucket %s (%s)\n", st.Bucket, st.Endpoint)
			fmt.Fprintf(tw, "This Mac\t%s (%s)\n", st.DeviceName, short(st.DeviceID))
			check := relTime(st.LastCheck, now)
			switch {
			case st.LastError != "":
				check += " · failed: " + st.LastError
			case !st.LastCheck.IsZero():
				check += " · up to date"
			}
			fmt.Fprintf(tw, "Last check\t%s\n", check)
			for i, d := range st.Devices {
				label := ""
				if i == 0 {
					label = "Devices"
				}
				when := "this Mac"
				if !d.This {
					when = "last change " + relTime(d.LastChange, now)
				}
				name := d.Name
				if name == "" {
					name = short(d.ID)
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\n", label, name, when)
			}
			fmt.Fprintf(tw, "Waiting\t%s to upload\n", plural(st.Pending.Total(), "change"))
			conflicts := fmt.Sprint(st.Conflicts)
			if st.Conflicts > 0 {
				conflicts += `  (mac-secrets sync conflicts)`
			}
			fmt.Fprintf(tw, "Conflicts\t%s\n", conflicts)
			agent := "not installed (mac-secrets sync agent install)"
			switch {
			case installed && loaded:
				agent = "running, checks every minute"
			case installed:
				agent = "installed, not running"
			}
			fmt.Fprintf(tw, "Agent\t%s\n", agent)
			if !st.HasKey {
				fmt.Fprintf(tw, "Master key\tmissing: run \"mac-secrets key import\"\n")
			}
			return tw.Flush()
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

func short(id string) string { return id[:min(4, len(id))] }

func (a *App) agentStatus() (installed, loaded bool) {
	if a.Agent == nil {
		return false, false
	}
	path, err := a.resolvedDBPath()
	if err != nil {
		return false, false
	}
	installed, loaded, _ = a.Agent.Status(agentLabel(path))
	return installed, loaded
}

func (a *App) syncNowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "now",
		Short: "Upload and download changes immediately",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e, err := a.engine()
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			res, err := e.Sync(ctx)
			if errors.Is(err, vaultsync.ErrBusy) {
				return errors.New("the sync agent is syncing right now; try again in a moment")
			}
			if err != nil {
				return err
			}
			msg := fmt.Sprintf("Uploaded %s, applied %s from other Macs", plural(res.Pushed, "record"), plural(res.Pulled.Items, "change"))
			if res.Pulled.Conflicts > 0 {
				msg += fmt.Sprintf(" (%s: run \"mac-secrets sync conflicts\")", plural(res.Pulled.Conflicts, "new conflict"))
			}
			a.note("%s.", msg)
			return nil
		},
	}
}

func (a *App) syncConflictsCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "conflicts",
		Short: "List values kept from concurrent edits (no prompt)",
		Long: `When both Macs change the same secret before syncing, the later change wins on
both and the other value is kept here, still encrypted, for 30 days. Use
"sync resolve" to restore one or dismiss it.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := a.Vault()
			if err != nil {
				return err
			}
			cs, err := v.Store.ListConflicts()
			if err != nil {
				return err
			}
			if asJSON {
				if cs == nil {
					cs = []store.Conflict{}
				}
				enc := json.NewEncoder(a.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(cs)
			}
			if len(cs) == 0 {
				a.note("No conflicts.")
				return nil
			}
			tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tSECRET\tHINT\tFROM\tCHANGED\tWHY")
			for _, c := range cs {
				from := c.DeviceName
				if from == "" {
					from = short(c.Device)
				}
				hint := displayHint(c.Hint)
				if c.Removed {
					hint = "(removed)"
				}
				fmt.Fprintf(tw, "%d\t%s/%s/%s\t%s\t%s\t%s\t%s\n", c.ID, c.Project, c.Env, c.Secret, hint, from, fmtTime(c.UpdatedAt), c.Reason)
			}
			return tw.Flush()
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

func (a *App) syncResolveCmd() *cobra.Command {
	var keep string
	cmd := &cobra.Command{
		Use:   "resolve <id> --keep current|other",
		Short: "Restore a kept value (Touch ID) or dismiss it",
		Long: `--keep other restores the value kept as conflict <id>, replacing the current
one after Touch ID; the change syncs to the other Macs. --keep current dismisses
the kept value without a prompt.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var id int64
			if _, err := fmt.Sscan(args[0], &id); err != nil {
				return fmt.Errorf("conflict id %q is not a number (see mac-secrets sync conflicts)", args[0])
			}
			v, err := a.Vault()
			if err != nil {
				return err
			}
			switch keep {
			case "current":
				if err := v.Store.DismissConflict(id); err != nil {
					return err
				}
				a.note("Dismissed conflict %d.", id)
			case "other":
				c, err := v.RestoreConflict(id)
				if err != nil {
					return err
				}
				a.note("Restored %s in %s/%s.", c.Secret, c.Project, c.Env)
				if e, err := a.engine(); err == nil {
					ctx, cancel := context.WithTimeout(context.Background(), pushBudget)
					defer cancel()
					e.Push(ctx)
				}
			default:
				return errors.New(`pass --keep current (dismiss the kept value) or --keep other (restore it)`)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&keep, "keep", "", "current or other")
	return cmd
}

func (a *App) syncCodeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "code",
		Short: "Print the connection code again (Touch ID)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e, err := a.engine()
			if err != nil {
				return err
			}
			conn, err := e.Connection()
			if err != nil {
				return err
			}
			if err := a.vault.Confirm("show the sync connection code"); err != nil {
				return err
			}
			a.printf("%s\n", conn.Code())
			return nil
		},
	}
}

func (a *App) syncRotateCmd() *cobra.Command {
	var newCreds bool
	cmd := &cobra.Command{
		Use:   "rotate",
		Short: "Move to a new sync key and print a new code (Touch ID)",
		Long: `Rotate uploads the vault again under a new sync key, deletes the old copy and
prints a new connection code. Every other Mac must run "sync join" with it.
Use it after losing a Mac, together with a new R2 token (--new-credentials)
and, if the lost Mac could read values, new secret values.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e, err := a.engine()
			if err != nil {
				return err
			}
			if _, err := e.Connection(); err != nil {
				return err
			}
			var id, secret string
			if newCreds {
				if err := a.require(&id, "New access key ID: ", "--new-credentials on a terminal"); err != nil {
					return err
				}
				if secret, err = a.readSecretLine("New secret access key: "); err != nil {
					return err
				}
				if secret == "" {
					return errors.New("secret access key is required")
				}
			}
			if err := a.vault.Confirm("replace the sync key of this vault"); err != nil {
				return err
			}
			conn, err := e.Rotate(context.Background(), secret, id)
			if err != nil {
				return err
			}
			a.note("Uploaded the vault under a new sync key and deleted the old copy.\nNew connection code; run \"mac-secrets sync join\" with it on every other Mac:\n")
			a.printf("%s\n", conn.Code())
			return nil
		},
	}
	cmd.Flags().BoolVar(&newCreds, "new-credentials", false, "also switch to a new storage access key (prompts)")
	return cmd
}

func (a *App) syncLeaveCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "leave",
		Short: "Stop syncing on this Mac and keep the local vault",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e, err := a.engine()
			if err != nil {
				return err
			}
			if on, err := e.Enabled(); err != nil {
				return err
			} else if !on {
				return vaultsync.ErrNotConfigured
			}
			if err := e.Leave(); err != nil {
				return err
			}
			a.uninstallAgent()
			a.note("Sync is off on this Mac. The local vault and the copy in the bucket are unchanged.")
			return nil
		},
	}
}

// ---- agent ----

func (a *App) agentSpec() (AgentSpec, error) {
	path, err := a.resolvedDBPath()
	if err != nil {
		return AgentSpec{}, err
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return AgentSpec{}, err
	}
	exe, err := os.Executable()
	if err != nil {
		return AgentSpec{}, err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return AgentSpec{}, err
	}
	label := agentLabel(path)
	spec := AgentSpec{
		Label:      label,
		Executable: exe,
		Args:       []string{"sync", "agent", "run", "--db", path},
		LogPath:    filepath.Join(home, "Library", "Logs", label+".log"),
	}
	if svc := a.Getenv(EnvService); svc != "" {
		spec.Env = map[string]string{EnvService: svc}
	}
	return spec, nil
}

func (a *App) installAgent(skip bool) {
	if skip {
		a.note("Background agent not installed (--no-agent): changes from other Macs arrive when you run a command, or with \"mac-secrets sync agent install\".")
		return
	}
	if a.Agent == nil {
		return
	}
	spec, err := a.agentSpec()
	if err == nil {
		err = a.Agent.Install(spec)
	}
	if err != nil {
		a.note("Could not install the background agent: %v\nChanges still sync when you run commands; retry with \"mac-secrets sync agent install\".", err)
		return
	}
	a.note("Installed the background agent: it checks for changes every minute.")
}

func (a *App) uninstallAgent() {
	if a.Agent == nil {
		return
	}
	if path, err := a.resolvedDBPath(); err == nil {
		a.Agent.Uninstall(agentLabel(path))
	}
}

func (a *App) syncAgentCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "agent",
		Short: "Manage the background agent that syncs every minute",
	}
	install := &cobra.Command{
		Use:   "install",
		Short: "Install and start the agent (a launchd user agent)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if a.Agent == nil {
				return errors.New("background agents are not available here")
			}
			spec, err := a.agentSpec()
			if err != nil {
				return err
			}
			if err := a.Agent.Install(spec); err != nil {
				return err
			}
			a.note("Installed %s; log: %s", spec.Label, spec.LogPath)
			return nil
		},
	}
	uninstall := &cobra.Command{
		Use:   "uninstall",
		Short: "Stop and remove the agent",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if a.Agent == nil {
				return errors.New("background agents are not available here")
			}
			path, err := a.resolvedDBPath()
			if err != nil {
				return err
			}
			if err := a.Agent.Uninstall(agentLabel(path)); err != nil {
				return err
			}
			a.note("Removed the background agent.")
			return nil
		},
	}
	status := &cobra.Command{
		Use:   "status",
		Short: "Show whether the agent is installed and running",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			installed, loaded := a.agentStatus()
			switch {
			case installed && loaded:
				a.printf("running\n")
			case installed:
				a.printf("installed, not running\n")
			default:
				a.printf("not installed\n")
			}
			return nil
		},
	}
	run := &cobra.Command{
		Use:    "run",
		Short:  "Run the agent loop (started by launchd)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE:   func(cmd *cobra.Command, args []string) error { return a.runAgent() },
	}
	cmd.AddCommand(install, uninstall, status, run)
	return cmd
}

// runAgent syncs every agentPeriod until sync is turned off. It never shows
// a Keychain dialog: after a rebuild it logs how to grant access and waits.
func (a *App) runAgent() error {
	if err := keychain.DisableInteraction(); err != nil {
		a.note("%v", err)
	}
	logf := func(format string, args ...any) {
		fmt.Fprintf(a.Stderr, "%s %s\n", time.Now().Format(time.RFC3339), fmt.Sprintf(format, args...))
	}
	logf("sync agent started")
	lastErr := ""
	for {
		e, err := a.engine()
		if err == nil {
			var on bool
			if on, err = e.Enabled(); err == nil && !on {
				logf("sync is off; agent exiting")
				a.uninstallAgent()
				return nil
			}
		}
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), agentPeriod)
			var res vaultsync.SyncResult
			res, err = e.Sync(ctx)
			cancel()
			if err == nil && (res.Pushed > 0 || res.Pulled.Records > 0) {
				logf("uploaded %s, applied %s (%s)", plural(res.Pushed, "record"), plural(res.Pulled.Items, "change"), plural(res.Pulled.Conflicts, "conflict"))
			}
		}
		switch {
		case err == nil, errors.Is(err, vaultsync.ErrBusy):
			lastErr = ""
		case err.Error() != lastErr:
			lastErr = err.Error()
			logf("sync failed: %v", err)
			if strings.Contains(lastErr, "Keychain") {
				logf("if mac-secrets was rebuilt, run any mac-secrets command in a terminal and allow Keychain access")
			}
		}
		a.Close() // don't hold the database between rounds
		a.Sleep(agentPeriod)
	}
}

// ---- master key ----

func (a *App) keyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "key",
		Short: "Move the master key between Macs",
		Long: `The master key encrypts secret values and stays in the login Keychain. Sync
never uploads it: copy it to your other Mac yourself, for example through a
shared group in Passwords.`,
	}
	export := &cobra.Command{
		Use:   "export",
		Short: "Print the master key as a code (Touch ID)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := a.Vault()
			if err != nil {
				return err
			}
			mk, err := v.ExportMasterKey()
			if err != nil {
				return err
			}
			a.printf("%s\n", vaultsync.MasterKeyCode(mk))
			a.note("Anyone with this key and a copy of the vault can read every value. Save it in Passwords and don't paste it anywhere else.")
			return nil
		},
	}
	imp := &cobra.Command{
		Use:   "import",
		Short: "Add the master key exported on another Mac",
		Long:  `Import reads the code from "key export" without echo, or from standard input.`,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := a.Vault()
			if err != nil {
				return err
			}
			text, err := a.readSecretLine("Master key: ")
			if err != nil {
				return err
			}
			mk, err := vaultsync.ParseMasterKeyCode(text)
			if err != nil {
				return err
			}
			if err := v.ImportMasterKey(mk); err != nil {
				return err
			}
			if _, err := v.UpgradeCiphertexts(); err != nil {
				return err
			}
			a.note("Master key added. Values from the other Mac can be read here now.")
			return nil
		},
	}
	cmd.AddCommand(export, imp)
	return cmd
}
