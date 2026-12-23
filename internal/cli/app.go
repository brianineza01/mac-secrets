// Package cli implements the mac-secrets command line.
package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode"

	"golang.org/x/term"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/awssso"
	"github.com/brianineza/mac-secrets/internal/clipboard"
	"github.com/brianineza/mac-secrets/internal/guard"
	"github.com/brianineza/mac-secrets/internal/keychain"
	"github.com/brianineza/mac-secrets/internal/oneshot"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
	"github.com/brianineza/mac-secrets/internal/vaultsync"
)

// Version is overridden at build time with -ldflags "-X ...cli.Version=...".
var Version = "0.1.0"

// Environment variables.
const (
	EnvDB       = "MAC_SECRETS_DB"
	EnvProject  = "MAC_SECRETS_PROJECT"
	EnvEnv      = "MAC_SECRETS_ENV"
	EnvClipTime = "MAC_SECRETS_CLIP_TIME"
	EnvService  = "MAC_SECRETS_KEYCHAIN_SERVICE"
)

// App carries the process's I/O and platform dependencies so commands can be
// tested with fakes.
type App struct {
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
	StdinTTY  bool
	StdoutTTY bool

	ReadPassword         func(prompt string) ([]byte, error)
	Getenv               func(string) string
	Environ              func() []string
	Clipboard            func([]byte) (int64, error)
	ClearClipboard       func(int64) (bool, error)
	LaunchClipboardClear func(int64, time.Duration) error
	Sleep                func(time.Duration)
	Now                  func() time.Time // optional clock for unlocks and audit timestamps
	LookPath             func(string) (string, error)
	Exec                 func(path string, argv, env []string) error
	Supervise            func(ctx context.Context, path string, argv, env []string, opt RunOptions) error
	Evaluator            guard.Evaluator
	Escalator            guard.Escalator
	OpenBrowser          func(string) error
	NewTunnel            func(kind string) (oneshot.Tunnel, error)
	KeepAwake            func() func()
	ProcessAudit         func() store.Audit // optional; defaults to audit.Process

	Auth auth.Authenticator
	Keys keychain.Store

	// Sync: storage (S3/R2 when nil), the background agent (none when nil)
	// and this Mac's display name.
	NewBucket  func(vaultsync.Connection) (vaultsync.Bucket, error)
	Agent      AgentManager
	DeviceName func() string
	lines      *bufio.Reader // stdin read line by line

	AWSSSOClients awssso.ClientFactory
	AWSSSOSleep   func(ctx context.Context, d time.Duration) error

	// flags
	dbPath  string
	project string
	env     []string

	vault *vault.Vault
	audit *store.Audit // context recorded with this command's events
}

// NewApp wires the real terminal, clipboard, Keychain and LocalAuthentication.
func NewApp() *App {
	app := &App{
		Stdin:     os.Stdin,
		Stdout:    os.Stdout,
		Stderr:    os.Stderr,
		StdinTTY:  term.IsTerminal(int(os.Stdin.Fd())),
		StdoutTTY: term.IsTerminal(int(os.Stdout.Fd())),
		ReadPassword: func(prompt string) ([]byte, error) {
			fmt.Fprint(os.Stderr, prompt)
			defer fmt.Fprintln(os.Stderr)
			return term.ReadPassword(int(os.Stdin.Fd()))
		},
		Getenv:               os.Getenv,
		Environ:              os.Environ,
		Clipboard:            clipboard.Write,
		ClearClipboard:       clipboard.ClearIfUnchanged,
		LaunchClipboardClear: launchClipboardClear,
		Sleep:                time.Sleep,
		LookPath:             exec.LookPath,
		Exec:                 syscall.Exec,
		OpenBrowser:          openBrowser,
		KeepAwake:            keepShareAwake,
		Auth:                 auth.New(),
		Keys:                 keychain.New(),
		Agent:                launchd{},
		DeviceName:           computerName,
	}
	app.Supervise = app.superviseChild
	return app
}

func (a *App) agentContext() guard.AgentContext {
	var parents []string
	if a.audit != nil {
		for _, p := range a.audit.Parents {
			parents = append(parents, p.Path)
		}
	}
	return guard.DetectAgentSession(a.Getenv, a.StdinTTY, a.StdoutTTY, parents)
}

func (a *App) guardAgentExpose(command string, allowAgent bool) error {
	agentCtx := a.agentContext()
	if !agentCtx.IsAgent {
		return nil
	}
	v, envs, targetErr := a.targets()
	if allowAgent {
		if targetErr != nil {
			return targetErr
		}
		if len(envs) > 0 {
			if err := v.Store.LogEvent(store.ActionGuardOverride, envs[0], "", fmt.Sprintf("%s --allow-agent (%s)", command, agentCtx.Signal)); err != nil {
				return fmt.Errorf("record audit event for --allow-agent: %w", err)
			}
		}
		return nil
	}
	blockErr := fmt.Errorf("%s is blocked in an agent session (%s); use \"mac-secrets run -- <command>\" instead, or pass --allow-agent to override", command, agentCtx.Signal)
	if targetErr == nil && len(envs) > 0 {
		if err := v.Store.LogEvent(store.ActionGuardBlock, envs[0], "", fmt.Sprintf("%s blocked in agent session (%s)", command, agentCtx.Signal)); err != nil {
			return fmt.Errorf("%w (audit write failed: %v)", blockErr, err)
		}
	}
	return blockErr
}

// DefaultDBPath is ~/Library/Application Support/mac-secrets/secrets.db.
func DefaultDBPath() (string, error) {
	dir, err := os.UserConfigDir() // ~/Library/Application Support on macOS
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "mac-secrets", "secrets.db"), nil
}

func (a *App) resolvedDBPath() (string, error) {
	if a.dbPath != "" {
		return a.dbPath, nil
	}
	if p := a.Getenv(EnvDB); p != "" {
		return p, nil
	}
	return DefaultDBPath()
}

// Vault opens the database on first use.
func (a *App) Vault() (*vault.Vault, error) {
	if a.vault != nil {
		return a.vault, nil
	}
	path, err := a.resolvedDBPath()
	if err != nil {
		return nil, err
	}
	s, err := store.Open(path)
	if err != nil {
		return nil, err
	}
	if a.Now != nil {
		s.Now = a.Now
	}
	if a.audit != nil {
		s.SetAudit(a.audit)
	}
	a.vault = &vault.Vault{
		Store:         s,
		Keys:          a.Keys,
		Auth:          a.Auth,
		Service:       a.Getenv(EnvService),
		AWSSSOClients: a.AWSSSOClients,
		AWSSSOSleep:   a.AWSSSOSleep,
	}
	return a.vault, nil
}

// Close releases the database.
func (a *App) Close() error {
	if a.vault == nil {
		return nil
	}
	err := a.vault.Store.Close()
	a.vault = nil
	return err
}

// selections returns the project and environment entries requested via flags
// or env vars. Each entry is an environment name or project/env.
//
// Precedence per component: -e flag (repeatable or comma-separated), the env
// part of -p project/env, then MAC_SECRETS_PROJECT (which may also be
// project/env), then MAC_SECRETS_ENV (comma-separated).
func (a *App) selections() (project string, envs []string) {
	split := func(s string) (string, string) {
		p, e, _ := strings.Cut(s, "/")
		return p, e
	}
	list := func(values ...string) []string {
		var out []string
		for _, v := range values {
			for _, e := range strings.Split(v, ",") {
				if e = strings.TrimSpace(e); e != "" {
					out = append(out, e)
				}
			}
		}
		return out
	}
	project, flagEnv := split(a.project)
	envs = list(a.env...)
	if len(envs) == 0 {
		envs = list(flagEnv)
	}
	if project == "" {
		var varEnv string
		project, varEnv = split(a.Getenv(EnvProject))
		if len(envs) == 0 {
			envs = list(varEnv)
		}
	}
	if len(envs) == 0 {
		envs = list(a.Getenv(EnvEnv))
	}
	return project, envs
}

// splitEntry turns an environment entry into its project (project if the
// entry has none) and environment name.
func splitEntry(project, entry string) (string, string, error) {
	p, e, qualified := strings.Cut(entry, "/")
	if !qualified {
		return project, entry, nil
	}
	if p == "" || e == "" || strings.Contains(e, "/") {
		return "", "", fmt.Errorf("invalid environment %q: use <env> or <project>/<env>", entry)
	}
	return p, e, nil
}

// selection returns the single project/env requested via flags or env vars.
// An empty env means the project's default.
func (a *App) selection() (project, env string, err error) {
	project, envs := a.selections()
	switch len(envs) {
	case 0:
		return project, "", nil
	case 1:
		return splitEntry(project, envs[0])
	}
	return "", "", fmt.Errorf("this command uses one environment, got %d (%s); only run, export, shell, inject, unlock, lock and status take several", len(envs), strings.Join(envs, ", "))
}

// target resolves the environment a secret command operates on.
func (a *App) target() (*vault.Vault, store.Env, error) {
	v, err := a.Vault()
	if err != nil {
		return nil, store.Env{}, err
	}
	p, e, err := a.selection()
	if err != nil {
		return nil, store.Env{}, err
	}
	env, err := v.Resolve(p, e)
	return v, env, err
}

// targets resolves every selected environment, in order, without repeats.
func (a *App) targets() (*vault.Vault, []store.Env, error) {
	v, err := a.Vault()
	if err != nil {
		return nil, nil, err
	}
	project, entries := a.selections()
	if len(entries) == 0 {
		env, err := v.Resolve(project, "")
		if err != nil {
			return nil, nil, err
		}
		return v, []store.Env{env}, nil
	}
	var envs []store.Env
	seen := map[int64]bool{}
	for _, entry := range entries {
		p, e, err := splitEntry(project, entry)
		if err != nil {
			return nil, nil, err
		}
		env, err := v.Resolve(p, e)
		if err != nil {
			return nil, nil, err
		}
		if !seen[env.ID] {
			seen[env.ID] = true
			envs = append(envs, env)
		}
	}
	return v, envs, nil
}

func envPaths(envs []store.Env) string {
	paths := make([]string, len(envs))
	for i, e := range envs {
		paths[i] = e.Path()
	}
	return strings.Join(paths, ",")
}

func (a *App) printf(format string, args ...any) { fmt.Fprintf(a.Stdout, format, args...) }
func (a *App) note(format string, args ...any)   { fmt.Fprintf(a.Stderr, format+"\n", args...) }

// ---- formatting helpers ----

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

// displayHint renders a stored hint safely for a terminal.
func displayHint(h string) string {
	if h == "" {
		return "-"
	}
	var b strings.Builder
	for _, r := range h {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			b.WriteRune('?')
		}
	}
	return b.String() + "…"
}
