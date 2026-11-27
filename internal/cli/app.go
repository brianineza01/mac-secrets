// Package cli implements the mac-secrets command line.
package cli

import (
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
	"github.com/brianineza/mac-secrets/internal/clipboard"
	"github.com/brianineza/mac-secrets/internal/keychain"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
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
	OpenBrowser          func(string) error
	ReadClipboard        func() ([]byte, error) // import --clipboard; defaults to pbpaste

	Auth auth.Authenticator
	Keys keychain.Store

	// flags
	dbPath  string
	project string
	env     string

	vault *vault.Vault
}

// NewApp wires the real terminal, clipboard, Keychain and LocalAuthentication.
func NewApp() *App {
	return &App{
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
		ReadClipboard:        func() ([]byte, error) { return exec.Command("pbpaste").Output() },
		Auth:                 auth.New(),
		Keys:                 keychain.New(),
	}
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
	a.vault = &vault.Vault{Store: s, Keys: a.Keys, Auth: a.Auth, Service: a.Getenv(EnvService)}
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

// selection returns the project/env requested via flags or env vars.
//
// Precedence per component: -e flag, the env part of -p project/env, then
// MAC_SECRETS_PROJECT (which may also be project/env), then MAC_SECRETS_ENV.
func (a *App) selection() (project, env string) {
	split := func(s string) (string, string) {
		p, e, _ := strings.Cut(s, "/")
		return p, e
	}
	project, flagEnv := split(a.project)
	env = a.env
	if env == "" {
		env = flagEnv
	}
	if project == "" {
		var varEnv string
		project, varEnv = split(a.Getenv(EnvProject))
		if env == "" {
			env = varEnv
		}
	}
	if env == "" {
		env = a.Getenv(EnvEnv)
	}
	return project, env
}

// target resolves the environment a secret command operates on.
func (a *App) target() (*vault.Vault, store.Env, error) {
	v, err := a.Vault()
	if err != nil {
		return nil, store.Env{}, err
	}
	p, e := a.selection()
	env, err := v.Resolve(p, e)
	return v, env, err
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
