package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/keychain"
	"github.com/brianineza/mac-secrets/internal/store"
)

// harness runs commands against one database, like separate CLI invocations.
type harness struct {
	t           *testing.T
	db          string
	keys        *keychain.Memory
	auth        *auth.Fake
	clipboard   []byte
	clearCount  int64
	clearAfter  time.Duration
	clears      int
	helperCount int64
	helperDelay time.Duration
	tty         bool
	env         map[string]string
	execd       []string // argv + env passed to Exec
	password    string   // returned by the hidden prompt
}

func newHarness(t *testing.T) *harness {
	h := &harness{
		t:    t,
		db:   filepath.Join(t.TempDir(), "secrets.db"),
		keys: keychain.NewMemory(),
		auth: &auth.Fake{},
		env:  map[string]string{},
	}
	// Point at the temp database through the environment: flag registration
	// resets App.dbPath, and tests must never touch the real default path.
	h.env[EnvDB] = h.db
	return h
}

func (h *harness) run(stdin string, args ...string) (stdout, stderr string, err error) {
	var out, errb bytes.Buffer
	app := &App{
		Stdin:     strings.NewReader(stdin),
		Stdout:    &out,
		Stderr:    &errb,
		StdinTTY:  h.tty,
		StdoutTTY: h.tty,
		ReadPassword: func(prompt string) ([]byte, error) {
			return []byte(h.password), nil
		},
		Getenv:    func(k string) string { return h.env[k] },
		Environ:   func() []string { return []string{"PATH=/bin"} },
		Clipboard: func(b []byte) (int64, error) { h.clipboard = bytes.Clone(b); return 42, nil },
		LaunchClipboardClear: func(count int64, after time.Duration) error {
			h.clearCount = count
			h.clearAfter = after
			h.clears++
			return nil
		},
		ClearClipboard: func(count int64) (bool, error) { h.helperCount = count; return true, nil },
		Sleep:          func(d time.Duration) { h.helperDelay = d },
		LookPath:       func(s string) (string, error) { return "/bin/" + s, nil },
		Exec: func(path string, argv, env []string) error {
			h.execd = append(append([]string{path}, argv...), env...)
			return nil
		},
		Auth: h.auth,
		Keys: h.keys,
	}
	defer app.Close()
	root := NewRootCmd(app)
	root.SetArgs(args)
	err = root.Execute()
	return out.String(), errb.String(), err
}

func (h *harness) ok(stdin string, args ...string) string {
	h.t.Helper()
	out, errOut, err := h.run(stdin, args...)
	if err != nil {
		h.t.Fatalf("%v: %v (stderr: %s)", args, err, errOut)
	}
	return out
}

func (h *harness) fail(want string, args ...string) {
	h.t.Helper()
	_, _, err := h.run("", args...)
	if err == nil {
		h.t.Fatalf("%v succeeded, want error containing %q", args, want)
	}
	if msg := FormatError(err); !strings.Contains(strings.ToLower(msg), strings.ToLower(want)) {
		h.t.Fatalf("%v error = %q, want it to contain %q", args, msg, want)
	}
}

// Mirrors ks's test.sh where the behaviour carries over.
func TestKsParity(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "example", "initial secret")
	if got := h.ok("", "show", "example"); got != "initial secret" {
		t.Fatalf("show = %q", got)
	}
	if got := h.ok("", "ls"); got != "example\n" {
		t.Fatalf("ls = %q", got)
	}
	h.ok("", "cp", "example")
	if string(h.clipboard) != "initial secret" {
		t.Fatalf("clipboard = %q", h.clipboard)
	}
	h.fail(`Secret "example" in default/default: already exists.`, "add", "example", "replacement")
	if got := h.ok("", "show", "example"); got != "initial secret" {
		t.Fatal("duplicate add overwrote secret")
	}
	h.fail(`Secret "missing" in default/default: not found.`, "update", "missing", "replacement")
	h.fail("not found", "cp", "missing")
	if string(h.clipboard) != "initial secret" {
		t.Fatal("missing-key cp changed clipboard")
	}
	h.fail("Specify a key of letters, digits, dots, dashes and underscores", "show", "bad key")

	// multiline value from stdin round-trips byte for byte
	h.ok("updated\nvalue\n", "update", "example")
	if got := h.ok("", "show", "example"); got != "updated\nvalue\n" {
		t.Fatalf("multiline = %q", got)
	}
	// piped output carries no trailing newline of its own
	h.ok("no-newline", "update", "example")
	if got := h.ok("", "show", "example"); got != "no-newline" {
		t.Fatalf("piped show = %q", got)
	}
	// a refused prompt fails with a message
	h.auth.Err = auth.ErrCanceled
	h.fail("authentication canceled", "show", "example")
	h.auth.Err = nil

	h.ok("", "rm", "example")
	if got := h.ok("", "ls"); got != "" {
		t.Fatalf("ls after rm = %q", got)
	}
	h.fail("unknown command", "version")
	h.ok("", "help")
}

func TestRevealsAndUpdatesPrompt(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "API_KEY", "sk-live-0123456789")
	h.ok("", "update", "API_KEY", "sk-live-9876543210")
	h.ok("", "set", "OTHER", "value-1234")
	h.ok("", "ls", "--long", "--all")
	h.ok("", "history")
	h.ok("", "status")
	if !slices.Equal(h.auth.Reasons, []string{`update secret "API_KEY" in default/default`}) {
		t.Fatalf("unexpected prompts: %q", h.auth.Reasons)
	}
	h.auth.Reasons = nil
	h.ok("", "show", "API_KEY")
	h.ok("", "cp", "API_KEY")
	h.ok("", "export")
	want := []string{
		`reveal secret "API_KEY" from default/default`,
		`copy secret "API_KEY" from default/default`,
		`export 2 secrets from default/default`,
	}
	if !slices.Equal(h.auth.Reasons, want) {
		t.Fatalf("prompts = %q, want %q", h.auth.Reasons, want)
	}
}

func TestPromptedAndGeneratedValues(t *testing.T) {
	h := newHarness(t)
	h.tty = true
	h.password = "typed-in-secret"
	h.ok("", "add", "TYPED")
	h.tty = false
	if got := h.ok("", "show", "TYPED"); got != "typed-in-secret" {
		t.Fatalf("typed = %q", got)
	}
	_, stderr, err := h.run("", "add", "GEN", "-g", "-c", "hex", "-l", "16")
	if err != nil || !strings.Contains(stderr, "generated 32 characters") {
		t.Fatalf("generate: %v %q", err, stderr)
	}
	if got := h.ok("", "show", "GEN"); len(got) != 32 || strings.Trim(got, "0123456789abcdef") != "" {
		t.Fatalf("generated = %q", got)
	}
	h.fail("not both", "add", "X", "value", "-g")
	if got := h.ok("", "generate", "-l", "12", "-c", "numeric"); len(got) != 12 {
		t.Fatalf("generate cmd = %q", got)
	}
}

func TestListShowsHintsAndTimestamps(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "API_KEY", "sk-live-0123456789")
	h.ok("", "add", "PIN", "1234")
	h.ok("", "add", "QUIET", "abcdefghijkl", "--no-hint")
	h.ok("", "rm", "PIN")
	out := h.ok("", "ls", "--long", "--all")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "NAME") || !strings.Contains(lines[0], "REMOVED") {
		t.Fatalf("table:\n%s", out)
	}
	if !strings.Contains(lines[1], "sk-…") {
		t.Errorf("hint missing: %q", lines[1])
	}
	if strings.Contains(out, "123") || strings.Contains(out, "abc") {
		t.Errorf("hint shown for short or --no-hint value:\n%s", out)
	}
	if strings.Count(lines[2], "-") < 6 { // PIN row: hint "-" plus a removed timestamp
		t.Errorf("removed row: %q", lines[2])
	}
	if got := h.ok("", "ls"); got != "API_KEY\nQUIET\n" {
		t.Errorf("piped ls = %q", got)
	}
}

func TestProjectsEnvsAndContext(t *testing.T) {
	h := newHarness(t)
	h.ok("", "project", "add", "myapp", "-E", "dev,staging", "-E", "prod")
	if got := h.ok("", "env", "ls", "-p", "myapp"); got != "dev\nprod\nstaging\n" {
		t.Fatalf("env ls = %q", got)
	}
	h.fail("several environments", "-p", "myapp", "ls")
	h.ok("", "use", "myapp", "dev")
	h.ok("", "add", "DB_URL", "postgres://dev")
	h.ok("", "-e", "prod", "add", "DB_URL", "postgres://prod")
	h.ok("", "-p", "myapp/staging", "add", "DB_URL", "postgres://staging")

	if got := h.ok("", "show", "DB_URL"); got != "postgres://dev" {
		t.Errorf("dev = %q", got)
	}
	if got := h.ok("", "-e", "prod", "show", "DB_URL"); got != "postgres://prod" {
		t.Errorf("prod flag = %q", got)
	}
	h.env[EnvEnv] = "staging"
	if got := h.ok("", "show", "DB_URL"); got != "postgres://staging" {
		t.Errorf("env var = %q", got)
	}
	delete(h.env, EnvEnv)
	h.ok("", "use", "myapp/prod")
	if got := h.ok("", "show", "DB_URL"); got != "postgres://prod" {
		t.Errorf("after use myapp/prod = %q", got)
	}
	// the default project from bootstrap is untouched
	if got := h.ok("", "-p", "default", "ls"); got != "" {
		t.Errorf("default ls = %q", got)
	}

	h.fail("still holds 1 secret", "env", "rm", "staging")
	h.ok("", "env", "rm", "staging", "--force")
	h.ok("", "env", "add", "qa")
	if got := h.ok("", "env", "ls", "--all"); got != "default/default\nmyapp/dev\nmyapp/prod\nmyapp/qa\n" {
		t.Errorf("env ls --all = %q", got)
	}
	if got := h.ok("", "project", "ls"); got != "default\nmyapp\n" {
		t.Errorf("project ls = %q", got)
	}
	h.fail("still holds 2 secret", "project", "rm", "myapp")
	h.ok("", "project", "rm", "myapp", "-f")
	h.fail("no project selected", "ls")
	h.ok("", "use", "default")
	h.ok("", "ls")

	// history of a removed environment is still available by name
	out := h.ok("", "-p", "myapp", "-e", "staging", "history")
	for _, want := range []string{"secret.add", "secret.remove", "environment removed", "env.remove"} {
		if !strings.Contains(out, want) {
			t.Errorf("history missing %q:\n%s", want, out)
		}
	}
}

func TestHistory(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "K", "value-1234")
	h.ok("", "update", "K", "value-5678")
	h.ok("", "show", "K")
	h.ok("", "rm", "K")
	out := h.ok("", "history", "K")
	var acts []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n")[1:] {
		acts = append(acts, strings.Fields(line)[2])
	}
	if want := []string{"secret.add", "secret.update", "secret.reveal", "secret.remove"}; !slices.Equal(acts, want) {
		t.Fatalf("history actions = %v\n%s", acts, out)
	}
	if out := h.ok("", "history", "--action", "reveal"); strings.Count(out, "secret.reveal") != 1 || strings.Contains(out, "secret.add") {
		t.Errorf("action filter:\n%s", out)
	}
	if out := h.ok("", "history", "-n", "1"); strings.Count(strings.TrimSpace(out), "\n") != 1 {
		t.Errorf("limit:\n%s", out)
	}
	if out := h.ok("", "history", "--all"); !strings.Contains(out, "project.create") {
		t.Errorf("--all should include project events:\n%s", out)
	}
}

func TestExportAndRun(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "A", `it's "quoted" $HOME`)
	h.ok("", "add", "B", "line1\nline2")
	h.ok("", "add", "not-shell", "x")

	if got := h.ok("", "export", "A", "B"); got != "A=\"it's \\\"quoted\\\" \\$HOME\"\nB=\"line1\\nline2\"\n" {
		t.Errorf("dotenv = %q", got)
	}
	out, stderr, err := h.run("", "export", "-f", "shell")
	if err != nil || out != "export A='it'\\''s \"quoted\" $HOME'\nexport B='line1\nline2'\n" || !strings.Contains(stderr, "skipping \"not-shell\"") {
		t.Errorf("shell = %q %q %v", out, stderr, err)
	}
	var obj map[string]string
	if err := json.Unmarshal([]byte(h.ok("", "export", "-f", "json")), &obj); err != nil || obj["B"] != "line1\nline2" || len(obj) != 3 {
		t.Errorf("json = %v %v", obj, err)
	}
	h.fail("unknown format", "export", "-f", "yaml")

	h.ok("", "run", "-k", "A", "--", "env", "-0")
	want := []string{"/bin/env", "env", "-0", "PATH=/bin", `A=it's "quoted" $HOME`}
	if !slices.Equal(h.execd, want) {
		t.Errorf("exec = %q", h.execd)
	}
	h.auth.Err = auth.ErrFailed
	h.execd = nil
	h.fail("authentication failed", "run", "--", "env")
	if h.execd != nil {
		t.Error("command ran without authentication")
	}
}

func TestInitAndStatus(t *testing.T) {
	h := newHarness(t)
	_, stderr, err := h.run("", "init")
	if err != nil || !strings.Contains(stderr, "Created master key") {
		t.Fatalf("init: %v %q", err, stderr)
	}
	_, stderr, _ = h.run("", "init")
	if !strings.Contains(stderr, "already exists") {
		t.Errorf("second init: %q", stderr)
	}
	out := h.ok("", "status")
	for _, want := range []string{h.db, "default/default", "master-key-", "Fake ID"} {
		if !strings.Contains(out, want) {
			t.Errorf("status missing %q:\n%s", want, out)
		}
	}
}

func TestFormatError(t *testing.T) {
	if got := FormatError(errors.New("plain")); got != "Plain" {
		t.Errorf("plain = %q", got)
	}
	if got := FormatError(fmt.Errorf("secret %q: %w", "K", store.ErrNotFound)); got != `Secret "K": not found.` {
		t.Errorf("not found = %q", got)
	}
}

func TestSelectionPrecedence(t *testing.T) {
	h := newHarness(t)
	h.ok("", "project", "add", "myapp", "-E", "dev,prod")
	h.ok("", "project", "add", "other", "-E", "dev,prod")
	h.ok("", "-p", "myapp/dev", "add", "K", "dev-value")
	h.ok("", "-p", "myapp/prod", "add", "K", "prod-value")

	h.env[EnvEnv] = "prod"
	if got := h.ok("", "-p", "myapp/dev", "show", "K"); got != "dev-value" {
		t.Errorf("-p project/env must beat %s: got %q", EnvEnv, got)
	}
	if got := h.ok("", "-p", "myapp/dev", "-e", "prod", "show", "K"); got != "prod-value" {
		t.Errorf("-e must beat the env part of -p: got %q", got)
	}
	h.env[EnvProject] = "other/dev"
	if got := h.ok("", "-p", "myapp", "show", "K"); got != "prod-value" {
		t.Errorf("-p project with %s=prod: got %q", EnvEnv, got)
	}
	delete(h.env, EnvEnv)
	h.env[EnvProject] = "myapp/dev"
	if got := h.ok("", "show", "K"); got != "dev-value" {
		t.Errorf("%s=project/env: got %q", EnvProject, got)
	}
}

func TestRunReplacesInheritedVariables(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "API_KEY", "fresh")
	var out bytes.Buffer
	app := &App{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out,
		Getenv:   func(k string) string { return h.env[k] },
		Environ:  func() []string { return []string{"API_KEY=stale", "PATH=/bin", "API_KEY=older"} },
		LookPath: func(s string) (string, error) { return "/bin/" + s, nil },
		Exec: func(path string, argv, env []string) error {
			h.execd = env
			return nil
		},
		Auth: h.auth, Keys: h.keys,
	}
	defer app.Close()
	root := NewRootCmd(app)
	root.SetArgs([]string{"run", "--", "printenv"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"PATH=/bin", "API_KEY=fresh"}; !slices.Equal(h.execd, want) {
		t.Fatalf("child env = %q, want %q", h.execd, want)
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestOutputErrorsPropagate(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "K", "value-1234")
	for _, args := range [][]string{{"show", "K"}, {"export"}, {"export", "-f", "shell"}, {"export", "-f", "json"}, {"generate"}, {"ls"}} {
		app := &App{
			Stdin: strings.NewReader(""), Stdout: brokenWriter{}, Stderr: &bytes.Buffer{},
			Getenv: func(k string) string { return h.env[k] }, Auth: h.auth, Keys: h.keys,
		}
		root := NewRootCmd(app)
		root.SetArgs(args)
		err := root.Execute()
		app.Close()
		if err == nil || !strings.Contains(err.Error(), "disk full") {
			t.Errorf("%v: err = %v, want disk full", args, err)
		}
	}
}

func TestPipedListAllIncludesRemoved(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "GONE", "x")
	h.ok("", "rm", "GONE")
	h.ok("", "add", "KEEP", "x")
	h.ok("", "add", "BACK", "x")
	h.ok("", "rm", "BACK")
	h.ok("", "add", "BACK", "y")
	if got := h.ok("", "ls", "--all"); got != "BACK\nGONE\nKEEP\n" {
		t.Errorf("piped ls --all = %q", got)
	}
	if got := h.ok("", "ls"); got != "BACK\nKEEP\n" {
		t.Errorf("piped ls = %q", got)
	}
}

// Sourcing an exported .env in a shell must reproduce values and never
// expand or execute anything inside them.
func TestDotenvSafeToSource(t *testing.T) {
	values := []string{
		"`touch PWNED`",
		"$(touch PWNED)",
		"$HOME and ${PATH}",
		`back\slash "dq"`,
		"plain-value",
		`it's "quoted" $HOME ` + "`x`",
	}
	h := newHarness(t)
	for i, v := range values {
		h.ok("", "add", fmt.Sprintf("V%d", i), v)
	}
	dotenv := h.ok("", "export")
	dir := t.TempDir()
	script := dotenv
	for i := range values {
		script += fmt.Sprintf("printf '%%s\\0' \"$V%d\"\n", i)
	}
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sourcing failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "PWNED")); err == nil {
		t.Fatalf("sourcing the export executed a command:\n%s", dotenv)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	// single-quoted values come back exactly; the double-quoted fallback
	// (value contains a single quote) is still inert, if not byte-exact.
	for i, v := range values[:5] {
		if got[i] != v {
			t.Errorf("V%d sourced as %q, want %q", i, got[i], v)
		}
	}
	if !strings.Contains(got[5], "$HOME") || strings.Contains(got[5], os.Getenv("HOME")+" ") {
		t.Errorf("fallback value was expanded: %q", got[5])
	}
}

func TestClipboardClearConfiguration(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "K", "sensitive-value")
	_, stderr, err := h.run("", "cp", "K")
	if err != nil || string(h.clipboard) != "sensitive-value" || h.clearCount != 42 || h.clearAfter != 45*time.Second || h.clears != 1 || !strings.Contains(stderr, "clearing in 45s") {
		t.Fatalf("default: %q %d %s %d %q %v", h.clipboard, h.clearCount, h.clearAfter, h.clears, stderr, err)
	}
	h.env[EnvClipTime] = "12s"
	h.ok("", "cp", "K")
	if h.clearAfter != 12*time.Second || h.clears != 2 {
		t.Fatalf("environment: %s %d", h.clearAfter, h.clears)
	}
	h.ok("", "cp", "K", "--clear-after", "3s")
	if h.clearAfter != 3*time.Second || h.clears != 3 {
		t.Fatalf("flag: %s %d", h.clearAfter, h.clears)
	}
	h.ok("", "cp", "K", "--clear-after", "0")
	if h.clears != 3 {
		t.Fatalf("disabled: %d", h.clears)
	}
	h.env[EnvClipTime] = "invalid"
	h.fail("invalid", "cp", "K")
	h.ok("", "cp", "K", "--clear-after", "0")
	h.ok("", "__clipboard-clear", "--change-count", "99", "--after", "7s")
	if h.helperCount != 99 || h.helperDelay != 7*time.Second {
		t.Fatalf("helper: %d %s", h.helperCount, h.helperDelay)
	}
}

func TestRenameAndMultiRemoveCommands(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "A", "first")
	h.ok("", "add", "B", "second")
	h.ok("", "mv", "A", "C")
	if got := h.ok("", "history", "A", "--action", "rename"); !strings.Contains(got, "to C") {
		t.Fatalf("history: %s", got)
	}
	h.auth.Reasons = nil
	h.ok("", "rm", "B", "C")
	if len(h.auth.Reasons) != 1 || h.auth.Reasons[0] != "remove 2 secrets from default/default" {
		t.Fatalf("prompts: %v", h.auth.Reasons)
	}
}

func TestClipboardHelperArguments(t *testing.T) {
	got := clipboardClearArgs(42, 45*time.Second)
	want := []string{"__clipboard-clear", "--change-count", "42", "--after", "45s"}
	if !slices.Equal(got, want) {
		t.Fatalf("helper args: %q", got)
	}
}
