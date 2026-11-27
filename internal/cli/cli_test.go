package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	t              *testing.T
	db             string
	keys           *keychain.Memory
	auth           *auth.Fake
	clipboard      []byte
	clearCount     int64
	clearAfter     time.Duration
	clears         int
	helperCount    int64
	helperDelay    time.Duration
	now            time.Time
	tty            bool
	env            map[string]string
	execd          []string // argv + env passed to Exec
	password       string   // returned by the hidden prompt
	passwordReads  int
	stdinReads     int
	launchClearErr error
	clearCalls     int
	clip           func() ([]byte, error)
}

type countReader struct {
	r io.Reader
	n *int
}

func (c countReader) Read(p []byte) (int, error) {
	*c.n++
	return c.r.Read(p)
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
	h.stdinReads = 0
	h.passwordReads = 0
	var out, errb bytes.Buffer
	app := &App{
		Stdin:     countReader{strings.NewReader(stdin), &h.stdinReads},
		Stdout:    &out,
		Stderr:    &errb,
		StdinTTY:  h.tty,
		StdoutTTY: h.tty,
		ReadPassword: func(prompt string) ([]byte, error) {
			h.passwordReads++
			return []byte(h.password), nil
		},
		Getenv:    func(k string) string { return h.env[k] },
		Environ:   func() []string { return []string{"PATH=/bin"} },
		Clipboard: func(b []byte) (int64, error) { h.clipboard = bytes.Clone(b); return 42, nil },
		LaunchClipboardClear: func(count int64, after time.Duration) error {
			h.clearCount = count
			h.clearAfter = after
			h.clears++
			return h.launchClearErr
		},
		ClearClipboard: func(count int64) (bool, error) {
			h.helperCount = count
			h.clearCalls++
			return true, nil
		},
		Sleep: func(d time.Duration) { h.helperDelay = d },
		Now: func() time.Time {
			if h.now.IsZero() {
				return time.Now()
			}
			return h.now
		},
		LookPath: func(s string) (string, error) { return "/bin/" + s, nil },
		Exec: func(path string, argv, env []string) error {
			h.execd = append(append([]string{path}, argv...), env...)
			return nil
		},
		Auth:          h.auth,
		Keys:          h.keys,
		ReadClipboard: h.clip,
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
	_, _, err := h.run("", "show", "bad key")
	if err == nil {
		t.Fatal("bad key succeeded")
	}
	if msg := FormatError(err); msg != "Specify a key of letters, digits, dots, dashes and underscores." {
		t.Fatalf("key rule = %q", msg)
	}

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
	// generated values never get a hint, also when they replace a typed one
	h.ok("", "update", "TYPED", "-g")
	for _, line := range strings.Split(h.ok("", "ls", "--long"), "\n") {
		if f := strings.Fields(line); len(f) > 1 && (f[0] == "GEN" || f[0] == "TYPED") && f[1] != "-" {
			t.Errorf("generated value has a hint: %q", line)
		}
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

func TestImportNewOverwriteConflictAndDryRun(t *testing.T) {
	h := newHarness(t)
	_, stderr, err := h.run("API_KEY=sk-live-0123456789\nDB=postgres\n", "import")
	if err != nil {
		t.Fatal(err)
	}
	if len(h.auth.Reasons) != 0 {
		t.Fatalf("new keys prompted: %v", h.auth.Reasons)
	}
	if !strings.Contains(stderr, "Imported 2 new, updated 0, skipped 0 into default/default") {
		t.Fatalf("stderr = %q", stderr)
	}
	if got := h.ok("", "show", "API_KEY"); got != "sk-live-0123456789" {
		t.Fatalf("API_KEY = %q", got)
	}

	h.auth.Reasons = nil
	_, stderr, err = h.run("API_KEY=new-value\nOTHER=fresh\n", "import", "--overwrite")
	if err != nil {
		t.Fatal(err)
	}
	if len(h.auth.Reasons) != 1 || h.auth.Reasons[0] != "overwrite 1 secret in default/default" {
		t.Fatalf("prompts = %q", h.auth.Reasons)
	}
	if !strings.Contains(stderr, "Imported 1 new, updated 1, skipped 0 into default/default") {
		t.Fatalf("stderr = %q", stderr)
	}
	if got := h.ok("", "show", "API_KEY"); got != "new-value" {
		t.Fatalf("overwritten = %q", got)
	}
	if got := h.ok("", "show", "OTHER"); got != "fresh" {
		t.Fatalf("added = %q", got)
	}

	// a refused overwrite writes neither the update nor the new key
	h.auth.Err = auth.ErrCanceled
	h.auth.Reasons = nil
	if _, _, err := h.run("API_KEY=nope\nNEVER=1\n", "import", "--overwrite"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "canceled") {
		t.Fatalf("refused: %v", err)
	}
	if len(h.auth.Reasons) != 1 {
		t.Fatalf("refused prompts = %q", h.auth.Reasons)
	}
	h.auth.Err = nil
	if got := h.ok("", "show", "API_KEY"); got != "new-value" {
		t.Fatalf("refused changed API_KEY to %q", got)
	}
	h.fail("not found", "show", "NEVER")

	// conflicts abort before any write and do not prompt
	h.auth.Reasons = nil
	if _, _, err := h.run("API_KEY=again\nALSO=1\n", "import"); err == nil || !strings.Contains(err.Error(), "API_KEY") {
		t.Fatalf("conflict: %v", err)
	}
	if len(h.auth.Reasons) != 0 {
		t.Fatalf("conflict prompted: %v", h.auth.Reasons)
	}
	if got := h.ok("", "show", "API_KEY"); got != "new-value" {
		t.Fatalf("conflict changed API_KEY to %q", got)
	}
	h.fail("not found", "show", "ALSO")

	h.auth.Reasons = nil
	_, stderr, err = h.run("API_KEY=ghost\nDRY=1\n", "import", "--overwrite", "--dry-run")
	if err != nil {
		t.Fatal(err)
	}
	if len(h.auth.Reasons) != 0 {
		t.Fatalf("dry run prompted: %v", h.auth.Reasons)
	}
	for _, want := range []string{"would update API_KEY", "would add DRY", "Imported 1 new, updated 1, skipped 0 into default/default (dry run)"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("dry run stderr missing %q:\n%s", want, stderr)
		}
	}
	if got := h.ok("", "show", "API_KEY"); got != "new-value" {
		t.Fatalf("dry run wrote %q", got)
	}
	h.fail("not found", "show", "DRY")
}

func TestImportFlags(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "KEEP", "old")
	_, stderr, err := h.run("KEEP=new\nNEW=1\n", "import", "--skip-existing")
	if err != nil {
		t.Fatal(err)
	}
	if len(h.auth.Reasons) != 0 {
		t.Fatalf("skip-existing prompted: %v", h.auth.Reasons)
	}
	if got := h.ok("", "show", "KEEP"); got != "old" {
		t.Fatalf("skip-existing overwrote: %q", got)
	}
	if !strings.Contains(stderr, "Imported 1 new, updated 0, skipped 1") {
		t.Fatalf("stderr = %q", stderr)
	}

	h.ok("TF_VAR_DB=postgres\n", "import", "--strip-prefix", "TF_VAR_")
	if got := h.ok("", "show", "DB"); got != "postgres" {
		t.Fatalf("strip = %q", got)
	}
	h.ok("X=1\n", "import", "--prefix", "APP_")
	if got := h.ok("", "show", "APP_X"); got != "1" {
		t.Fatalf("prefix = %q", got)
	}

	h.env["HOME"] = "/Users/me"
	h.ok("A=hello\nB=$A\nC=${HOME}/x\nD='${HOME}'\nE=${MISSING:-fallback}\n", "import", "--expand")
	for k, want := range map[string]string{"A": "hello", "B": "hello", "C": "/Users/me/x", "D": "${HOME}", "E": "fallback"} {
		if got := h.ok("", "show", k); got != want {
			t.Errorf("expand %s = %q, want %q", k, got, want)
		}
	}
	h2 := newHarness(t)
	h2.ok("A=hello\nB=$A\n", "import")
	if got := h2.ok("", "show", "B"); got != "$A" {
		t.Fatalf("expand default off: %q", got)
	}

	_, stderr, err = h.run("DUP=1\nDUP=2\n", "import")
	if err != nil || !strings.Contains(stderr, `warning: "DUP" defined again`) {
		t.Fatalf("duplicate: %v %q", err, stderr)
	}
	if got := h.ok("", "show", "DUP"); got != "2" {
		t.Fatalf("last duplicate = %q", got)
	}

	if _, _, err := h.run("GOOD=1\nbad key=2\n", "import"); err == nil {
		t.Fatal("invalid key imported")
	}
	h.fail("not found", "show", "GOOD")
	_, stderr, err = h.run("GOOD=1\nbad key=2\n", "import", "--skip-invalid")
	if err != nil || !strings.Contains(stderr, "invalid key") {
		t.Fatalf("skip invalid key: %v %q", err, stderr)
	}
	if got := h.ok("", "show", "GOOD"); got != "1" {
		t.Fatalf("GOOD = %q", got)
	}

	src := "good = \"ok\"\ncount = 1\n"
	if _, _, err := h.run(src, "import", "--format", "tfvars"); err == nil {
		t.Fatal("non-string tfvars imported")
	}
	h.fail("not found", "show", "good")
	_, stderr, err = h.run(src, "import", "--format", "tfvars", "--skip-invalid")
	if err != nil || !strings.Contains(stderr, "skipping \"count\"") {
		t.Fatalf("skip non-string: %v %q", err, stderr)
	}
	if got := h.ok("", "show", "good"); got != "ok" {
		t.Fatalf("good = %q", got)
	}
	if _, _, err := h.run("resource \"x\" \"y\" {\n  a = \"b\"\n}\n", "import", "--format", "tfvars", "--skip-invalid"); err == nil || !strings.Contains(err.Error(), "blocks") {
		t.Fatalf("block: %v", err)
	}

	h.ok("API_KEY=sk-live-0123456789\n", "import", "--no-hint", "--overwrite")
	if out := h.ok("", "ls", "--long"); strings.Contains(out, "sk-") {
		t.Fatalf("hint stored:\n%s", out)
	}

	if _, _, err := h.run("A=1\n", "import", "--format", "json", "--expand"); err == nil || !strings.Contains(err.Error(), "--expand") {
		t.Fatalf("expand on json: %v", err)
	}
}

func TestImportAutoFormat(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	tf := filepath.Join(dir, "secrets.auto.tfvars")
	if err := os.WriteFile(tf, []byte("FROM_TF = \"yes\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	js := filepath.Join(dir, "secrets.tfvars.json")
	if err := os.WriteFile(js, []byte("{\"FROM_JSON\": \"yes\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	envf := filepath.Join(dir, ".env")
	if err := os.WriteFile(envf, []byte("FROM_DOTENV=yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.ok("", "import", tf)
	h.ok("", "import", js)
	h.ok("", "import", envf)
	h.ok("FROM_STDIN=yes\n", "import", "-")
	for _, k := range []string{"FROM_TF", "FROM_JSON", "FROM_DOTENV", "FROM_STDIN"} {
		if got := h.ok("", "show", k); got != "yes" {
			t.Errorf("%s = %q", k, got)
		}
	}
}

func TestExportImportRoundTrip(t *testing.T) {
	h := newHarness(t)
	values := map[string]string{
		"PLAIN":   "hello",
		"QUOTED":  "it's \"quoted\" $HOME `tick`",
		"MULTI":   "line1\nline2",
		"DOLLAR":  "cost is ${PRICE}",
		"PERCENT": "name %{if}",
		"EMPTY":   "",
		"SPACED":  "  x  ",
		"UNICODE": "café",
		"SLASH":   `a\b`,
		"ANGLE":   "<tag>&",
	}
	var keys []string
	for k := range values {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		h.ok("", "add", k, values[k])
	}
	for _, format := range []string{"dotenv", "json", "tfvars", "tfvars-json"} {
		out := h.ok("", "export", "-f", format)
		envName := "rt" + strings.ReplaceAll(format, "-", "")
		h.ok("", "env", "add", envName)
		before := len(h.auth.Reasons)
		_, stderr, err := h.run(out, "-e", envName, "import", "--format", format)
		if err != nil {
			t.Fatalf("%s import: %v\nstderr %s\nexport:\n%s", format, err, stderr, out)
		}
		if len(h.auth.Reasons) != before {
			t.Fatalf("%s import prompted: %v", format, h.auth.Reasons[before:])
		}
		for _, k := range keys {
			if got := h.ok("", "-e", envName, "show", k); got != values[k] {
				t.Errorf("%s %s = %q, want %q\nexport:\n%s", format, k, got, values[k], out)
			}
		}
	}
}

func TestPrefixAndLowercase(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "DB_PASSWORD", "s3cret")
	h.ok("", "add", "API_KEY", "k")
	h.ok("", "add", "my.key", "dotted")

	out, stderr, err := h.run("", "export", "-f", "shell", "--prefix", "TF_VAR_", "--lowercase")
	if err != nil {
		t.Fatal(err)
	}
	if out != "export TF_VAR_api_key='k'\nexport TF_VAR_db_password='s3cret'\n" {
		t.Fatalf("shell = %q", out)
	}
	if !strings.Contains(stderr, "skipping \"TF_VAR_my.key\"") {
		t.Fatalf("stderr = %q", stderr)
	}

	out, stderr, err = h.run("", "export", "-f", "tfvars", "--prefix", "TF_VAR_", "--lowercase")
	if err != nil {
		t.Fatal(err)
	}
	// hclwrite aligns the equals signs, so the spacing is not a single space.
	if !strings.Contains(out, "TF_VAR_db_password") || !strings.Contains(out, "\"s3cret\"") || !strings.Contains(out, "TF_VAR_api_key") || !strings.Contains(out, "\"k\"") {
		t.Fatalf("tfvars = %q", out)
	}
	if strings.Contains(out, "my.key") || !strings.Contains(stderr, "not a valid Terraform") {
		t.Fatalf("tfvars skipped dotted?\n%s\n%s", out, stderr)
	}

	h.ok("", "run", "--prefix", "TF_VAR_", "--lowercase", "--", "terraform", "plan")
	want := []string{"/bin/terraform", "terraform", "plan", "PATH=/bin", "TF_VAR_api_key=k", "TF_VAR_db_password=s3cret"}
	if !slices.Equal(h.execd, want) {
		t.Fatalf("exec = %q", h.execd)
	}

	h.ok("", "add", "A", "1")
	h.ok("", "add", "a", "2")
	h.fail("both map", "export", "--lowercase")
}

func TestValueCheckedBeforeRead(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "K", "original")

	h.tty = true
	h.password = "should-not-be-used"
	h.fail("already exists", "add", "K")
	if h.passwordReads != 0 {
		t.Fatalf("add existing prompted (%d)", h.passwordReads)
	}
	h.fail("not found", "update", "missing")
	if h.passwordReads != 0 {
		t.Fatalf("update missing prompted (%d)", h.passwordReads)
	}
	_, _, err := h.run("", "add", "bad key")
	if err == nil || FormatError(err) != "Specify a key of letters, digits, dots, dashes and underscores." {
		t.Fatalf("key rule: %v", err)
	}
	if h.passwordReads != 0 {
		t.Fatal("invalid key prompted")
	}

	h.tty = false
	h.fail("already exists", "add", "K")
	if h.stdinReads != 0 {
		t.Fatalf("add existing read stdin (%d)", h.stdinReads)
	}
	h.fail("not found", "update", "missing")
	if h.stdinReads != 0 {
		t.Fatalf("update missing read stdin (%d)", h.stdinReads)
	}
	h.ok("from-stdin", "add", "FRESH")
	if h.stdinReads == 0 {
		t.Fatal("stdin add did not read")
	}
	if got := h.ok("", "show", "FRESH"); got != "from-stdin" {
		t.Fatalf("FRESH = %q", got)
	}
	h.ok("next", "set", "K")
	if h.stdinReads == 0 {
		t.Fatal("set did not read")
	}
	if got := h.ok("", "show", "K"); got != "next" {
		t.Fatalf("K = %q", got)
	}
}

func TestExportTFRejectsTfvars(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "K", "v")
	h.auth.Reasons = nil
	for _, format := range []string{"tfvars", "tfvars-json"} {
		h.fail("--tf is for environment variables; use -f tfvars for Terraform variable files", "export", "--tf", "-f", format)
	}
	if len(h.auth.Reasons) != 0 {
		t.Fatalf("doomed export prompted: %v", h.auth.Reasons)
	}
	out := h.ok("", "export", "--tf")
	if !strings.Contains(out, "TF_VAR_k=") && !strings.Contains(out, "TF_VAR_k:") && !strings.Contains(out, "TF_VAR_k") {
		t.Fatalf("dotenv --tf: %s", out)
	}
}

func TestRunPassesAnyNameWithoutPrefix(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "my-key", "dash")
	h.ok("", "add", "a.b", "dot")
	_, stderr, err := h.run("", "run", "--", "cmd")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stderr, "skipping") {
		t.Fatalf("run warned: %s", stderr)
	}
	if !slices.Contains(h.execd, "my-key=dash") || !slices.Contains(h.execd, "a.b=dot") {
		t.Fatalf("exec %q", h.execd)
	}
}

func TestClipboardClearLaunchFailure(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "K", "secret-value")
	h.launchClearErr = errors.New("fork failed")
	_, _, err := h.run("", "cp", "K")
	if err == nil || !strings.Contains(err.Error(), "schedule clipboard clearing") || !strings.Contains(err.Error(), "fork failed") {
		t.Fatalf("err = %v", err)
	}
	if h.clearCalls != 1 || h.helperCount != 42 {
		t.Fatalf("clear calls=%d count=%d", h.clearCalls, h.helperCount)
	}
	if string(h.clipboard) != "secret-value" {
		t.Fatalf("copy did not happen: %q", h.clipboard)
	}
}

func listEvents(t *testing.T, h *harness) string {
	t.Helper()
	return h.ok("", "history", "--all")
}

func TestImportLenientFormatsViaStdin(t *testing.T) {
	h := newHarness(t)
	h.ok("export A1=one\nset A2=two\nsetx A3 three\n$Env:A4 = \"four\"\nset -x A5 five\n", "import")
	h.ok("[default]\naws_access_key_id = AKIAX\naws_secret_access_key = sekret\n", "import")
	prompts := len(h.auth.Reasons)
	for k, want := range map[string]string{"A1": "one", "A2": "two", "A3": "three", "A4": "four", "A5": "five"} {
		if got := h.ok("", "show", k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if prompts != 0 {
		t.Fatalf("prompted: %v", h.auth.Reasons)
	}
}

func TestImportClipboardAndUppercase(t *testing.T) {
	h := newHarness(t)
	h.clip = func() ([]byte, error) { return []byte("lower_key=v1\n"), nil }
	h.ok("", "import", "--clipboard", "--uppercase")
	if got := h.ok("", "show", "LOWER_KEY"); got != "v1" {
		t.Fatalf("LOWER_KEY = %q", got)
	}
	_, _, err := h.run("", "import", "--clipboard", "x.env")
	if err == nil || !strings.Contains(err.Error(), "--clipboard") {
		t.Fatalf("conflict: %v", err)
	}
	h.clip = func() ([]byte, error) { return nil, errors.New("no pbpaste") }
	if _, _, err := h.run("", "import", "--clipboard"); err == nil {
		t.Fatal("clipboard error ignored")
	}
}

func TestImportErrorRowsFailWithoutWriting(t *testing.T) {
	h := newHarness(t)
	for _, args := range [][]string{{"import"}, {"import", "--dry-run"}} {
		_, stderr, err := h.run("GOOD=1\nthis is not valid\n", args...)
		if err == nil || !strings.Contains(stderr, "line 2: can't parse") {
			t.Fatalf("%v: err=%v stderr=%q", args, err, stderr)
		}
		h.fail("not found", "show", "GOOD")
	}
}

func importTTYFixture(t *testing.T) (*harness, string) {
	h := newHarness(t)
	h.ok("", "add", "A", "old")
	h.ok("", "add", "B", "old")
	f := filepath.Join(t.TempDir(), "in.env")
	if err := os.WriteFile(f, []byte("A=new\nB=new\nC=new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.tty = true
	h.auth.Reasons = nil
	return h, f
}

func TestImportPromptDecisions(t *testing.T) {
	cases := []struct {
		name, answers string
		a, b, c       string
		prompts       int
		fail          bool
	}{
		{"update all", "u\n", "new", "new", "new", 1, false},
		{"skip existing", "s\n", "old", "old", "new", 0, false},
		{"choose", "c\ny\nn\n", "new", "old", "new", 1, false},
		{"invalid then valid", "x\n\nU\n", "new", "new", "new", 1, false},
		{"choose invalid then valid", "c\nmaybe\nn\ny\n", "old", "new", "new", 1, false},
		{"abort", "a\n", "old", "old", "", 0, true},
		{"eof", "", "old", "old", "", 0, true},
		{"eof mid choose", "c\ny\n", "old", "old", "", 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, f := importTTYFixture(t)
			_, stderr, err := h.run(tc.answers, "import", f)
			if tc.fail {
				if err == nil || !strings.Contains(err.Error(), "import aborted") {
					t.Fatalf("err = %v", err)
				}
			} else if err != nil {
				t.Fatalf("%v\n%s", err, stderr)
			}
			if !strings.Contains(stderr, "2 existing keys: [u]pdate all / [s]kip existing / [c]hoose each / [a]bort? ") {
				t.Fatalf("stderr = %q", stderr)
			}
			h.tty = false
			prompts := len(h.auth.Reasons)
			if got := h.ok("", "show", "A"); got != tc.a {
				t.Errorf("A = %q, want %q", got, tc.a)
			}
			if got := h.ok("", "show", "B"); got != tc.b {
				t.Errorf("B = %q, want %q", got, tc.b)
			}
			if tc.c == "" {
				h.fail("not found", "show", "C")
			} else if got := h.ok("", "show", "C"); got != tc.c {
				t.Errorf("C = %q", got)
			}
			if prompts != tc.prompts {
				t.Errorf("prompts = %d (%q), want %d", prompts, h.auth.Reasons, tc.prompts)
			}
		})
	}
}

func TestImportChooseAsksPerKey(t *testing.T) {
	h, f := importTTYFixture(t)
	_, stderr, err := h.run("c\ny\nn\n", "import", f)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Update A? [y/n] ", "Update B? [y/n] ", "Imported 1 new, updated 1, skipped 1"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing %q: %q", want, stderr)
		}
	}
}

func TestImportNoPromptWithoutTTYOrWithDryRun(t *testing.T) {
	h, f := importTTYFixture(t)
	h.tty = false
	if _, _, err := h.run("u\n", "import", f); err == nil || !strings.Contains(err.Error(), "import aborted, existing keys would be overwritten") {
		t.Fatalf("non-tty: %v", err)
	}
	h.tty = true
	_, stderr, err := h.run("u\n", "import", "--dry-run", f)
	if err == nil || !strings.Contains(err.Error(), "import aborted, existing keys would be overwritten: A, B") || strings.Contains(stderr, "[u]pdate all") {
		t.Fatalf("dry run: %v %q", err, stderr)
	}
	if len(h.auth.Reasons) != 0 {
		t.Fatalf("prompted: %v", h.auth.Reasons)
	}
	h.tty = false
	if got := h.ok("", "show", "A"); got != "old" {
		t.Fatalf("A = %q", got)
	}
	h.fail("not found", "show", "C")
}

func TestImportEventsTaggedViaImport(t *testing.T) {
	h := newHarness(t)
	h.ok("NEW_ONE=1\n", "import")
	if out := listEvents(t, h); !strings.Contains(out, "via import") {
		t.Fatalf("history:\n%s", out)
	}
}
