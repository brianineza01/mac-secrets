package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brianineza/mac-secrets/internal/guard"
	"github.com/brianineza/mac-secrets/internal/store"
)

type allowAllEvaluator struct{}

func (allowAllEvaluator) Evaluate(guard.Request) guard.PolicyDecision {
	return guard.PolicyDecision{Action: guard.ActionAllow}
}

// runSupervised executes a real child process through `mac-secrets run` using
// App.superviseChild (real LookPath, real pipes, real output scrubber).
func (h *harness) runSupervised(args ...string) (stdout, stderr string, err error) {
	return h.runSupervisedWithEvaluator(nil, args...)
}

func (h *harness) runSupervisedWithEvaluator(eval guard.Evaluator, args ...string) (stdout, stderr string, err error) {
	var out, errb bytes.Buffer
	app := &App{
		Stdin:     strings.NewReader(""),
		Stdout:    &out,
		Stderr:    &errb,
		Getenv:    func(k string) string { return h.env[k] },
		Environ:   func() []string { return []string{"PATH=" + os.Getenv("PATH")} },
		LookPath:  exec.LookPath,
		Evaluator: eval,
		Auth:      h.auth,
		Keys:      h.keys,
		ProcessAudit: func() store.Audit {
			return store.Audit{
				User:    "tester",
				UID:     "501",
				Parents: h.parents,
			}
		},
	}
	app.Supervise = app.superviseChild
	defer app.Close()
	root := NewRootCmd(app)
	root.SetArgs(args)
	err = root.Execute()
	return out.String(), errb.String(), err
}

func TestSupervisedRunScrubsStdoutStderrEncodedAndChunked(t *testing.T) {
	h := newHarness(t)
	secret := "sk-live-supersecret-987654"
	h.ok("", "add", "API_KEY", secret)

	b64 := base64.StdEncoding.EncodeToString([]byte(secret))
	hx := hex.EncodeToString([]byte(secret))

	// Use allowAllEvaluator in this unit test to exercise Layer 1 (scrubber)
	// directly even when a child intentionally emits raw, base64, hex, and
	// chunked secret bytes on both stdout and stderr.
	script := `
printf 'raw=%s\n' "$API_KEY"
printf 'err=%s\n' "$API_KEY" >&2
printf 'b64=%s\n' "$(printf '%s' "$API_KEY" | base64)"
printf 'hex=%s\n' "` + hx + `"
# Split secret across chunk boundaries with flushes
s="$API_KEY"
printf 'chunk='
printf '%s' "${s%??????????}"
sleep 0.02
printf '%s\n' "${s#????????????????}"
`
	stdout, stderr, err := h.runSupervisedWithEvaluator(allowAllEvaluator{}, "run", "--", "/bin/sh", "-c", script)
	if err != nil {
		t.Fatalf("supervised run failed: %v\nstdout=%q\nstderr=%q", err, stdout, stderr)
	}
	for _, forbidden := range []string{secret, b64, hx} {
		if strings.Contains(stdout, forbidden) || strings.Contains(stderr, forbidden) {
			t.Fatalf("output leaked %q!\nstdout=%q\nstderr=%q", forbidden, stdout, stderr)
		}
	}
	if !strings.Contains(stdout, "raw=[REDACTED:API_KEY]") {
		t.Errorf("missing raw redaction in stdout: %q", stdout)
	}
	if !strings.Contains(stderr, "err=[REDACTED:API_KEY]") {
		t.Errorf("missing stderr redaction: %q", stderr)
	}
	if !strings.Contains(stdout, "b64=[REDACTED:API_KEY]") {
		t.Errorf("missing base64 redaction in stdout: %q", stdout)
	}
	if !strings.Contains(stdout, "hex=[REDACTED:API_KEY]") {
		t.Errorf("missing hex redaction in stdout: %q", stdout)
	}
	if !strings.Contains(stdout, "chunk=[REDACTED:API_KEY]") {
		t.Errorf("missing chunk-boundary redaction in stdout: %q", stdout)
	}
}

func TestSupervisedRunRedactModeFailKillsChild(t *testing.T) {
	h := newHarness(t)
	secret := "super-secret-fail-mode-token"
	h.ok("", "add", "API_KEY", secret)

	stdout, _, err := h.runSupervisedWithEvaluator(allowAllEvaluator{}, "run", "--redact-mode=fail", "--", "/bin/sh", "-c", `printf 'leak:%s\n' "$API_KEY"; sleep 5; echo after`)
	if err == nil {
		t.Fatal("expected error in --redact-mode=fail")
	}
	if !strings.Contains(err.Error(), "blocked secret leak (API_KEY)") {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(stdout, secret) || strings.Contains(stdout, "after") {
		t.Fatalf("stdout leaked or child was not terminated: %q", stdout)
	}
}

func TestCLIEscapeFlagsRejected(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "API_KEY", "no-cli-escape-secret-12345")

	cases := [][]string{
		{"run", "--no-redact", "--", "true"},
		{"run", "--no-guard", "--", "true"},
		{"run", "--allow-escalated", "--", "true"},
		{"show", "--allow-agent", "API_KEY"},
		{"cp", "--allow-agent", "API_KEY"},
		{"export", "--allow-agent"},
		{"shell", "--allow-agent"},
		{"__inject-script", "--allow-agent"},
	}
	for _, args := range cases {
		h.fail("unknown flag", args...)
	}
}

func TestSupervisedRunExitCodeAndSignalSemantics(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "API_KEY", "unused-secret-value")

	// Exact non-zero exit status (42)
	_, _, err := h.runSupervised("run", "--", "/bin/sh", "-c", "exit 42")
	var exitErr *ExitError
	if !errors.As(err, &exitErr) || exitErr.Code != 42 || exitErr.Err != nil {
		t.Fatalf("exit 42: got err=%v (%T), want silent ExitError{Code: 42}", err, err)
	}

	// Signal termination (128 + SIGTERM(15) = 143)
	_, _, err = h.runSupervised("run", "--", "/bin/sh", "-c", "kill -TERM $$")
	exitErr = nil
	if !errors.As(err, &exitErr) || exitErr.Code != 143 {
		t.Fatalf("SIGTERM: got err=%v, want ExitError{Code: 143}", err)
	}
}

func TestPreExecutionASTGuardBlocksBeforePromptAndLogsAudit(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "API_KEY", "sk-live-secret-123456")

	tmpFile := filepath.Join(t.TempDir(), "leak.out")
	blockedCmds := [][]string{
		{"run", "--", "printenv"},
		{"run", "--", "env"},
		{"run", "--", "/bin/sh", "-c", `echo "$API_KEY"`},
		{"run", "--", "/bin/sh", "-c", `echo "$API_KEY" > ` + tmpFile},
		{"run", "--", "/bin/sh", "-c", `printf '%s' "$API_KEY" | base64`},
		{"run", "--", "python3", "-c", `import os; print(os.environ["API_KEY"])`},
		{"run", "--", "node", "-e", `console.log(process.env.API_KEY)`},
	}

	for _, args := range blockedCmds {
		h.auth.Reasons = nil
		_, _, err := h.run("", args...)
		if err == nil || !strings.Contains(err.Error(), "blocked by secret guard") {
			t.Errorf("%v: got err=%v, want blocked by secret guard", args, err)
		}
		if len(h.auth.Reasons) != 0 {
			t.Errorf("%v: triggered Touch ID prompt despite AST block: %v", args, h.auth.Reasons)
		}
	}
	if _, err := os.Stat(tmpFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("blocked command created file %s", tmpFile)
	}
	evs := h.events("--action", store.ActionGuardBlock)
	if len(evs) != len(blockedCmds) {
		t.Fatalf("guard.block audit events = %d, want %d", len(evs), len(blockedCmds))
	}
}

type stubEscalator struct {
	allow  bool
	reason string
	called int
	seen   guard.PolicyDecision
}

func (s *stubEscalator) Approve(_ context.Context, _ guard.Request, d guard.PolicyDecision) (bool, string, error) {
	s.called++
	s.seen = d
	return s.allow, s.reason, nil
}

func TestCustomEscalatorHookAndAgentModeEscalation(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "API_KEY", "sk-live-secret-123456")

	// 1. Custom Escalator denying opaque python3 -c
	esc := &stubEscalator{allow: false, reason: "remote approver denied"}
	var out, errb bytes.Buffer
	app := &App{
		Stdin:     strings.NewReader(""),
		Stdout:    &out,
		Stderr:    &errb,
		Getenv:    func(k string) string { return h.env[k] },
		Environ:   func() []string { return []string{"PATH=/bin"} },
		LookPath:  func(s string) (string, error) { return "/bin/" + s, nil },
		Exec:      func(path string, argv, env []string) error { h.execd = argv; return nil },
		Escalator: esc,
		Auth:      h.auth,
		Keys:      h.keys,
		ProcessAudit: func() store.Audit {
			return store.Audit{User: "tester", Parents: []store.Process{{PID: 1, Path: "/bin/sh"}}}
		},
	}
	root := NewRootCmd(app)
	root.SetArgs([]string{"run", "--", "python3", "-c", "import app; app.migrate()"})
	err := root.Execute()
	app.Close()
	if err == nil || !strings.Contains(err.Error(), "remote approver denied") {
		t.Fatalf("custom escalator deny: got %v", err)
	}
	if esc.called != 1 || esc.seen.Action != guard.ActionEscalate || esc.seen.RuleID != "interpreter-inline-opaque" {
		t.Fatalf("escalator state: called=%d seen=%+v", esc.called, esc.seen)
	}

	// 2. Custom Escalator approving opaque python3 -c in an agent session
	h.env["CLAUDECODE"] = "1"
	escAllow := &stubEscalator{allow: true}
	appAllow := &App{
		Stdin:     strings.NewReader(""),
		Stdout:    &bytes.Buffer{},
		Stderr:    &bytes.Buffer{},
		Getenv:    func(k string) string { return h.env[k] },
		Environ:   func() []string { return []string{"PATH=/bin"} },
		LookPath:  func(s string) (string, error) { return "/bin/" + s, nil },
		Exec:      func(path string, argv, env []string) error { h.execd = argv; return nil },
		Escalator: escAllow,
		Auth:      h.auth,
		Keys:      h.keys,
		ProcessAudit: func() store.Audit {
			return store.Audit{User: "tester", Parents: []store.Process{{PID: 1, Path: "/bin/sh"}}}
		},
	}
	rootAllow := NewRootCmd(appAllow)
	rootAllow.SetArgs([]string{"run", "--", "python3", "-c", "import app; app.migrate()"})
	err = rootAllow.Execute()
	appAllow.Close()
	if err != nil {
		t.Fatalf("custom escalator allow: got %v", err)
	}
	if escAllow.called != 1 {
		t.Fatalf("custom escalator allow called=%d, want 1", escAllow.called)
	}

	// 3. Default agent session blocks opaque python3 -c with no CLI escape
	h.fail("escalated command blocked in agent session", "run", "--", "python3", "-c", "import app; app.migrate()")
}

func TestAgentSessionGuardsShowExportAndInjectScript(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "API_KEY", "sk-live-secret-123456")

	// Via CLAUDECODE env var — every direct secret-revealing command is blocked.
	h.env["CLAUDECODE"] = "1"
	for _, args := range [][]string{{"show", "API_KEY"}, {"cp", "API_KEY"}, {"export"}, {"shell"}, {"__inject-script"}} {
		h.auth.Reasons = nil
		h.fail("blocked in an agent session", args...)
		if len(h.auth.Reasons) != 0 {
			t.Errorf("%v prompted in agent session: %v", args, h.auth.Reasons)
		}
	}
	delete(h.env, "CLAUDECODE")

	// Outside an agent session, normal commands succeed.
	if got := h.ok("", "show", "API_KEY"); got != "sk-live-secret-123456" {
		t.Fatalf("show = %q", got)
	}
	h.ok("", "cp", "API_KEY")
	if string(h.clipboard) != "sk-live-secret-123456" {
		t.Fatalf("cp clipboard = %q", h.clipboard)
	}
	if got := h.ok("", "export"); !strings.Contains(got, "API_KEY=") {
		t.Fatalf("export = %q", got)
	}
	h.ok("", "shell")
	if got := h.ok("", "__inject-script"); !strings.Contains(got, "export API_KEY=") {
		t.Fatalf("__inject-script = %q", got)
	}

	// Via AI_AGENT env var
	h.env["AI_AGENT"] = "true"
	h.fail("env:AI_AGENT", "show", "API_KEY")
	delete(h.env, "AI_AGENT")

	// Via non-TTY agent parent process detection
	h.parents = []store.Process{{PID: 99, Path: "/usr/local/bin/claude"}}
	h.fail("parent:claude", "show", "API_KEY")
	h.parents = nil
}

func TestSupervisedRunBackgroundDescendantAndWriteErrorDoNotHang(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "API_KEY", "sk-live-secret-123456")

	// 1. Background child inheriting stdout/stderr must not hang `run` for 5s.
	start := time.Now()
	_, _, err := h.runSupervised("run", "--", "/bin/sh", "-c", "sleep 5 & exit 0")
	if err != nil {
		t.Fatalf("background descendant run failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("run waited %v for background descendant", elapsed)
	}

	// 2. Destination write error must propagate without deadlocking the child.
	var errb bytes.Buffer
	app := &App{
		Stdin:    strings.NewReader(""),
		Stdout:   brokenWriter{},
		Stderr:   &errb,
		Getenv:   func(k string) string { return h.env[k] },
		Environ:  func() []string { return []string{"PATH=" + os.Getenv("PATH")} },
		LookPath: exec.LookPath,
		Auth:     h.auth,
		Keys:     h.keys,
		ProcessAudit: func() store.Audit {
			return store.Audit{User: "tester", Parents: []store.Process{{PID: 1, Path: "/bin/sh"}}}
		},
	}
	app.Supervise = app.superviseChild
	defer app.Close()
	root := NewRootCmd(app)
	root.SetArgs([]string{"run", "--", "/bin/sh", "-c", "yes hello | head -n 5000"})
	err = root.Execute()
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("write error = %v, want disk full", err)
	}
}

func TestSupervisedPTYSeparatesRedirectedStderrAndScrubsBoth(t *testing.T) {
	if !ptySupported {
		t.Skip("PTY test requires darwin")
	}
	// Allocate a host PTY so supervisePTY has a real TTY for stdin/stdout while
	// stderr is redirected to a non-TTY buffer (simulating `2>err.log`).
	hostMaster, hostSlave, err := openPTY()
	if err != nil {
		t.Skipf("openPTY unavailable in environment: %v", err)
	}
	defer hostMaster.Close()
	defer hostSlave.Close()

	var stderrBuf bytes.Buffer
	secret := "sk-live-pty-secret-999999"
	app := &App{
		Stdin:     hostSlave,
		Stdout:    hostSlave,
		Stderr:    &stderrBuf,
		StdinTTY:  true,
		StdoutTTY: true,
	}

	// Drain hostMaster asynchronously and send a line to child stdin through the PTY.
	var ptyOut bytes.Buffer
	doneRead := make(chan struct{})
	go func() {
		defer close(doneRead)
		buf := make([]byte, 4096)
		for {
			n, rerr := hostMaster.Read(buf)
			if n > 0 {
				ptyOut.Write(buf[:n])
			}
			if rerr != nil {
				return
			}
		}
	}()
	go func() {
		time.Sleep(30 * time.Millisecond)
		_, _ = hostMaster.Write([]byte("ping\n"))
	}()

	err = app.supervisePTY(
		context.Background(),
		"/bin/sh",
		[]string{"/bin/sh", "-c", `IFS= read -r line; printf 'in=%s out=%s\n' "$line" "$API_KEY"; printf 'err=%s\n' "$API_KEY" >&2`},
		[]string{"PATH=" + os.Getenv("PATH"), "API_KEY=" + secret},
		hostSlave,
		hostSlave,
		RunOptions{
			Secrets:    []guard.Secret{{Name: "API_KEY", Value: secret}},
			RedactMode: guard.RedactModeRedact,
		},
	)
	// Allow buffered bytes to flush to hostMaster, then close master to stop reader.
	time.Sleep(20 * time.Millisecond)
	_ = hostMaster.Close()
	<-doneRead

	if err != nil {
		t.Fatalf("supervisePTY failed: %v", err)
	}
	if strings.Contains(ptyOut.String(), secret) || strings.Contains(stderrBuf.String(), secret) {
		t.Fatalf("secret leaked! pty=%q stderr=%q", ptyOut.String(), stderrBuf.String())
	}
	if !strings.Contains(ptyOut.String(), "in=ping out=[REDACTED:API_KEY]") {
		t.Errorf("pty stdout missing scrubbed output: %q", ptyOut.String())
	}
	if !strings.Contains(stderrBuf.String(), "err=[REDACTED:API_KEY]") {
		t.Errorf("redirected stderr missing scrubbed output: %q", stderrBuf.String())
	}
	if strings.Contains(ptyOut.String(), "err=") {
		t.Errorf("redirected stderr leaked into PTY stdout: %q", ptyOut.String())
	}
}

type slowWriter struct {
	delay time.Duration
	buf   bytes.Buffer
}

func (s *slowWriter) Write(p []byte) (int, error) {
	time.Sleep(s.delay)
	return s.buf.Write(p)
}

func TestSupervisedRunSlowWriterPreservesOutputAndFailMode(t *testing.T) {
	h := newHarness(t)
	secret := "sk-live-slow-writer-secret-888"
	h.ok("", "add", "API_KEY", secret)

	// 1. Slow destination writer (250ms > 100ms idle grace) must not be truncated.
	slow := &slowWriter{delay: 250 * time.Millisecond}
	var errb bytes.Buffer
	app := &App{
		Stdin:     strings.NewReader(""),
		Stdout:    slow,
		Stderr:    &errb,
		Getenv:    func(k string) string { return h.env[k] },
		Environ:   func() []string { return []string{"PATH=" + os.Getenv("PATH")} },
		LookPath:  exec.LookPath,
		Evaluator: allowAllEvaluator{},
		Auth:      h.auth,
		Keys:      h.keys,
		ProcessAudit: func() store.Audit {
			return store.Audit{User: "tester", Parents: []store.Process{{PID: 1, Path: "/bin/sh"}}}
		},
	}
	app.Supervise = app.superviseChild
	root := NewRootCmd(app)
	root.SetArgs([]string{"run", "--", "/bin/sh", "-c", `printf 'before\n%s\nafter\n' "$API_KEY"`})
	err := root.Execute()
	app.Close()
	if err != nil {
		t.Fatalf("slow writer run failed: %v", err)
	}
	if !strings.Contains(slow.buf.String(), "[REDACTED:API_KEY]") || !strings.Contains(slow.buf.String(), "after") {
		t.Fatalf("slow writer output truncated or unscrubbed: %q", slow.buf.String())
	}

	// 2. Slow writer in --redact-mode=fail must still catch a final leaked secret.
	slowFail := &slowWriter{delay: 250 * time.Millisecond}
	app2 := &App{
		Stdin:     strings.NewReader(""),
		Stdout:    slowFail,
		Stderr:    &bytes.Buffer{},
		Getenv:    func(k string) string { return h.env[k] },
		Environ:   func() []string { return []string{"PATH=" + os.Getenv("PATH")} },
		LookPath:  exec.LookPath,
		Evaluator: allowAllEvaluator{},
		Auth:      h.auth,
		Keys:      h.keys,
		ProcessAudit: func() store.Audit {
			return store.Audit{User: "tester", Parents: []store.Process{{PID: 1, Path: "/bin/sh"}}}
		},
	}
	app2.Supervise = app2.superviseChild
	root2 := NewRootCmd(app2)
	root2.SetArgs([]string{"run", "--redact-mode=fail", "--", "/bin/sh", "-c", `printf 'head\n%s' "$API_KEY"`})
	err = root2.Execute()
	app2.Close()
	if err == nil || !strings.Contains(err.Error(), "blocked secret leak (API_KEY)") {
		t.Fatalf("slow writer fail mode missed leak: err=%v out=%q", err, slowFail.buf.String())
	}
}
