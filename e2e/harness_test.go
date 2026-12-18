//go:build e2e

// Package e2e drives a real mac-secrets binary built with the e2e_auth tag.
// The fake authenticator answers every Touch ID request without a sheet and
// logs it; the tagged binary also disables Keychain user interaction so any
// would-be dialog fails instead of appearing. Everything else (SQLite, the
// login Keychain, NSPasteboard, shells, Terraform, the HTTP server and Chrome)
// is real.
package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const servicePrefix = "mac-secrets-e2e-"

var (
	binary    string
	scriptDir string
	startedAt = time.Now()

	// Services of every live harness, so an interrupted run can still clean its Keychain items.
	servicesMu sync.Mutex
	services   = map[string]bool{}

	statsMu sync.Mutex
	prompts = map[string]int{}

	artifactsOnce sync.Once
	artifactsDir  string
)

// jxa scripts run through osascript; they only touch the pasteboard in-process.
const (
	jxaSnapshot = `ObjC.import('AppKit');
var pb = $.NSPasteboard.generalPasteboard;
var items = ObjC.unwrap(pb.pasteboardItems) || [];
var out = [];
items.forEach(function (item) {
  var rec = [];
  ObjC.unwrap(item.types).forEach(function (t) {
    try {
      var d = item.dataForType(t);
      rec.push({type: ObjC.unwrap(t), data: ObjC.unwrap(d.base64EncodedStringWithOptions(0))});
    } catch (e) {}
  });
  out.push(rec);
});
JSON.stringify(out);`
	jxaRestore = `function run(argv) {
  ObjC.import('AppKit'); ObjC.import('Foundation');
  var s = $.NSString.stringWithContentsOfFileEncodingError(argv[0], $.NSUTF8StringEncoding, $());
  var items = JSON.parse(ObjC.unwrap(s));
  var pb = $.NSPasteboard.generalPasteboard;
  pb.clearContents;
  var objs = [];
  items.forEach(function (rec) {
    var item = $.NSPasteboardItem.alloc.init;
    rec.forEach(function (r) {
      var d = $.NSData.alloc.initWithBase64EncodedStringOptions(r.data, 0);
      item.setDataForType(d, r.type);
    });
    objs.push(item);
  });
  if (objs.length) pb.writeObjects($(objs));
  return 'ok';
}`
	jxaTypes = `ObjC.import('AppKit');
var pb = $.NSPasteboard.generalPasteboard;
var types = ObjC.unwrap(pb.types) || [];
JSON.stringify(types.map(function (t) { return ObjC.unwrap(t); }));`
)

func jxa(script string, args ...string) (string, error) {
	sum := sha256.Sum256([]byte(script))
	path := filepath.Join(scriptDir, hex.EncodeToString(sum[:6])+".js")
	if err := os.WriteFile(path, []byte(script), 0600); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "osascript", append([]string{"-l", "JavaScript", path}, args...)...).Output()
	return strings.TrimSpace(string(out)), err
}

func pbpaste() (string, error) {
	b, err := exec.Command("pbpaste").Output()
	return string(b), err
}

func pbcopy(text string) error {
	c := exec.Command("pbcopy")
	c.Stdin = strings.NewReader(text)
	return c.Run()
}

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) (code int) {
	var err error
	scriptDir, err = os.MkdirTemp("", "mac-secrets-e2e-bin-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer os.RemoveAll(scriptDir)

	// Save the owner's whole pasteboard (every type), plus its text as a fallback.
	savedText, err := pbpaste()
	if err != nil {
		fmt.Fprintf(os.Stderr, "save clipboard: %v\n", err)
		return 1
	}
	savedItems, err := jxa(jxaSnapshot)
	if err != nil {
		fmt.Fprintf(os.Stderr, "snapshot clipboard: %v\n", err)
		return 1
	}
	var restoreOnce sync.Once
	restore := func() (ok bool) {
		restoreOnce.Do(func() {
			ok = true
			path := filepath.Join(scriptDir, "clipboard.json")
			restored := false
			if err := os.WriteFile(path, []byte(savedItems), 0600); err == nil {
				if _, err := jxa(jxaRestore, path); err == nil {
					if now, err := pbpaste(); err == nil && now == savedText {
						restored = true
					}
				}
			}
			os.Remove(path)
			if !restored {
				if err := pbcopy(savedText); err != nil {
					fmt.Fprintf(os.Stderr, "restore clipboard: %v\n", err)
					ok = false
				}
			}
			if now, err := pbpaste(); err != nil || now != savedText {
				fmt.Fprintln(os.Stderr, "clipboard was not restored to its original text")
				ok = false
			}
		})
		return ok
	}
	defer func() {
		if !restore() {
			code = 1
		}
	}()
	// An interrupted run must not leave the owner's clipboard replaced by test data.
	// (A go test -timeout panic cannot be intercepted; the suite has per-command timeouts.)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT, syscall.SIGHUP)
	go func() {
		<-signals
		killHelpers()
		servicesMu.Lock()
		for service := range services {
			for i := 0; i < 20; i++ {
				if exec.Command("security", "delete-generic-password", "-s", service).Run() != nil {
					break
				}
			}
		}
		servicesMu.Unlock()
		restore()
		os.Exit(130)
	}()

	binary = filepath.Join(scriptDir, "mac-secrets-e2e")
	build := exec.Command("go", "build", "-tags", "e2e_auth", "-o", binary, "../cmd/mac-secrets")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build: %v\n%s", err, out)
		return 1
	}

	code = m.Run()
	killHelpers()

	// Nothing from this suite may stay in the login Keychain.
	if n := keychainItems(servicePrefix); n != 0 {
		fmt.Fprintf(os.Stderr, "FAIL: %d %s* Keychain item(s) remain\n", n, servicePrefix)
		code = 1
	} else {
		fmt.Fprintf(os.Stderr, "e2e cleanup: 0 %s* Keychain items remain\n", servicePrefix)
	}
	printSummary()
	return code
}

func printSummary() {
	statsMu.Lock()
	defer statsMu.Unlock()
	names := make([]string, 0, len(prompts))
	for n := range prompts {
		names = append(names, n)
	}
	sort.Strings(names)
	total := 0
	fmt.Fprintln(os.Stderr, "e2e fake authenticator prompts per scenario:")
	for _, n := range names {
		fmt.Fprintf(os.Stderr, "  %-28s %d\n", n, prompts[n])
		total += prompts[n]
	}
	fmt.Fprintf(os.Stderr, "  %-28s %d\n", "total", total)
	if artifactsDir != "" {
		fmt.Fprintf(os.Stderr, "e2e artifacts: %s\n", artifactsDir)
	}
}

// keychainItems counts login-Keychain generic passwords whose service starts with prefix.
// dump-keychain lists attributes only; it never reads secret data or prompts.
func keychainItems(prefix string) int {
	out, err := exec.Command("security", "dump-keychain").Output()
	if err != nil {
		return -1
	}
	return strings.Count(string(out), `"svce"<blob>="`+prefix)
}

func keychainItemsFor(service string) int {
	out, err := exec.Command("security", "dump-keychain").Output()
	if err != nil {
		return -1
	}
	return strings.Count(string(out), `"svce"<blob>="`+service+`"`)
}

func artifacts(t *testing.T) string {
	t.Helper()
	artifactsOnce.Do(func() {
		dir := filepath.Join(os.TempDir(), "mac-secrets-e2e-artifacts", startedAt.Format("20060102-150405"))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatalf("artifact dir: %v", err)
		}
		artifactsDir = dir
	})
	if artifactsDir == "" {
		t.Fatal("artifact directory unavailable")
	}
	return artifactsDir
}

// helperPIDs finds detached clipboard-clear helpers started from this suite's binary.
func helperPIDs() []int {
	out, err := exec.Command("ps", "-axo", "pid=,command=").Output()
	if err != nil {
		return nil
	}
	var pids []int
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, binary) || !strings.Contains(line, "__clipboard-clear") {
			continue
		}
		if pid, err := strconv.Atoi(strings.Fields(line)[0]); err == nil {
			pids = append(pids, pid)
		}
	}
	return pids
}

func helperCommands() []string {
	out, _ := exec.Command("ps", "-axo", "command=").Output()
	var cmds []string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, binary) && strings.Contains(line, "__clipboard-clear") {
			cmds = append(cmds, line)
		}
	}
	return cmds
}

func killHelpers() {
	for _, pid := range helperPIDs() {
		syscall.Kill(pid, syscall.SIGKILL)
	}
}

type authEntry struct {
	Time   time.Time `json:"time"`
	Reason string    `json:"reason"`
	Result string    `json:"result"`
}

type harness struct {
	t                           *testing.T
	top                         string
	dir, db, log, service, mode string
	reveals                     int // secret.reveal audit events expected so far
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	var id [10]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	h := &harness{t: t, top: strings.SplitN(t.Name(), "/", 2)[0], dir: d, db: filepath.Join(d, "secrets.db"), log: filepath.Join(d, "auth.jsonl"), service: servicePrefix + hex.EncodeToString(id[:]), mode: "approve"}
	servicesMu.Lock()
	services[h.service] = true
	servicesMu.Unlock()
	t.Cleanup(func() {
		statsMu.Lock()
		prompts[h.top] += len(h.entriesQuiet())
		statsMu.Unlock()
		killHelpers()
		// A concurrent first run could in theory leave extra items: delete until none is left.
		for i := 0; i < 20; i++ {
			out, err := exec.Command("security", "delete-generic-password", "-s", h.service).CombinedOutput()
			if err != nil {
				if strings.Contains(string(out), "could not be found") {
					if n := keychainItemsFor(h.service); n != 0 {
						t.Errorf("cleanup keychain %s: %d items remain", h.service, n)
					}
					return
				}
				t.Errorf("cleanup keychain %s: %v %s", h.service, err, out)
				return
			}
		}
		t.Errorf("cleanup keychain %s: too many items", h.service)
	})
	return h
}

// env is the child environment. HOME stays real: the Keychain search list is
// resolved from it and an overridden HOME makes the login Keychain unreachable.
// ZDOTDIR keeps zsh away from the owner's dotfiles, and BASH_ENV/ENV are removed.
func (h *harness) env(extra ...string) []string {
	blocked := []string{"MAC_SECRETS_", "ZDOTDIR=", "BASH_ENV=", "ENV=", "SHELL=", "TF_", "CHECKPOINT_"}
	var env []string
	for _, v := range os.Environ() {
		skip := false
		for _, p := range blocked {
			if strings.HasPrefix(v, p) {
				skip = true
				break
			}
		}
		if !skip {
			env = append(env, v)
		}
	}
	env = append(env, "ZDOTDIR="+h.dir, "MAC_SECRETS_DB="+h.db, "MAC_SECRETS_KEYCHAIN_SERVICE="+h.service,
		"MAC_SECRETS_E2E_AUTH="+h.mode, "MAC_SECRETS_E2E_AUTH_LOG="+h.log, "MAC_SECRETS_CLIP_TIME=0",
		"CHECKPOINT_DISABLE=1", "TF_IN_AUTOMATION=1", "TF_DATA_DIR="+filepath.Join(h.dir, ".tfdata"))
	return append(env, extra...)
}

func (h *harness) entriesQuiet() []authEntry {
	b, err := os.ReadFile(h.log)
	if err != nil {
		return nil
	}
	var a []authEntry
	for _, line := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		var e authEntry
		if len(line) > 0 && json.Unmarshal(line, &e) == nil {
			a = append(a, e)
		}
	}
	return a
}

func (h *harness) entries() []authEntry {
	h.t.Helper()
	b, err := os.ReadFile(h.log)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		h.t.Fatal(err)
	}
	var a []authEntry
	for _, line := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var e authEntry
		if err := json.Unmarshal(line, &e); err != nil {
			h.t.Fatalf("auth log line %q: %v", line, err)
		}
		a = append(a, e)
	}
	return a
}

func (h *harness) count() int { h.t.Helper(); return len(h.entries()) }

// step runs f as a named subtest and points the harness at it meanwhile.
func (h *harness) step(name string, f func(t *testing.T)) {
	h.t.Helper()
	parent := h.t
	parent.Run(name, func(t *testing.T) {
		h.t = t
		defer func() { h.t = parent }()
		f(t)
	})
}

type result struct {
	out, stderr string
	err         error
}

func (h *harness) command(input string, args ...string) *exec.Cmd {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	h.t.Cleanup(cancel)
	c := exec.CommandContext(ctx, binary, args...)
	c.Env = h.env()
	c.Stdin = strings.NewReader(input)
	return c
}

func (h *harness) runCmd(c *exec.Cmd) result {
	var out, stderr bytes.Buffer
	c.Stdout, c.Stderr = &out, &stderr
	err := c.Run()
	return result{out.String(), stderr.String(), err}
}

func (h *harness) run(input string, args ...string) result {
	h.t.Helper()
	return h.runCmd(h.command(input, args...))
}

// runPTY runs the binary with stdout on a pseudo-terminal (script(1)) so
// terminal-only output such as the `env ls` table appears.
func (h *harness) runPTY(args ...string) string {
	h.t.Helper()
	c := exec.Command("script", append([]string{"-q", "/dev/null", binary}, args...)...)
	c.Env = h.env()
	c.Stdin = strings.NewReader("")
	r := h.runCmd(c)
	if r.err != nil {
		h.t.Fatalf("pty %v: %v %s", args, r.err, r.stderr)
	}
	return strings.ReplaceAll(r.out, "\r", "")
}

// check runs a command that must succeed and prompt exactly `n` times.
func (h *harness) check(input string, n int, reason string, args ...string) string {
	h.t.Helper()
	before := h.count()
	r := h.run(input, args...)
	entries := h.entries()
	if r.err != nil {
		h.t.Fatalf("%v: %v stdout=%q stderr=%q", args, r.err, r.out, r.stderr)
	}
	h.expectPrompts(args, before, entries, n, reason)
	return r.out
}

func (h *harness) expectPrompts(args []string, before int, entries []authEntry, n int, reason string) {
	h.t.Helper()
	if got := len(entries) - before; got != n {
		h.t.Errorf("%v: prompts got %d want %d: %+v", args, got, n, entries[before:])
		return
	}
	if n == 1 {
		if e := entries[before]; e.Reason != reason || e.Result != h.mode {
			h.t.Errorf("%v: prompt got reason %q result %q, want reason %q result %q", args, e.Reason, e.Result, reason, h.mode)
		}
	}
}

// reveal is check for commands that must also append n secret.reveal audit events.
func (h *harness) reveal(input string, n int, reason string, args ...string) string {
	h.t.Helper()
	out := h.check(input, 1, reason, args...)
	h.reveals += n
	return out
}

// fail runs a command that must exit non-zero with no stdout and stderr containing match.
func (h *harness) fail(input, match string, n int, args ...string) result {
	h.t.Helper()
	before := h.count()
	r := h.run(input, args...)
	if r.err == nil || !strings.Contains(r.stderr, match) || r.out != "" {
		h.t.Errorf("%v: want failure containing %q, got err=%v stdout=%q stderr=%q", args, match, r.err, r.out, r.stderr)
	}
	if got := h.count() - before; got != n {
		h.t.Errorf("%v: got %d prompts want %d", args, got, n)
	}
	return r
}

// failExact is fail with the whole stderr text compared.
func (h *harness) failExact(want string, n int, input string, args ...string) {
	h.t.Helper()
	r := h.fail(input, want, n, args...)
	if strings.TrimRight(r.stderr, "\n") != want {
		h.t.Errorf("%v: stderr %q, want exactly %q", args, r.stderr, want)
	}
	if _, ok := r.err.(*exec.ExitError); !ok {
		h.t.Errorf("%v: expected an exit error, got %v", args, r.err)
	}
}

// stateActions are every event action except auth.denied, so a snapshot of
// history shows whether a refused prompt changed anything else.
const stateActions = "project.create,project.remove,env.create,env.remove,env.policy,env.unlock,env.lock," +
	"secret.add,secret.update,secret.remove,secret.rename,secret.reveal"

// deniedEvents counts auth.denied events (refused prompts are recorded).
func (h *harness) deniedEvents() int {
	h.t.Helper()
	r := h.run("", "history", "--all", "-n", "0", "--action", "denied")
	if r.err != nil {
		h.t.Fatalf("history: %v %s", r.err, r.stderr)
	}
	return strings.Count(r.out, "auth.denied")
}

// auditReveals compares the audit log's secret.reveal count with the reveals made.
func (h *harness) auditReveals() {
	h.t.Helper()
	r := h.run("", "history", "--all", "-n", "0", "--action", "reveal")
	if r.err != nil {
		h.t.Fatalf("history: %v %s", r.err, r.stderr)
	}
	got := strings.Count(r.out, "secret.reveal")
	if got != h.reveals {
		h.t.Errorf("secret.reveal events: got %d, want %d (one per revealed secret)\n%s", got, h.reveals, r.out)
	}
}

func (h *harness) sql(query string) string {
	h.t.Helper()
	out, err := exec.Command("sqlite3", h.db, query).CombinedOutput()
	if err != nil {
		h.t.Fatalf("sqlite3 %q: %v %s", query, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (h *harness) sleepUntil(t time.Time) {
	if d := time.Until(t); d > 0 {
		time.Sleep(d)
	}
}

func withoutEnv(env []string, name string) []string {
	var result []string
	for _, entry := range env {
		if !strings.HasPrefix(entry, name+"=") {
			result = append(result, entry)
		}
	}
	return result
}

// silent runs a read that a valid unlock grant must serve without any prompt.
func (h *harness) silent(args ...string) string {
	h.t.Helper()
	out := h.check("", 0, "", args...)
	h.reveals++
	return out
}
