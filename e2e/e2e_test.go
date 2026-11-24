//go:build e2e

package e2e

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var binary string

func TestMain(m *testing.M) {
	saved, err := exec.Command("pbpaste").Output()
	if err != nil {
		fmt.Fprintf(os.Stderr, "save clipboard: %v\n", err)
		os.Exit(1)
	}
	dir, err := os.MkdirTemp("", "mac-secrets-e2e-bin-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	binary = filepath.Join(dir, "mac-secrets-e2e")
	build := exec.Command("go", "build", "-tags", "e2e_auth", "-o", binary, "../cmd/mac-secrets")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build: %v\n%s", err, out)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	restore := exec.Command("pbcopy")
	restore.Stdin = bytes.NewReader(saved)
	if out, err := restore.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "restore clipboard: %v %s\n", err, out)
		code = 1
	}
	if err := os.RemoveAll(dir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		code = 1
	}
	os.Exit(code)
}

type authEntry struct {
	Time   time.Time `json:"time"`
	Reason string    `json:"reason"`
	Result string    `json:"result"`
}
type harness struct {
	t                           *testing.T
	dir, db, log, service, mode string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	var id [12]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	h := &harness{t: t, dir: d, db: filepath.Join(d, "secrets.db"), log: filepath.Join(d, "auth.jsonl"), service: "mac-secrets-e2e-" + hex.EncodeToString(id[:]), mode: "approve"}
	t.Cleanup(func() {
		for i := 0; i < 20; i++ {
			out, err := exec.Command("security", "delete-generic-password", "-s", h.service).CombinedOutput()
			if err != nil {
				if strings.Contains(string(out), "could not be found") {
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
func (h *harness) env() []string {
	blocked := []string{"MAC_SECRETS_", "HOME=", "ZDOTDIR=", "BASH_ENV=", "ENV=", "SHELL="}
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
	return append(env, "HOME="+h.dir, "ZDOTDIR="+h.dir, "MAC_SECRETS_DB="+h.db, "MAC_SECRETS_KEYCHAIN_SERVICE="+h.service, "MAC_SECRETS_E2E_AUTH="+h.mode, "MAC_SECRETS_E2E_AUTH_LOG="+h.log, "MAC_SECRETS_CLIP_TIME=0")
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
			h.t.Fatal(err)
		}
		a = append(a, e)
	}
	return a
}
func (h *harness) run(input string, args ...string) (string, string, error) {
	h.t.Helper()
	c := exec.Command(binary, args...)
	c.Env = h.env()
	c.Stdin = strings.NewReader(input)
	var out, stderr bytes.Buffer
	c.Stdout = &out
	c.Stderr = &stderr
	err := c.Run()
	return out.String(), stderr.String(), err
}
func (h *harness) check(input string, prompts int, reason string, args ...string) string {
	h.t.Helper()
	before := len(h.entries())
	out, stderr, err := h.run(input, args...)
	entries := h.entries()
	if err != nil {
		h.t.Fatalf("%v: %v stdout=%q stderr=%q", args, err, out, stderr)
	}
	if len(entries)-before != prompts {
		h.t.Errorf("%v: prompts got %d want %d: %+v", args, len(entries)-before, prompts, entries[before:])
	}
	if prompts == 1 && len(entries) > before && entries[before].Reason != reason {
		h.t.Errorf("%v: reason got %q want %q", args, entries[before].Reason, reason)
	}
	return out
}
func (h *harness) fail(input, match string, prompts int, args ...string) {
	h.t.Helper()
	before := len(h.entries())
	out, stderr, err := h.run(input, args...)
	if err == nil || !strings.Contains(stderr, match) || out != "" {
		h.t.Errorf("%v: expected failure containing %q, got err=%v stdout=%q stderr=%q", args, match, err, out, stderr)
	}
	if got := len(h.entries()) - before; got != prompts {
		h.t.Errorf("%v: got %d prompts want %d", args, got, prompts)
	}
}
func clip(t *testing.T) string {
	t.Helper()
	b, err := exec.Command("pbpaste").Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAParity(t *testing.T) {
	h := newHarness(t)
	value := "line one\nline two\nno trailing newline"
	h.check(value, 0, "", "add", "KEY")
	if got := h.check("", 1, `reveal secret "KEY" from default/default`, "show", "KEY"); got != value {
		t.Errorf("show got %q want %q", got, value)
	}
	if got := h.check("", 0, "", "ls"); !strings.Contains(got, "KEY") {
		t.Errorf("ls: %q", got)
	}
	h.check("", 1, `copy secret "KEY" from default/default`, "cp", "KEY", "--clear-after", "0")
	if got := clip(t); got != value {
		t.Errorf("clipboard %q", got)
	}
	h.check("replacement\n", 1, `update secret "KEY" in default/default`, "update", "KEY")
	if got := h.check("", 1, `reveal secret "KEY" from default/default`, "show", "KEY"); got != "replacement\n" {
		t.Errorf("show after update: %q", got)
	}
	h.fail("", "already exists", 0, "add", "KEY", "x")
	h.fail("", "specify a key", 0, "add", "bad key", "x")
	h.check("", 1, `remove secret "KEY" from default/default`, "rm", "KEY")
	h.fail("", "not found", 0, "show", "KEY")
}

func TestBPromptMatrix(t *testing.T) {
	h := newHarness(t)
	h.check("x", 0, "", "add", "A")
	h.check("B=y\n", 0, "", "import")
	for _, args := range [][]string{{"ls"}, {"history"}, {"status"}, {"generate"}, {"hook", "zsh"}, {"project", "add", "other", "-E", "dev"}, {"env", "add", "extra"}} {
		h.check("", 0, "", args...)
	}
	for _, c := range []struct {
		args   []string
		reason string
	}{{[]string{"show", "A"}, `reveal secret "A" from default/default`}, {[]string{"cp", "A", "--clear-after", "0"}, `copy secret "A" from default/default`}, {[]string{"export", "A"}, `export secret "A" from default/default`}, {[]string{"run", "-k", "A", "--", "/usr/bin/true"}, `inject secret "A" from default/default`}, {[]string{"__inject-script", "-k", "A"}, `inject secret "A" from default/default into this shell`}, {[]string{"update", "A", "new"}, `update secret "A" in default/default`}, {[]string{"set", "A", "new"}, `update secret "A" in default/default`}, {[]string{"rename", "A", "C"}, `rename secret "A" to "C" in default/default`}, {[]string{"rm", "B", "C"}, `remove 2 secrets from default/default`}} {
		h.check("", 1, c.reason, c.args...)
	}
}

func TestCDeny(t *testing.T) {
	h := newHarness(t)
	h.check("original", 0, "", "add", "A")
	h.check("other", 0, "", "add", "B")
	baseline := h.check("", 0, "", "history")
	originalClip := clip(t)
	h.mode = "deny"
	for _, c := range []struct {
		in   string
		args []string
	}{{"", []string{"show", "A"}}, {"", []string{"cp", "A", "--clear-after", "0"}}, {"", []string{"export"}}, {"", []string{"run", "--", "/usr/bin/true"}}, {"", []string{"update", "A", "new"}}, {"", []string{"rm", "A"}}, {"", []string{"rename", "A", "C"}}, {"A=new\n", []string{"import", "--overwrite"}}, {"", []string{"env", "policy", "--unlock", "1m"}}} {
		h.fail(c.in, "Authentication canceled", 1, c.args...)
		if got := h.check("", 0, "", "history"); got != baseline {
			t.Errorf("%v changed history", c.args)
		}
		if got := clip(t); got != originalClip {
			t.Errorf("%v changed clipboard", c.args)
		}
	}
	h.mode = "approve"
	if got := h.check("", 1, `reveal secret "A" from default/default`, "show", "A"); got != "original" {
		t.Errorf("value changed %q", got)
	}
}

func TestDUnlockPolicies(t *testing.T) {
	h := newHarness(t)
	h.check("value", 0, "", "add", "A")
	if got := h.check("", 1, "change unlock policy of default/default to 4h", "env", "policy", "--unlock", "timed"); strings.TrimSpace(got) != "4h" {
		t.Errorf("timed policy: %q", got)
	}
	h.check("", 1, "change unlock policy of default/default to 1m", "env", "policy", "--unlock", "1m")
	h.check("", 1, "unlock default/default for 1m (reads only)", "show", "A")
	for _, args := range [][]string{{"show", "A"}, {"export"}, {"run", "--", "/usr/bin/true"}, {"__inject-script"}} {
		h.check("", 0, "", args...)
	}
	if out := h.check("", 0, "", "status"); !strings.Contains(strings.ToLower(out), "unlock") {
		t.Errorf("status missing unlock state: %s", out)
	}
	h.check("", 1, `update secret "A" in default/default`, "update", "A", "changed")
	h.fail("", "duration", 0, "unlock", "--for", "30s")
	h.fail("", "duration", 0, "unlock", "--for", "2m")
	h.check("", 0, "", "lock")
	h.mode = "deny"
	h.fail("", "Authentication canceled", 1, "unlock")
	h.mode = "approve"
	h.check("", 1, "unlock default/default for 1m (reads only)", "show", "A")
	h.check("", 0, "", "lock", "--all")
	h.check("", 1, "unlock default/default for 1m (reads only)", "show", "A")
	time.Sleep(65 * time.Second)
	h.check("", 1, "unlock default/default for 1m (reads only)", "show", "A")
}

func TestEGrantTampering(t *testing.T) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("sqlite3 is not installed")
	}
	h := newHarness(t)
	h.check("value", 0, "", "add", "A")
	h.check("", 1, "change unlock policy of default/default to 1m", "env", "policy", "--unlock", "1m")
	h.check("", 1, "unlock default/default for 1m (reads only)", "show", "A")
	sql := func(query string) {
		t.Helper()
		c := exec.Command("sqlite3", h.db, query)
		if b, err := c.CombinedOutput(); err != nil {
			t.Fatalf("sqlite3 %q: %v %s", query, err, b)
		}
	}
	sql("UPDATE unlocks SET expires_at = '2099-01-01T00:00:00Z' WHERE revoked_at IS NULL")
	h.check("", 1, "unlock default/default for 1m (reads only)", "show", "A")
	h.check("", 0, "", "env", "add", "other")
	h.check("other", 0, "", "-e", "other", "add", "A")
	h.check("", 1, "change unlock policy of default/other to 1m", "-e", "other", "env", "policy", "--unlock", "1m")
	sql("INSERT INTO unlocks(environment_id,granted_at,expires_at,reason,mac) SELECT (SELECT id FROM environments WHERE name='other'),granted_at,expires_at,reason,mac FROM unlocks WHERE environment_id=(SELECT id FROM environments WHERE name='default') AND revoked_at IS NULL ORDER BY id DESC LIMIT 1")
	h.check("", 1, "unlock default/other for 1m (reads only)", "-e", "other", "show", "A")
	sql("UPDATE environments SET unlock_ttl_seconds=86400 WHERE name='default'")
	h.check("", 0, "", "show", "A")
	time.Sleep(65 * time.Second)
	h.check("", 1, "unlock default/default for 24h (reads only)", "show", "A")
}

func TestHImportExport(t *testing.T) {
	h := newHarness(t)
	value := "one\n'quotes' $HOME `echo nope` $(echo nope)\\end"
	h.check(value, 0, "", "add", "A")
	for _, format := range []string{"dotenv", "json", "tfvars"} {
		t.Run(format, func(t *testing.T) {
			h.check("", 0, "", "env", "add", format)
			text := h.check("", 1, `export secret "A" from default/default`, "export", "-f", format)
			h.check(text, 0, "", "-e", format, "import", "--format", format)
			got := h.check("", 1, `reveal secret "A" from default/`+format, "-e", format, "show", "A")
			if got != value {
				t.Errorf("%s round trip: got %q want %q", format, got, value)
			}
		})
	}
	marker := filepath.Join(h.dir, "executed")
	dangerous := "$(touch " + marker + ") `touch " + marker + "`"
	h.check(dangerous, 0, "", "add", "DANGER")
	exported := h.check("", 1, "export 2 secrets from default/default", "export")
	path := filepath.Join(h.dir, "export.env")
	if err := os.WriteFile(path, []byte(exported), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/bash", "--noprofile", "--norc", "-c", `. "$1"`, "bash", path)
	cmd.Env = h.env()
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("source export: %v %s", err, b)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("export executed shell code: %v", err)
	}
	h.fail("COUNT = 12\n", "string", 0, "import", "--format", "tfvars")
	h.check("COUNT = 12\n", 0, "", "import", "--format", "tfvars", "--skip-invalid")
}

func TestITerraform(t *testing.T) {
	terraform, err := exec.LookPath("terraform")
	if err != nil {
		t.Skip("terraform is not installed")
	}
	h := newHarness(t)
	h.check("test-value", 0, "", "add", "API_KEY")
	config := `variable "api_key" {
  type = string
  sensitive = true
}
output "api_key" {
  value = var.api_key
  sensitive = true
}
`
	if err := os.WriteFile(filepath.Join(h.dir, "main.tf"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	before := len(h.entries())
	c := exec.Command(binary, "run", "--tf", "--", terraform, "plan", "-input=false")
	c.Dir = h.dir
	c.Env = h.env()
	b, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("terraform plan: %v\n%s", err, b)
	}
	a := h.entries()
	if len(a) != before+1 || a[before].Reason != `inject secret "API_KEY" from default/default` {
		t.Errorf("terraform auth: %+v", a[before:])
	}
}

func TestGShellHooks(t *testing.T) {
	h := newHarness(t)
	h.check("selected-editor", 0, "", "add", "EDITOR")
	h.check("must-not-replace-path", 0, "", "add", "PATH")
	linkDir := filepath.Join(h.dir, "bin")
	if err := os.Mkdir(linkDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(binary, filepath.Join(linkDir, "mac-secrets")); err != nil {
		t.Fatal(err)
	}
	for _, shell := range []string{"zsh", "bash"} {
		t.Run(shell, func(t *testing.T) {
			script := `eval "$(mac-secrets hook ` + shell + `)"
export EDITOR=before
old_path=$PATH
mac-secrets -p default -e default inject -k EDITOR -k PATH
printf 'injected=%s session=%s path=%s\n' "$EDITOR" "$MAC_SECRETS_SESSION" "$([ "$PATH" = "$old_path" ] && echo unchanged)"
mac-secrets eject
printf 'restored=%s\n' "$EDITOR"
`
			cmd := exec.Command("/bin/" + shell)
			cmd.Env = append(withoutEnv(h.env(), "PATH"), "PATH="+linkDir+":"+os.Getenv("PATH"))
			cmd.Stdin = strings.NewReader(script)
			before := len(h.entries())
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s hook: %v %s", shell, err, out)
			}
			if !strings.Contains(string(out), "injected=selected-editor session=default/default path=unchanged") || !strings.Contains(string(out), "restored=before") {
				t.Errorf("%s hook output: %s", shell, out)
			}
			if got := len(h.entries()) - before; got != 1 {
				t.Errorf("%s hook: %d prompts", shell, got)
			}
			shellCmd := exec.Command(binary, "shell", "-k", "EDITOR")
			shellCmd.Env = append(h.env(), "SHELL=/bin/"+shell)
			shellCmd.Stdin = strings.NewReader("printf 'shell=%s session=%s\\n' \"$EDITOR\" \"$MAC_SECRETS_SESSION\"\nexit\n")
			before = len(h.entries())
			out, err = shellCmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "shell=selected-editor session=default/default") {
				t.Errorf("%s shell: %v %s", shell, err, out)
			}
			if got := len(h.entries()) - before; got != 1 {
				t.Errorf("%s shell: %d prompts", shell, got)
			}
		})
	}
}

func TestLConcurrentFirstAdds(t *testing.T) {
	h := newHarness(t)
	type result struct {
		out []byte
		err error
	}
	results := make(chan result, 8)
	for i := 0; i < 8; i++ {
		go func(i int) {
			c := exec.Command(binary, "add", fmt.Sprintf("KEY%d", i), "value")
			c.Env = h.env()
			b, err := c.CombinedOutput()
			results <- result{b, err}
		}(i)
	}
	for i := 0; i < 8; i++ {
		r := <-results
		if r.err != nil {
			t.Errorf("concurrent add: %v %s", r.err, r.out)
		}
	}
	out := h.check("", 0, "", "ls")
	if len(strings.Fields(out)) != 8 {
		t.Errorf("expected eight keys, got %q", out)
	}
	b, err := exec.Command("security", "dump-keychain").Output()
	if err != nil {
		t.Fatalf("dump keychain: %v", err)
	}
	if n := strings.Count(string(b), h.service); n != 1 {
		t.Errorf("expected one keychain service entry, got %d", n)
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

// The incomplete suite must not report success until these required cases are implemented.
func TestCoverageIncomplete(t *testing.T) {
	t.Error("end-to-end suite incomplete: clipboard timing/types, full prompt and cancellation matrices, HTTP/Chrome UI, fail-closed auditing and cleanup verification are not implemented")
}
