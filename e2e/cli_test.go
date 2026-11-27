//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	keyRule = "Specify a key of letters, digits, dots, dashes and underscores."
	always  = "default/default"
)

func revealReason(key string) string { return fmt.Sprintf("reveal secret %q from %s", key, always) }
func updateReason(key string) string { return fmt.Sprintf("update secret %q in %s", key, always) }

// sentinel puts known text on the clipboard so tests can prove it was left alone.
func sentinel(t *testing.T) string {
	t.Helper()
	s := "e2e-clipboard-sentinel-" + fmt.Sprint(time.Now().UnixNano())
	if err := pbcopy(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func clip(t *testing.T) string {
	t.Helper()
	s, err := pbpaste()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// A: ks parity.
func TestAParity(t *testing.T) {
	h := newHarness(t)
	cases := map[string]string{
		"MULTILINE": "line one\nline two\nno trailing newline",
		"TRAILING":  "ends with newline\n",
		"UNICODE":   "héllo ✓\ttab\r\ncrlf",
		"EMPTY":     "",
		"LONG":      strings.Repeat("0123456789abcdef", 1024),
	}
	h.step("add_show_byte_exact", func(t *testing.T) {
		for name, value := range cases {
			h.check(value, 0, "", "add", name)
			if got := h.reveal("", 1, revealReason(name), "show", name); got != value {
				t.Errorf("show %s: got %q want %q", name, got, value)
			}
		}
	})
	h.step("add_value_argument", func(t *testing.T) {
		h.check("", 0, "", "add", "ARG", "from-argument")
		if got := h.reveal("", 1, revealReason("ARG"), "show", "ARG"); got != "from-argument" {
			t.Errorf("got %q", got)
		}
	})
	h.step("ls_names_only_when_piped", func(t *testing.T) {
		want := "ARG\nEMPTY\nLONG\nMULTILINE\nTRAILING\nUNICODE\n"
		if got := h.check("", 0, "", "ls"); got != want {
			t.Errorf("ls got %q want %q", got, want)
		}
	})
	h.step("cp_byte_exact", func(t *testing.T) {
		value := cases["MULTILINE"]
		h.reveal("", 1, `copy secret "MULTILINE" from `+always, "cp", "MULTILINE", "--clear-after", "0")
		if got := clip(t); got != value {
			t.Errorf("clipboard got %q want %q", got, value)
		}
	})
	h.step("update_byte_exact", func(t *testing.T) {
		h.check("replacement\nwith newline\n", 1, updateReason("MULTILINE"), "update", "MULTILINE")
		if got := h.reveal("", 1, revealReason("MULTILINE"), "show", "MULTILINE"); got != "replacement\nwith newline\n" {
			t.Errorf("after update: %q", got)
		}
		h.check("", 1, updateReason("ARG"), "update", "ARG", "arg-two")
		if got := h.reveal("", 1, revealReason("ARG"), "show", "ARG"); got != "arg-two" {
			t.Errorf("after update: %q", got)
		}
	})
	h.step("aliases", func(t *testing.T) {
		if got := h.reveal("", 1, revealReason("ARG"), "get", "ARG"); got != "arg-two" {
			t.Errorf("get: %q", got)
		}
		if got := h.check("", 0, "", "list"); !strings.Contains(got, "ARG\n") {
			t.Errorf("list: %q", got)
		}
	})
	h.step("error_texts", func(t *testing.T) {
		h.failExact(`Secret "ARG" in default/default: already exists.`, 0, "", "add", "ARG", "x")
		for _, name := range []string{"NOPE"} {
			missing := fmt.Sprintf(`Secret %q in default/default: not found.`, name)
			h.failExact(missing, 0, "", "show", name)
			h.failExact(missing, 0, "", "update", name, "x")
			h.failExact(missing, 0, "", "rm", name)
			h.failExact(missing, 0, "", "cp", name)
		}
	})
	h.step("invalid_key", func(t *testing.T) {
		for _, args := range [][]string{{"add", "bad key", "x"}, {"add", "bad/key", "x"}, {"show", "bad key"}, {"update", "bad key", "x"}, {"rm", "bad key"}, {"cp", "bad key"}} {
			h.failExact(keyRule, 0, "", args...)
		}
	})
	h.step("rm_then_gone", func(t *testing.T) {
		h.check("", 1, `remove secret "ARG" from `+always, "rm", "ARG")
		h.failExact(`Secret "ARG" in default/default: not found.`, 0, "", "show", "ARG")
		if got := h.check("", 0, "", "ls"); strings.Contains(got, "ARG") {
			t.Errorf("ARG still listed: %q", got)
		}
	})
	h.step("audit_reveals", h.auditRevealsStep)
}

func (h *harness) auditRevealsStep(t *testing.T) { h.auditReveals() }

// B: prompt matrix.
func TestBPromptMatrix(t *testing.T) {
	h := newHarness(t)
	wrapper := h.shellWrapper("zsh")
	h.step("no_prompt", func(t *testing.T) {
		h.check("x", 0, "", "add", "A")
		h.check("y", 0, "", "add", "B")
		h.check("N=new\n", 0, "", "import")
		h.check("", 0, "", "set", "S", "new-key")
		for _, args := range [][]string{{"ls"}, {"history"}, {"status"}, {"generate"}, {"hook", "zsh"}, {"hook", "bash"},
			{"project", "add", "other", "-E", "dev"}, {"env", "add", "extra"}, {"env", "policy"}, {"import", "--dry-run"}} {
			h.check("", 0, "", args...)
		}
		h.check("A=1\n", 0, "", "import", "--skip-existing")
		h.check("A=1\n", 0, "", "import", "--dry-run", "--overwrite")
		h.fail("A=1\n", "", 0, "import")
		h.check("", 0, "", "env", "rm", "extra")
		h.check("", 0, "", "project", "rm", "other")
	})
	h.step("one_prompt_reveals", func(t *testing.T) {
		h.reveal("", 1, revealReason("A"), "show", "A")
		h.reveal("", 1, `copy secret "A" from `+always, "cp", "A", "--clear-after", "0")
		h.reveal("", 1, `export secret "A" from `+always, "export", "A")
		h.reveal("", 1, `inject secret "A" from `+always, "run", "-k", "A", "--", "/usr/bin/true")
		h.reveal("", 1, `inject secret "A" from `+always+` into this shell`, "__inject-script", "-k", "A")
		c := h.command("exit\n", "shell", "-k", "A")
		c.Env = h.env("SHELL=" + wrapper)
		before := h.count()
		if r := h.runCmd(c); r.err != nil {
			t.Fatalf("shell: %v %s", r.err, r.stderr)
		}
		h.expectPrompts([]string{"shell"}, before, h.entries(), 1, `load secret "A" from `+always+` into a shell`)
		h.reveals++
	})
	h.step("one_prompt_changes", func(t *testing.T) {
		h.check("", 1, updateReason("A"), "update", "A", "new")
		h.check("", 1, updateReason("A"), "set", "A", "new2")
		h.check("A=z\n", 1, "overwrite 1 secret in "+always, "import", "--overwrite")
		h.check("", 1, `rename secret "A" to "C" in `+always, "rename", "A", "C")
		h.check("", 1, "remove 2 secrets from "+always, "rm", "B", "C")
		h.check("", 1, `remove secret "N" from `+always, "rm", "N")
	})
	h.step("destructive_env_and_project", func(t *testing.T) {
		h.check("", 0, "", "env", "add", "extra")
		h.check("1", 0, "", "-e", "extra", "add", "K")
		h.check("2", 0, "", "-e", "extra", "add", "L")
		h.fail("", "--force", 0, "env", "rm", "extra")
		h.check("", 1, "remove environment default/extra and its 2 secrets", "env", "rm", "extra", "--force")
		h.check("", 0, "", "project", "add", "pp", "-E", "e1")
		h.check("1", 0, "", "-p", "pp", "-e", "e1", "add", "Z")
		h.fail("", "--force", 0, "project", "rm", "pp")
		h.check("", 1, "remove project pp and its 1 secrets", "project", "rm", "pp", "--force")
	})
	h.step("audit_reveals", h.auditRevealsStep)
}

// C: every protected command, denied.
func TestCDeny(t *testing.T) {
	h := newHarness(t)
	wrapper := h.shellWrapper("zsh")
	h.check("original", 0, "", "add", "A")
	h.check("other", 0, "", "add", "B")
	h.check("", 0, "", "env", "add", "timed")
	h.check("", 1, "change unlock policy of default/timed to 1h", "-e", "timed", "env", "policy", "--unlock", "1h")
	h.check("secret", 0, "", "-e", "timed", "add", "T")

	snapshot := func() string {
		var b strings.Builder
		for _, args := range [][]string{{"history", "--all", "-n", "0"}, {"ls", "--long"}, {"-e", "timed", "ls", "--long"}, {"env", "policy"}, {"-e", "timed", "env", "policy"}, {"status"}, {"-e", "timed", "status"}} {
			b.WriteString(strings.Join(args, " ") + ":\n" + h.check("", 0, "", args...))
		}
		return b.String()
	}
	baseline := snapshot()
	marker := sentinel(t)

	cases := []struct {
		name  string
		input string
		args  []string
		shell bool
	}{
		{"show", "", []string{"show", "A"}, false},
		{"cp", "", []string{"cp", "A", "--clear-after", "0"}, false},
		{"export", "", []string{"export"}, false},
		{"run", "", []string{"run", "--", "/usr/bin/true"}, false},
		{"inject_script", "", []string{"__inject-script"}, false},
		{"shell", "exit\n", []string{"shell"}, true},
		{"update", "", []string{"update", "A", "new"}, false},
		{"set_existing", "", []string{"set", "A", "new"}, false},
		{"rm", "", []string{"rm", "A"}, false},
		{"rm_multi", "", []string{"rm", "A", "B"}, false},
		{"rename", "", []string{"rename", "A", "C"}, false},
		{"import_overwrite", "A=new\n", []string{"import", "--overwrite"}, false},
		{"env_policy_unlock", "", []string{"env", "policy", "--unlock", "1m"}, false},
		{"env_policy_always", "", []string{"-e", "timed", "env", "policy", "--unlock", "always"}, false},
		{"unlock", "", []string{"-e", "timed", "unlock"}, false},
		{"timed_first_read", "", []string{"-e", "timed", "show", "T"}, false},
		{"env_rm_force", "", []string{"-e", "timed", "env", "rm", "timed", "--force"}, false},
	}
	h.mode = "deny"
	for _, c := range cases {
		h.step(c.name, func(t *testing.T) {
			before := h.count()
			cmd := h.command(c.input, c.args...)
			if c.shell {
				cmd.Env = h.env("SHELL=" + wrapper)
			}
			r := h.runCmd(cmd)
			if r.err == nil {
				t.Errorf("%v succeeded while denied", c.args)
			}
			if !strings.Contains(r.stderr, "Authentication canceled") {
				t.Errorf("%v: stderr %q lacks 'Authentication canceled'", c.args, r.stderr)
			}
			if r.out != "" {
				t.Errorf("%v: stdout leaked %q", c.args, r.out)
			}
			entries := h.entries()
			if len(entries)-before != 1 || entries[before].Result != "deny" {
				t.Errorf("%v: want exactly one denied prompt, got %+v", c.args, entries[before:])
			}
			if got := clip(t); got != marker {
				t.Errorf("%v changed the clipboard to %q", c.args, got)
			}
			h.mode = "approve"
			if got := snapshot(); got != baseline {
				t.Errorf("%v changed stored state:\n%s\nvs baseline\n%s", c.args, got, baseline)
			}
			h.mode = "deny"
		})
	}
	h.mode = "approve"
	h.step("data_intact_after_denials", func(t *testing.T) {
		if got := h.reveal("", 1, revealReason("A"), "show", "A"); got != "original" {
			t.Errorf("A changed: %q", got)
		}
		if got := h.reveal("", 1, revealReason("B"), "show", "B"); got != "other" {
			t.Errorf("B changed: %q", got)
		}
		h.reveal("", 1, "unlock default/timed for 1h (reads only)", "-e", "timed", "show", "T")
	})
	h.step("denials_recorded_no_reveals", h.auditRevealsStep)
}

// D: unlock policies.
func TestDUnlockPolicies(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	rd := "unlock default/default for 1m (reads only)"
	untilRE := regexp.MustCompile(`Unlocked until:\s+\d{4}-\d\d-\d\dT`)
	h.check("value", 0, "", "add", "A")
	h.step("timed_policy_is_4h", func(t *testing.T) {
		if got := h.check("", 1, "change unlock policy of default/default to 4h", "env", "policy", "--unlock", "timed"); strings.TrimSpace(got) != "4h" {
			t.Errorf("timed policy printed %q", got)
		}
		if got := h.check("", 0, "", "env", "policy"); strings.TrimSpace(got) != "4h" {
			t.Errorf("policy read %q", got)
		}
	})
	var grant time.Time
	h.step("first_read_prompts_then_silent", func(t *testing.T) {
		h.check("", 1, "change unlock policy of default/default to 1m", "env", "policy", "--unlock", "1m")
		h.reveal("", 1, rd, "show", "A")
		grant = h.entries()[h.count()-1].Time
		h.silent("show", "A")
		h.silent("export")
		h.silent("run", "--", "/usr/bin/true")
		h.silent("__inject-script")
	})
	h.step("env_ls_and_status_show_unlock", func(t *testing.T) {
		if out := h.runPTY("env", "ls"); !regexp.MustCompile(`default/default\s.*\s1m\s+until \d\d:\d\d:\d\d`).MatchString(out) {
			t.Errorf("env ls lacks 1m policy / unlocked-until:\n%s", out)
		}
		if out := h.check("", 0, "", "status"); !untilRE.MatchString(out) || !strings.Contains(out, "Unlock policy:") {
			t.Errorf("status lacks unlocked-until:\n%s", out)
		}
	})
	h.step("writes_still_prompt_while_unlocked", func(t *testing.T) {
		h.check("", 1, updateReason("A"), "update", "A", "changed")
		h.check("", 1, updateReason("A"), "set", "A", "changed2")
		h.check("A=z\n", 1, "overwrite 1 secret in "+always, "import", "--overwrite")
		h.check("", 1, `rename secret "A" to "B" in `+always, "rename", "A", "B")
		h.check("", 0, "", "add", "NEW", "brand-new")
		h.check("", 1, "remove 2 secrets from "+always, "rm", "B", "NEW")
		h.check("v", 0, "", "add", "A")
	})
	h.step("unlock_for_bounds_rejected_without_prompt", func(t *testing.T) {
		h.fail("", "duration", 0, "unlock", "--for", "30s")
		h.fail("", "duration", 0, "unlock", "--for", "2m")
		h.fail("", "requires a duration", 0, "unlock", "--for", "")
	})
	h.step("explicit_unlock_replaces_grant", func(t *testing.T) {
		if out := h.check("", 1, rd, "unlock"); !strings.HasPrefix(out, "Unlocked default/default until ") {
			t.Errorf("unlock printed %q", out)
		}
		grant = h.entries()[h.count()-1].Time
		h.silent("show", "A")
	})
	h.step("lock_then_read_prompts", func(t *testing.T) {
		if out := h.check("", 0, "", "lock"); strings.TrimSpace(out) != "Locked default/default" {
			t.Errorf("lock printed %q", out)
		}
		if out := h.check("", 0, "", "lock"); strings.TrimSpace(out) != "Nothing was unlocked" {
			t.Errorf("second lock printed %q", out)
		}
		if out := h.check("", 0, "", "status"); untilRE.MatchString(out) {
			t.Errorf("still unlocked after lock:\n%s", out)
		}
		h.reveal("", 1, rd, "show", "A")
		grant = h.entries()[h.count()-1].Time
	})
	h.step("lock_all", func(t *testing.T) {
		h.check("", 0, "", "env", "add", "other")
		h.check("x", 0, "", "-e", "other", "add", "O")
		h.check("", 1, "change unlock policy of default/other to 1m", "-e", "other", "env", "policy", "--unlock", "1m")
		h.reveal("", 1, "unlock default/other for 1m (reads only)", "-e", "other", "show", "O")
		out := h.check("", 0, "", "lock", "--all")
		if !strings.Contains(out, "Locked default/default") || !strings.Contains(out, "Locked default/other") {
			t.Errorf("lock --all printed %q", out)
		}
		h.reveal("", 1, rd, "show", "A")
		grant = h.entries()[h.count()-1].Time
		h.reveal("", 1, "unlock default/other for 1m (reads only)", "-e", "other", "show", "O")
	})
	h.step("denied_unlock_creates_no_grant", func(t *testing.T) {
		h.check("", 0, "", "lock", "--all")
		h.mode = "deny"
		h.fail("", "Authentication canceled", 1, "unlock")
		h.mode = "approve"
		if out := h.check("", 0, "", "status"); untilRE.MatchString(out) {
			t.Errorf("a denied unlock left a grant:\n%s", out)
		}
		h.mode = "deny"
		h.fail("", "Authentication canceled", 1, "show", "A")
		h.mode = "approve"
	})
	h.step("history_records_policy_unlock_lock", func(t *testing.T) {
		out := h.check("", 0, "", "history", "--all", "-n", "0", "--action", "unlock,lock,policy")
		for _, want := range []string{"env.policy", "env.unlock", "env.lock"} {
			if !strings.Contains(out, want) {
				t.Errorf("history lacks %s:\n%s", want, out)
			}
		}
	})
	h.step("grant_expires_after_policy", func(t *testing.T) {
		h.reveal("", 1, rd, "show", "A")
		grant = h.entries()[h.count()-1].Time
		h.silent("show", "A")
		h.sleepUntil(grant.Add(65 * time.Second))
		h.reveal("", 1, rd, "show", "A")
		if out := h.check("", 0, "", "status"); !untilRE.MatchString(out) {
			t.Errorf("status after re-unlock:\n%s", out)
		}
	})
	_ = grant
	h.step("audit_reveals", h.auditRevealsStep)
}

// E: tampering with the database cannot create or lengthen a grant.
func TestEGrantTampering(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("sqlite3 is not installed")
	}
	h := newHarness(t)
	rd := "unlock default/default for 1m (reads only)"
	until := func(args ...string) string {
		out := h.check("", 0, "", append(args, "status")...)
		m := regexp.MustCompile(`Unlocked until:\s+(\S+)`).FindStringSubmatch(out)
		if m == nil {
			h.t.Fatalf("no unlocked-until in status:\n%s", out)
		}
		return m[1]
	}
	h.check("value", 0, "", "add", "A")
	h.check("", 1, "change unlock policy of default/default to 1m", "env", "policy", "--unlock", "1m")
	h.step("extended_expiry_is_rejected", func(t *testing.T) {
		h.reveal("", 1, rd, "show", "A")
		h.silent("show", "A")
		h.sql("UPDATE unlocks SET expires_at = '2099-01-01T00:00:00Z' WHERE revoked_at IS NULL")
		if out := h.check("", 0, "", "status"); strings.Contains(out, "2099") || isUnlocked(out) {
			t.Errorf("forged expiry accepted by status:\n%s", out)
		}
		h.reveal("", 1, rd, "show", "A") // forged grant ignored: a real unlock is required
		if got := until(); strings.HasPrefix(got, "2099") {
			t.Errorf("real grant reads as %s", got)
		}
	})
	h.step("grant_copied_to_another_environment_is_rejected", func(t *testing.T) {
		h.check("", 0, "", "env", "add", "other")
		h.check("other", 0, "", "-e", "other", "add", "A")
		h.check("", 1, "change unlock policy of default/other to 1m", "-e", "other", "env", "policy", "--unlock", "1m")
		h.sql("INSERT INTO unlocks(environment_id,granted_at,expires_at,reason,mac) SELECT (SELECT id FROM environments WHERE name='other'),granted_at,expires_at,reason,mac FROM unlocks WHERE environment_id=(SELECT id FROM environments WHERE name='default') AND revoked_at IS NULL ORDER BY id DESC LIMIT 1")
		if n := h.sql("SELECT count(*) FROM unlocks WHERE environment_id=(SELECT id FROM environments WHERE name='other')"); n != "1" {
			t.Fatalf("copied grant row missing: %s", n)
		}
		h.reveal("", 1, "unlock default/other for 1m (reads only)", "-e", "other", "show", "A")
	})
	h.step("policy_raise_does_not_lengthen_grant", func(t *testing.T) {
		h.silent("show", "A") // the earlier real grant is still valid
		before := until()
		h.sql("UPDATE environments SET unlock_ttl_seconds=86400 WHERE name='default'")
		if out := h.check("", 0, "", "status"); !regexp.MustCompile(`Unlock policy:\s+24h`).MatchString(out) {
			t.Errorf("policy not raised:\n%s", out)
		}
		if after := until(); after != before {
			t.Errorf("grant changed from %s to %s when the policy was raised", before, after)
		}
		exp, err := time.Parse(time.RFC3339, before)
		if err != nil {
			t.Fatal(err)
		}
		if time.Until(exp) > 61*time.Second {
			t.Errorf("grant lasts %s, longer than the 1m it was issued for", time.Until(exp))
		}
		h.sleepUntil(exp.Add(2 * time.Second))
		h.reveal("", 1, "unlock default/default for 24h (reads only)", "show", "A")
	})
	h.step("policy_shortened_invalidates_longer_grant", func(t *testing.T) {
		h.sql("UPDATE environments SET unlock_ttl_seconds=60 WHERE name='default'")
		// The grant just issued is 24h long; the policy is now 1m, so it must not be honored.
		h.reveal("", 1, rd, "show", "A")
	})
	h.step("audit_reveals", h.auditRevealsStep)
}

func isUnlocked(status string) bool {
	return regexp.MustCompile(`Unlocked until:\s+\d{4}-\d\d-\d\dT`).MatchString(status)
}

// H: import/export.
func TestHImportExport(t *testing.T) {
	h := newHarness(t)
	values := map[string]string{
		"PLAIN":   "plain",
		"MULTI":   "one\ntwo\nthree",
		"QUOTES":  "one\n'quotes' \"double\" $HOME ${HOME} `echo nope` $(echo nope) \\end",
		"SPACES":  "  leading and trailing  ",
		"TABCR":   "tab\there\r\ncrlf",
		"UNICODE": "héllo ✓",
		"EMPTY":   "",
		"HASH":    "value # not a comment",
	}
	for name, value := range values {
		h.check(value, 0, "", "add", name)
	}
	for _, format := range []string{"dotenv", "json", "tfvars"} {
		h.step("round_trip_"+format, func(t *testing.T) {
			h.check("", 0, "", "env", "add", format)
			text := h.reveal("", len(values), fmt.Sprintf("export %d secrets from %s", len(values), always), "export", "-f", format)
			h.check(text, 0, "", "-e", format, "import", "--format", format)
			again := h.reveal("", len(values), fmt.Sprintf("export %d secrets from default/%s", len(values), format), "-e", format, "export", "-f", format)
			if again != text {
				t.Errorf("%s export is not byte-identical after import:\n%q\nvs\n%q", format, text, again)
			}
			raw := h.reveal("", len(values), fmt.Sprintf("export %d secrets from default/%s", len(values), format), "-e", format, "export", "-f", "json")
			var got map[string]string
			if err := json.Unmarshal([]byte(raw), &got); err != nil {
				t.Fatalf("json: %v %q", err, raw)
			}
			for name, want := range values {
				if got[name] != want {
					t.Errorf("%s: %s = %q, want %q", format, name, got[name], want)
				}
			}
		})
	}
	h.step("sourcing_exports_executes_nothing", func(t *testing.T) {
		marker := filepath.Join(h.dir, "executed")
		danger := "$(touch " + marker + ") `touch " + marker + "` ; touch " + marker
		h.check(danger, 0, "", "add", "DANGER")
		n := len(values) + 1
		dotenv := h.reveal("", n, fmt.Sprintf("export %d secrets from %s", n, always), "export")
		shell := h.reveal("", n, fmt.Sprintf("export %d secrets from %s", n, always), "export", "-f", "shell")
		for name, text := range map[string]string{"dotenv": dotenv, "shell": shell} {
			path := filepath.Join(h.dir, "export."+name)
			if err := os.WriteFile(path, []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
			for _, sh := range [][]string{{"/bin/bash", "--noprofile", "--norc", "-c", `. "$1"`, "bash", path}, {"/bin/zsh", "-f", "-c", `source "$1"`, "zsh", path}} {
				c := exec.Command(sh[0], sh[1:]...)
				c.Env = h.env()
				if out, err := c.CombinedOutput(); err != nil && name == "shell" {
					t.Errorf("%s: source %s export: %v %s", sh[0], name, err, out)
				}
				if _, err := os.Stat(marker); !os.IsNotExist(err) {
					t.Fatalf("%s: sourcing the %s export executed shell code", sh[0], name)
				}
			}
		}
	})
	h.step("tfvars_non_string", func(t *testing.T) {
		h.check("", 0, "", "env", "add", "tf2")
		h.fail("COUNT = 12\nFLAG = true\n", "want a string", 0, "-e", "tf2", "import", "--format", "tfvars")
		if got := h.check("", 0, "", "-e", "tf2", "ls"); got != "" {
			t.Errorf("failed import stored keys: %q", got)
		}
		r := h.run("COUNT = 12\nNAME = \"ok\"\n", "-e", "tf2", "import", "--format", "tfvars", "--skip-invalid")
		if r.err != nil || !strings.Contains(r.stderr, `skipping "COUNT"`) {
			t.Errorf("skip-invalid: %v %q", r.err, r.stderr)
		}
		if got := h.check("", 0, "", "-e", "tf2", "ls"); got != "NAME\n" {
			t.Errorf("ls after skip-invalid: %q", got)
		}
	})
	h.step("clipboard_import", func(t *testing.T) {
		h.check("", 0, "", "env", "add", "clip")
		sentinel(t)
		if err := pbcopy("export AWS_ACCESS_KEY_ID=AKIA1\nexport AWS_REGION=eu-west-1\nset -gx TOKEN_X tokenval\n"); err != nil {
			t.Fatal(err)
		}
		promptsBefore := h.count()
		r := h.run("", "-e", "clip", "import", "--clipboard")
		if r.err != nil || !strings.Contains(r.stderr, "Imported 3 new, updated 0, skipped 0 into default/clip") || strings.Contains(r.stderr, "Updated:") {
			t.Fatalf("clipboard import: %v %q", r.err, r.stderr)
		}
		if h.count() != promptsBefore {
			t.Errorf("an all-new import prompted")
		}
		if got := h.check("", 0, "", "-e", "clip", "ls"); got != "AWS_ACCESS_KEY_ID\nAWS_REGION\nTOKEN_X\n" {
			t.Errorf("ls = %q", got)
		}
		// Existing keys without a TTY or flags: the old abort, nothing stored.
		pbcopy("AWS_REGION=us-east-1\nNEW_ONE=1\nAWS_ACCESS_KEY_ID=AKIA2\n")
		h.fail("", "mport aborted, existing keys would be overwritten: AWS_REGION, AWS_ACCESS_KEY_ID", 0, "-e", "clip", "import", "--clipboard")
		if got := h.check("", 0, "", "-e", "clip", "ls"); strings.Contains(got, "NEW_ONE") {
			t.Errorf("aborted import stored NEW_ONE: %q", got)
		}
		// --overwrite prompts once and names what it updated.
		pbcopy("AWS_REGION=us-east-1\nNEW_ONE=1\n")
		before := h.count()
		r = h.run("", "-e", "clip", "import", "--clipboard", "--overwrite")
		h.expectPrompts([]string{"import", "--clipboard", "--overwrite"}, before, h.entries(), 1, "overwrite 1 secret in default/clip")
		if r.err != nil || !strings.Contains(r.stderr, "Imported 1 new, updated 1, skipped 0 into default/clip") || !strings.Contains(r.stderr, "Updated: AWS_REGION") {
			t.Errorf("overwrite import: %v %q", r.err, r.stderr)
		}
		if got := h.reveal("", 1, `reveal secret "AWS_REGION" from default/clip`, "-e", "clip", "show", "AWS_REGION"); got != "us-east-1" {
			t.Errorf("AWS_REGION = %q", got)
		}
		// --uppercase.
		pbcopy("lower_key=v1\nMixed=v2\n")
		r = h.run("", "-e", "clip", "import", "--clipboard", "--uppercase")
		if r.err != nil || !strings.Contains(r.stderr, "Imported 2 new") {
			t.Errorf("uppercase import: %v %q", r.err, r.stderr)
		}
		if got := h.check("", 0, "", "-e", "clip", "ls"); !strings.Contains(got, "LOWER_KEY\n") || !strings.Contains(got, "MIXED\n") || strings.Contains(got, "lower_key") {
			t.Errorf("ls after uppercase = %q", got)
		}
		// Errors and flag conflicts.
		pbcopy("OK=1\nthis is not valid\n")
		h.fail("", "1 line can't be imported; nothing was stored", 0, "-e", "clip", "import", "--clipboard")
		h.fail("", "--clipboard can't be combined with a file argument", 0, "-e", "clip", "import", "--clipboard", "somefile")
		hist := h.check("", 0, "", "-e", "clip", "history", "-n", "0")
		if !strings.Contains(hist, "via import") {
			t.Errorf("history lacks 'via import':\n%s", hist)
		}
	})
	h.step("audit_reveals", h.auditRevealsStep)
}

// I: Terraform receives the secret as TF_VAR_*.
func TestITerraform(t *testing.T) {
	terraform, err := exec.LookPath("terraform")
	if err != nil {
		t.Skip("terraform is not installed")
	}
	h := newHarness(t)
	value := "tf-secret-" + fmt.Sprint(time.Now().UnixNano())
	h.check(value, 0, "", "add", "api_key")
	config := `variable "api_key" {
  type      = string
  sensitive = true
}

output "api_key" {
  value     = var.api_key
  sensitive = true
}
`
	if err := os.WriteFile(filepath.Join(h.dir, "main.tf"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	h.step("plan_receives_tf_var", func(t *testing.T) {
		before := h.count()
		c := h.command("", "run", "--tf", "-k", "api_key", "--", terraform, "plan", "-input=false", "-no-color")
		c.Dir = h.dir
		r := h.runCmd(c)
		if r.err != nil {
			t.Fatalf("terraform plan: %v\n%s\n%s", r.err, r.out, r.stderr)
		}
		h.expectPrompts([]string{"run --tf"}, before, h.entries(), 1, `inject secret "api_key" from `+always)
		h.reveals++
		if !strings.Contains(r.out, "Changes to Outputs") && !strings.Contains(r.out, "No changes") {
			t.Errorf("unexpected plan output:\n%s", r.out)
		}
		if strings.Contains(r.out+r.stderr, value) {
			t.Errorf("sensitive value printed by terraform")
		}
	})
	h.step("audit_reveals", h.auditRevealsStep)
}

// L: concurrent first runs and the audit trail.
func TestLConcurrentFirstAdds(t *testing.T) {
	h := newHarness(t)
	type outcome struct {
		out []byte
		err error
	}
	results := make(chan outcome, 8)
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func(i int) {
			<-start
			c := h.command("", "add", fmt.Sprintf("KEY%d", i), fmt.Sprintf("value%d", i))
			var out []byte
			var err error
			out, err = c.CombinedOutput()
			results <- outcome{out, err}
		}(i)
	}
	close(start)
	for i := 0; i < 8; i++ {
		if r := <-results; r.err != nil {
			t.Errorf("concurrent first add: %v %s", r.err, r.out)
		}
	}
	h.step("eight_keys_stored", func(t *testing.T) {
		if got := strings.Fields(h.check("", 0, "", "ls")); len(got) != 8 {
			t.Errorf("want 8 keys, got %v", got)
		}
		for i := 0; i < 8; i++ {
			want := fmt.Sprintf("value%d", i)
			if got := h.reveal("", 1, revealReason(fmt.Sprintf("KEY%d", i)), "show", fmt.Sprintf("KEY%d", i)); got != want {
				t.Errorf("KEY%d = %q", i, got)
			}
		}
	})
	h.step("one_keychain_item", func(t *testing.T) {
		if n := keychainItemsFor(h.service); n != 1 {
			t.Errorf("want exactly one Keychain item for %s, got %d", h.service, n)
		}
	})
	h.step("audit_reveals", h.auditRevealsStep)
	h.step("no_prompts_for_adds", func(t *testing.T) {
		if got := h.count(); got != 8 {
			t.Errorf("8 adds + 8 shows: want 8 prompts (shows only), got %d", got)
		}
	})
}
