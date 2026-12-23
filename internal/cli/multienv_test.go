package cli

import (
	"slices"
	"strings"
	"testing"
)

// multiEnvHarness has myapp/shared (A, B), myapp/dev (B, C) and infra/prod (D).
func multiEnvHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.ok("", "project", "add", "myapp", "-E", "shared,dev")
	h.ok("", "project", "add", "infra", "-E", "prod")
	h.ok("", "-p", "myapp/shared", "add", "A", "shared-a")
	h.ok("", "-p", "myapp/shared", "add", "B", "shared-b")
	h.ok("", "-p", "myapp/dev", "add", "B", "dev-b")
	h.ok("", "-p", "myapp/dev", "add", "C", "dev-c")
	h.ok("", "-p", "infra/prod", "add", "D", "infra-d")
	h.auth.Reasons = nil
	return h
}

func TestRunLayersEnvironmentsWithOnePrompt(t *testing.T) {
	h := multiEnvHarness(t)
	_, stderr, err := h.run("", "-p", "myapp", "-e", "shared", "-e", "dev", "run", "--", "myapp")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/bin/myapp", "myapp", "PATH=/bin", "A=shared-a", "B=dev-b", "C=dev-c"}
	if !slices.Equal(h.execd, want) {
		t.Errorf("exec = %q", h.execd)
	}
	if !strings.Contains(stderr, "myapp/dev overrides B") || strings.Contains(stderr, "dev-b") {
		t.Errorf("stderr = %q", stderr)
	}
	if !slices.Equal(h.auth.Reasons, []string{"inject 4 secrets from myapp/shared, myapp/dev"}) {
		t.Errorf("prompts = %q", h.auth.Reasons)
	}

	// The order decides which value wins.
	h.ok("", "-p", "myapp", "-e", "dev,shared", "run", "-k", "B", "--", "myapp")
	if !slices.Contains(h.execd, "B=shared-b") {
		t.Errorf("reversed exec = %q", h.execd)
	}
}

func TestExportAcrossProjectsAndEnvVar(t *testing.T) {
	h := multiEnvHarness(t)
	got := h.ok("", "-p", "myapp", "-e", "dev,infra/prod", "export")
	if got != "B='dev-b'\nC='dev-c'\nD='infra-d'\n" {
		t.Errorf("export = %q", got)
	}
	h.env[EnvProject] = "myapp"
	h.env[EnvEnv] = "shared, dev"
	if got := h.ok("", "export", "A", "C"); got != "A='shared-a'\nC='dev-c'\n" {
		t.Errorf("env var export = %q", got)
	}
	if len(h.auth.Reasons) != 2 {
		t.Errorf("prompts = %q", h.auth.Reasons)
	}
	h.fail(`secret "NOPE" in myapp/shared, myapp/dev: not found`, "export", "NOPE")
	h.fail("invalid environment", "-e", "myapp/", "export")
}

func TestInjectAndShellRecordEverySession(t *testing.T) {
	h := multiEnvHarness(t)
	out, _, err := h.run("", "-p", "myapp", "-e", "shared,dev", "__inject-script")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "export B='dev-b'") || !strings.Contains(out, "export MAC_SECRETS_SESSION='myapp/shared,myapp/dev'") {
		t.Errorf("script = %s", out)
	}
	h.ok("", "-p", "myapp", "-e", "shared", "-e", "dev", "shell")
	if !slices.Contains(h.execd, "MAC_SECRETS_SESSION=myapp/shared,myapp/dev") || !slices.Contains(h.execd, "B=dev-b") {
		t.Errorf("shell exec = %q", h.execd)
	}
	if len(h.auth.Reasons) != 2 {
		t.Errorf("prompts = %q", h.auth.Reasons)
	}
}

func TestSingleEnvironmentCommandsRejectLists(t *testing.T) {
	h := multiEnvHarness(t)
	for _, args := range [][]string{
		{"show", "A"}, {"add", "Z", "v"}, {"ls"}, {"rm", "A"}, {"history"}, {"env", "policy"},
	} {
		h.fail("this command uses one environment, got 2", append([]string{"-p", "myapp", "-e", "shared,dev"}, args...)...)
	}
	// A single project/env entry works anywhere.
	if got := h.ok("", "-e", "infra/prod", "show", "D"); got != "infra-d" {
		t.Errorf("show = %q", got)
	}
}

func TestUnlockLockAndStatusTakeSeveral(t *testing.T) {
	h := multiEnvHarness(t)
	h.ok("", "-p", "myapp/shared", "env", "policy", "--unlock", "1h")
	h.ok("", "-p", "myapp/dev", "env", "policy", "--unlock", "1h")
	h.auth.Reasons = nil
	out := h.ok("", "-p", "myapp", "-e", "shared,dev", "unlock")
	if !strings.Contains(out, "Unlocked myapp/shared until") || !strings.Contains(out, "Unlocked myapp/dev until") {
		t.Errorf("unlock = %q", out)
	}
	if !slices.Equal(h.auth.Reasons, []string{"unlock myapp/shared for 1h, myapp/dev for 1h (reads only)"}) {
		t.Errorf("prompts = %q", h.auth.Reasons)
	}
	h.ok("", "-p", "myapp", "-e", "shared,dev", "run", "--", "myapp")
	if len(h.auth.Reasons) != 1 {
		t.Errorf("run while unlocked prompted: %q", h.auth.Reasons)
	}
	status := h.ok("", "-p", "myapp", "-e", "shared,dev", "status")
	if strings.Count(status, "Unlocked until:") != 2 || !strings.Contains(status, "myapp/dev (2 secret(s))") {
		t.Errorf("status = %s", status)
	}
	out = h.ok("", "-p", "myapp", "-e", "shared,dev", "lock")
	if out != "Locked myapp/shared\nLocked myapp/dev\n" {
		t.Errorf("lock = %q", out)
	}
}
