package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/brianineza/mac-secrets/internal/auth"
)

func TestCLIUnlockReadPathsAndExpiry(t *testing.T) {
	h := newHarness(t)
	h.now = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	h.ok("", "add", "TOKEN", "secret-value")
	h.fail("asks for Touch ID on every read", "unlock")
	if len(h.auth.Reasons) != 0 {
		t.Fatal(h.auth.Reasons)
	}
	if out := h.ok("", "env", "policy"); out != "always\n" {
		t.Fatal(out)
	}
	if out := h.ok("", "env", "policy", "--unlock", "timed"); out != "4h\n" {
		t.Fatal("timed should mean 4h:", out)
	}
	h.auth.Reasons = nil
	if out := h.ok("", "env", "policy", "--unlock", "1h"); out != "1h\n" {
		t.Fatal(out)
	}
	if len(h.auth.Reasons) != 1 || h.auth.Reasons[0] != "change unlock policy of default/default to 1h" {
		t.Fatal(h.auth.Reasons)
	}
	h.auth.Reasons = nil
	h.ok("", "show", "TOKEN")
	if len(h.auth.Reasons) != 1 || h.auth.Reasons[0] != "unlock default/default for 1h (reads only)" {
		t.Fatal(h.auth.Reasons)
	}
	for _, args := range [][]string{
		{"show", "TOKEN"}, {"cp", "TOKEN", "--clear-after", "0"}, {"export"},
		{"run", "--", "agent", "arg"}, {"__inject-script"},
	} {
		h.ok("", args...)
	}
	if len(h.auth.Reasons) != 1 {
		t.Fatal("read paths prompted while unlocked:", h.auth.Reasons)
	}
	found := false
	for _, arg := range h.execd {
		if arg == "TOKEN=secret-value" {
			found = true
		}
	}
	if !found || string(h.clipboard) != "secret-value" {
		t.Fatal("fake exec/clipboard did not receive secret")
	}
	h.tty = true
	out := h.ok("", "env", "ls")
	for _, want := range []string{"POLICY", "UNLOCKED", "1h", "until " + h.now.Add(time.Hour).Local().Format("15:04:05")} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s: %s", want, out)
		}
	}
	out = h.ok("", "status")
	for _, want := range []string{"Unlock policy:", "1h", "Unlocked until:", h.now.Add(time.Hour).Local().Format(time.RFC3339)} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s: %s", want, out)
		}
	}
	h.tty = false
	if out := h.ok("", "env", "ls"); out != "default\n" {
		t.Fatal("piped env listing changed:", out)
	}
	h.now = h.now.Add(time.Hour)
	h.ok("", "show", "TOKEN")
	if len(h.auth.Reasons) != 2 {
		t.Fatal("expiry did not prompt:", h.auth.Reasons)
	}
	h.ok("", "update", "TOKEN", "new-value")
	if len(h.auth.Reasons) != 3 {
		t.Fatal("unlocked write did not prompt:", h.auth.Reasons)
	}
	h.auth.Reasons = nil
	if out := h.ok("", "lock"); out != "Locked default/default\n" {
		t.Fatal(out)
	}
	if out := h.ok("", "lock", "--all"); out != "Nothing was unlocked\n" {
		t.Fatal(out)
	}
	if len(h.auth.Reasons) != 0 {
		t.Fatal("lock prompted")
	}
	h.auth.Err = auth.ErrCanceled
	out, _, err := h.run("", "show", "TOKEN")
	if err == nil || strings.Contains(out, "new-value") {
		t.Fatal("canceled unlock exposed value")
	}
	h.auth.Err = nil
	h.ok("", "unlock", "--for", "30m")
	h.ok("", "unlock")
	if len(h.auth.Reasons) != 3 {
		t.Fatal("explicit unlock did not prompt:", h.auth.Reasons)
	}
	before := len(h.auth.Reasons)
	h.fail("policy", "unlock", "--for", "2h")
	if len(h.auth.Reasons) != before {
		t.Fatal("invalid --for prompted")
	}
	h.ok("", "env", "policy", "--unlock", "always")
	for _, action := range []string{"unlock", "lock", "policy"} {
		if out := h.ok("", "history", "--action", action); !strings.Contains(out, "env."+action) {
			t.Fatalf("history %s: %s", action, out)
		}
	}
}

func TestCLIPolicySelectionAndLockAll(t *testing.T) {
	h := newHarness(t)
	h.ok("", "project", "add", "app", "-E", "dev", "-E", "ai")
	h.ok("", "-p", "app", "-e", "ai", "env", "policy", "--unlock", "1h")
	if got := h.ok("", "-p", "app", "-e", "dev", "env", "policy", "ai"); got != "1h\n" {
		t.Fatal(got)
	}
	if got := h.ok("", "-p", "app/dev", "env", "policy"); got != "always\n" {
		t.Fatal(got)
	}
	h.ok("", "-p", "app/dev", "env", "policy", "--unlock", "30m")
	for _, env := range []string{"app/dev", "app/ai"} {
		h.ok("", "-p", env, "unlock")
	}
	h.auth.Reasons = nil
	out := h.ok("", "lock", "--all")
	if out != "Locked app/ai\nLocked app/dev\n" || len(h.auth.Reasons) != 0 {
		t.Fatalf("lock all: %s %v", out, h.auth.Reasons)
	}
	out = h.ok("", "env", "ls", "--all")
	if out != "app/ai\napp/dev\ndefault/default\n" {
		t.Fatal(out)
	}
}
