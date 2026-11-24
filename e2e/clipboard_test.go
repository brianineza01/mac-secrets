//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func pasteboardTypes(t *testing.T) []string {
	t.Helper()
	out, err := jxa(jxaTypes)
	if err != nil {
		t.Fatalf("read pasteboard types: %v", err)
	}
	var types []string
	if err := json.Unmarshal([]byte(out), &types); err != nil {
		t.Fatalf("pasteboard types %q: %v", out, err)
	}
	return types
}

func waitFor(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return cond()
}

// F: the real NSPasteboard.
func TestFClipboard(t *testing.T) {
	h := newHarness(t)
	secret := fmt.Sprintf("CLIPSECRET-%d\nsecond line", time.Now().UnixNano())
	marker := strings.SplitN(secret, "\n", 2)[0]
	h.check(secret, 0, "", "add", "C")
	reason := `copy secret "C" from ` + always
	cp := func(env []string, args ...string) {
		t.Helper()
		before := h.count()
		c := h.command("", append([]string{"cp", "C"}, args...)...)
		c.Env = h.env(env...)
		if r := h.runCmd(c); r.err != nil {
			h.t.Fatalf("cp %v: %v %s", args, r.err, r.stderr)
		}
		h.expectPrompts(append([]string{"cp"}, args...), before, h.entries(), 1, reason)
		h.reveals++
	}
	noHelper := func() bool { return len(helperCommands()) == 0 }

	h.step("value_set_with_concealed_and_transient_types", func(t *testing.T) {
		sentinel(t)
		cp(nil, "--clear-after", "0")
		if got := clip(t); got != secret {
			t.Errorf("clipboard = %q, want %q", got, secret)
		}
		types := pasteboardTypes(t)
		for _, want := range []string{"public.utf8-plain-text", "org.nspasteboard.ConcealedType", "org.nspasteboard.TransientType"} {
			found := false
			for _, got := range types {
				found = found || got == want
			}
			if !found {
				t.Errorf("pasteboard types %v lack %s", types, want)
			}
		}
		if !noHelper() {
			t.Errorf("--clear-after 0 started a clear helper: %v", helperCommands())
		}
	})
	h.step("cleared_after_delay_and_helper_argv_has_no_secret", func(t *testing.T) {
		start := time.Now()
		cp(nil, "--clear-after", "5s")
		if got := clip(t); got != secret {
			t.Fatalf("clipboard = %q", got)
		}
		var cmds []string
		if !waitFor(3*time.Second, func() bool { cmds = helperCommands(); return len(cmds) > 0 }) {
			t.Fatal("no detached __clipboard-clear helper is running")
		}
		for _, c := range cmds {
			if strings.Contains(c, marker) || strings.Contains(c, "second line") {
				t.Errorf("helper argv contains secret text: %s", c)
			}
			if !strings.Contains(c, "--change-count") || !strings.Contains(c, "--after 5s") {
				t.Errorf("helper argv: %s", c)
			}
		}
		time.Sleep(2 * time.Second)
		if got := clip(t); got != secret {
			t.Errorf("cleared too early (%s): %q", time.Since(start).Round(time.Second), got)
		}
		if !waitFor(15*time.Second, func() bool { return clip(t) == "" }) {
			t.Errorf("not cleared after 15s, clipboard = %q", clip(t))
		}
		if elapsed := time.Since(start); elapsed < 4*time.Second {
			t.Errorf("cleared after only %s", elapsed)
		}
		if !waitFor(5*time.Second, noHelper) {
			t.Errorf("helper still running: %v", helperCommands())
		}
	})
	h.step("newer_copy_is_not_cleared", func(t *testing.T) {
		cp(nil, "--clear-after", "4s")
		newer := "newer-text-" + fmt.Sprint(time.Now().UnixNano())
		if err := pbcopy(newer); err != nil {
			t.Fatal(err)
		}
		if !waitFor(10*time.Second, noHelper) {
			t.Fatalf("helper did not finish: %v", helperCommands())
		}
		if got := clip(t); got != newer {
			t.Errorf("a newer copy was cleared or replaced: %q", got)
		}
	})
	h.step("zero_delay_keeps_value", func(t *testing.T) {
		cp(nil, "--clear-after", "0")
		cp([]string{"MAC_SECRETS_CLIP_TIME=0"}) // environment default of 0, no flag
		if !noHelper() {
			t.Errorf("a helper was started: %v", helperCommands())
		}
		time.Sleep(6 * time.Second)
		if got := clip(t); got != secret {
			t.Errorf("value was cleared: %q", got)
		}
	})
	h.step("env_delay_applies_and_flag_wins", func(t *testing.T) {
		cp([]string{"MAC_SECRETS_CLIP_TIME=3s"})
		if !waitFor(12*time.Second, func() bool { return clip(t) == "" }) {
			t.Errorf("MAC_SECRETS_CLIP_TIME=3s did not clear: %q", clip(t))
		}
		cp([]string{"MAC_SECRETS_CLIP_TIME=3s"}, "--clear-after", "0")
		time.Sleep(5 * time.Second)
		if got := clip(t); got != secret {
			t.Errorf("--clear-after 0 did not override the environment: %q", got)
		}
	})
	h.step("audit_reveals", h.auditRevealsStep)
}
