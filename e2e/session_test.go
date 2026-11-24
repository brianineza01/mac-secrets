//go:build e2e

package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// shellWrapper returns an executable usable as $SHELL for `mac-secrets shell`.
// It starts the real zsh or bash without reading any startup file, so the
// owner's dotfiles are never touched, and without a history file.
func (h *harness) shellWrapper(kind string) string {
	h.t.Helper()
	body := map[string]string{
		"zsh":  "#!/bin/sh\nexec /bin/zsh -f \"$@\"\n",
		"bash": "#!/bin/sh\nHISTFILE=/dev/null\nexport HISTFILE\nexec /bin/bash --noprofile --norc \"$@\"\n",
	}[kind]
	path := filepath.Join(h.dir, kind+"-wrapper")
	if err := os.WriteFile(path, []byte(body), 0700); err != nil {
		h.t.Fatal(err)
	}
	return path
}

func shellArgs(kind string) []string {
	if kind == "zsh" {
		return []string{"/bin/zsh", "-f"}
	}
	return []string{"/bin/bash", "--noprofile", "--norc"}
}

// G: sessions (shell command, hook inject/eject).
func TestGSessions(t *testing.T) {
	h := newHarness(t)
	h.check("selected-editor", 0, "", "add", "EDITOR")
	h.check("foo-value", 0, "", "add", "FOO")
	h.check("must-not-replace-path", 0, "", "add", "PATH")
	h.check("", 0, "", "env", "add", "timed")
	h.check("tv", 0, "", "-e", "timed", "add", "EDITOR")
	h.check("", 1, "change unlock policy of default/timed to 1h", "-e", "timed", "env", "policy", "--unlock", "1h")

	linkDir := filepath.Join(h.dir, "bin")
	if err := os.Mkdir(linkDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(binary, filepath.Join(linkDir, "mac-secrets")); err != nil {
		t.Fatal(err)
	}
	pathEnv := "PATH=" + linkDir + ":" + os.Getenv("PATH")
	script := func(shell string, script string) (string, int) {
		t.Helper()
		a := shellArgs(shell)
		c := exec.Command(a[0], a[1:]...)
		c.Env = h.env(pathEnv)
		c.Stdin = strings.NewReader(script)
		before := h.count()
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", shell, err, out)
		}
		return string(out), h.count() - before
	}

	for _, shell := range []string{"zsh", "bash"} {
		h.step(shell+"_shell_command", func(t *testing.T) {
			c := h.command("printf 'in-shell editor=%s foo=%s session=%s path=%s\\n' \"$EDITOR\" \"$FOO\" \"$MAC_SECRETS_SESSION\" \"$([ \"$PATH\" = \"$ORIG_PATH\" ] && echo unchanged)\"\nexit\n", "shell")
			c.Env = h.env("SHELL="+h.shellWrapper(shell), "ORIG_PATH="+os.Getenv("PATH"), "PATH="+os.Getenv("PATH"))
			before := h.count()
			r := h.runCmd(c)
			if r.err != nil {
				t.Fatalf("shell: %v %s", r.err, r.stderr)
			}
			h.expectPrompts([]string{"shell"}, before, h.entries(), 1, `load 3 secrets from `+always+` into a shell`)
			h.reveals += 3
			if !strings.Contains(r.out, "in-shell editor=selected-editor foo=foo-value session=default/default path=unchanged") {
				t.Errorf("shell output (stdout %q, stderr %q)", r.out, r.stderr)
			}
			if !strings.Contains(r.stderr, `skipping "PATH"`) {
				t.Errorf("PATH was not refused with a warning: %q", r.stderr)
			}
			// The parent process and a fresh shell must be untouched.
			if os.Getenv("FOO") != "" || os.Getenv("MAC_SECRETS_SESSION") != "" {
				t.Errorf("session leaked into the test process")
			}
			a := shellArgs(shell)
			out, err := exec.Command(a[0], append(a[1:], "-c", `echo "${FOO-unset}/${MAC_SECRETS_SESSION-unset}"`)...).Output()
			if err != nil || strings.TrimSpace(string(out)) != "unset/unset" {
				t.Errorf("a new shell sees the session: %q %v", out, err)
			}
		})
		h.step(shell+"_hook_inject_eject", func(t *testing.T) {
			out, n := script(shell, `eval "$(mac-secrets hook `+shell+`)"
export EDITOR=before
old_path=$PATH
mac-secrets -p default -e default inject -k EDITOR -k FOO -k PATH
printf 'A editor=%s foo=%s session=%s path=%s\n' "$EDITOR" "$FOO" "$MAC_SECRETS_SESSION" "$([ "$PATH" = "$old_path" ] && echo unchanged)"
mac-secrets inject -k EDITOR
printf 'B editor=%s foo=%s session=%s\n' "$EDITOR" "${FOO-unset}" "$MAC_SECRETS_SESSION"
mac-secrets eject
printf 'C editor=%s foo=%s session=%s\n' "$EDITOR" "${FOO-unset}" "${MAC_SECRETS_SESSION-unset}"
mac-secrets ls
`)
			if n != 2 {
				t.Errorf("want 2 prompts (one per inject), got %d", n)
			}
			e := h.entries()
			if got := e[len(e)-2].Reason; got != `inject 3 secrets from `+always+` into this shell` {
				t.Errorf("first inject reason %q", got)
			}
			if got := e[len(e)-1].Reason; got != `inject secret "EDITOR" from `+always+` into this shell` {
				t.Errorf("second inject reason %q", got)
			}
			h.reveals += 4
			for _, want := range []string{
				"A editor=selected-editor foo=foo-value session=default/default path=unchanged",
				"B editor=selected-editor foo=unset session=default/default", // re-inject replaces the set
				"C editor=before foo=unset session=unset",                    // eject restores the user's value
				`skipping "PATH": refusing to override a protected shell variable`,
			} {
				if !strings.Contains(out, want) {
					t.Errorf("missing %q in:\n%s", want, out)
				}
			}
		})
		h.step(shell+"_hook_unlocked_timed_env_no_prompt", func(t *testing.T) {
			h.check("", 1, "unlock default/timed for 1h (reads only)", "-e", "timed", "unlock")
			out, n := script(shell, `eval "$(mac-secrets hook `+shell+`)"
export EDITOR=before
mac-secrets -e timed inject -k EDITOR
printf 'editor=%s session=%s\n' "$EDITOR" "$MAC_SECRETS_SESSION"
mac-secrets eject
printf 'restored=%s\n' "$EDITOR"
`)
			if n != 0 {
				t.Errorf("inject into an unlocked timed env prompted %d times", n)
			}
			h.reveals++
			if !strings.Contains(out, "editor=tv session=default/timed") || !strings.Contains(out, "restored=before") {
				t.Errorf("output:\n%s", out)
			}
			h.check("", 0, "", "-e", "timed", "lock")
		})
	}
	h.step("audit_reveals", h.auditRevealsStep)
}
