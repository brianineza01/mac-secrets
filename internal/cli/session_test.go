package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/store"
)

func TestSessionShell(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "API_KEY", "fresh")
	h.ok("", "add", "bad-name", "ignored")
	h.env["SHELL"] = "bash"
	h.env[EnvSession] = "outer/env"
	h.auth.Reasons = nil
	_, stderr, err := h.run("", "shell", "--tf")
	if err != nil {
		t.Fatal(err)
	}
	if len(h.auth.Reasons) != 1 || h.auth.Reasons[0] != "load 2 secrets from default/default into a shell" {
		t.Fatalf("reasons: %q", h.auth.Reasons)
	}
	want := []string{"/bin/bash", "bash", "-i", "PATH=/bin", "API_KEY=fresh", "TF_VAR_api_key=fresh", "MAC_SECRETS_SESSION=default/default"}
	if !slices.Equal(h.execd, want) {
		t.Fatalf("exec = %q, want %q", h.execd, want)
	}
	for _, part := range []string{"outer session's variables", `skipping "bad-name"`, `skipping "TF_VAR_bad-name"`, "Loaded 1 secrets"} {
		if !strings.Contains(stderr, part) {
			t.Errorf("stderr missing %q: %s", part, stderr)
		}
	}
	delete(h.env, "SHELL")
	h.ok("", "shell", "-k", "API_KEY")
	if !slices.Equal(h.execd, []string{"/bin/zsh", "zsh", "-i", "PATH=/bin", "API_KEY=fresh", "MAC_SECRETS_SESSION=default/default"}) {
		t.Fatalf("fallback/subset: %q", h.execd)
	}
	h.auth.Err = auth.ErrCanceled
	h.execd = nil
	h.fail("canceled", "shell")
	if h.execd != nil {
		t.Fatal("exec after refusal")
	}
}

func TestSessionEnvironmentReplacement(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "API_KEY", "fresh")
	var result []string
	app := &App{Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Getenv: func(k string) string { return h.env[k] },
		Environ: func() []string {
			return []string{"API_KEY=old", "MAC_SECRETS_SESSION=old", "PATH=/bin", "API_KEY=older"}
		},
		Exec: func(_ string, _ []string, env []string) error { result = env; return nil }, Auth: h.auth, Keys: h.keys,
		ProcessAudit: func() store.Audit {
			return store.Audit{User: "tester", Parents: []store.Process{{PID: os.Getppid(), Path: "/bin/sh"}}}
		}}
	defer app.Close()
	root := NewRootCmd(app)
	root.SetArgs([]string{"shell"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"PATH=/bin", "API_KEY=fresh", "MAC_SECRETS_SESSION=default/default"}; !slices.Equal(result, want) {
		t.Fatalf("env = %q", result)
	}
}

func TestSessionMappingAndStatus(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "KEY", "v")
	for _, args := range [][]string{{"shell", "--prefix", "TF_VAR_", "--lowercase", "--tf"}, {"__inject-script", "--prefix", "TF_VAR_", "--lowercase", "--tf"}, {"export", "--prefix", "TF_VAR_", "--lowercase", "--tf"}, {"run", "--prefix", "TF_VAR_", "--lowercase", "--tf", "--", "myapp"}} {
		h.fail("both map", args...)
	}
	out := h.ok("", "export", "--tf")
	if !strings.Contains(out, "KEY='v'") || !strings.Contains(out, "TF_VAR_key='v'") {
		t.Fatal(out)
	}
	h.ok("", "run", "--tf", "--", "myapp")
	if !slices.Contains(h.execd, "TF_VAR_key=v") {
		t.Fatal(h.execd)
	}
	h.env[EnvSession] = "myapp/dev"
	h.env[EnvInjected] = "KEY TF_VAR_key"
	if out := h.ok("", "status"); !strings.Contains(out, "myapp/dev (2 injected)") {
		t.Fatal(out)
	}
	delete(h.env, EnvInjected)
	if out := h.ok("", "status"); !strings.Contains(out, "myapp/dev") || strings.Contains(out, "injected)") {
		t.Fatal(out)
	}
	for _, command := range []string{"inject", "eject"} {
		h.fail("cannot change its parent shell", command)
		h.fail("mac-secrets shell", command)
	}
}

func TestInjectScriptSafeAndRefused(t *testing.T) {
	h := newHarness(t)
	values := []string{"it's quoted", "$(touch PWNED)", "`touch PWNED`", "first\nsecond\n", "$HOME"}
	for i, value := range values {
		h.ok("", "add", fmt.Sprintf("V%d", i), value)
	}
	h.auth.Reasons = nil
	script, stderr, err := h.run("", "__inject-script", "--tf")
	if err != nil || len(h.auth.Reasons) != 1 || !strings.Contains(stderr, "Injected 5 secrets") {
		t.Fatalf("%v %q %q", err, h.auth.Reasons, stderr)
	}
	dir := t.TempDir()
	var check strings.Builder
	check.WriteString("OLD=stale; MAC_SECRETS_INJECTED=OLD\n" + script + "\n[ -z \"${OLD+x}\" ] || exit 9\n")
	for i := range values {
		fmt.Fprintf(&check, "printf '%%s\\0' \"$V%d\"\n", i)
	}
	cmd := exec.Command("/bin/sh", "-c", check.String())
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	if !slices.Equal(got, values) {
		t.Fatalf("values = %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "PWNED")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("command was executed: %v", err)
	}
	h.auth.Err = auth.ErrCanceled
	outText, _, err := h.run("", "__inject-script")
	if err == nil || outText != "" {
		t.Fatalf("refusal: %q %v", outText, err)
	}

	h.auth.Err = nil
	app := &App{
		Stdin: strings.NewReader(""), Stdout: brokenWriter{}, Stderr: &bytes.Buffer{},
		Getenv: func(k string) string { return h.env[k] }, Auth: h.auth, Keys: h.keys,
		ProcessAudit: func() store.Audit {
			return store.Audit{User: "tester", Parents: []store.Process{{PID: os.Getppid(), Path: "/bin/sh"}}}
		},
	}
	defer app.Close()
	root := NewRootCmd(app)
	root.SetArgs([]string{"__inject-script"})
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("write error: %v", err)
	}
}

func TestShellHooks(t *testing.T) {
	for _, shell := range []string{"zsh", "bash"} {
		t.Run(shell, func(t *testing.T) {
			path := "/bin/" + shell
			if _, err := os.Stat(path); err != nil {
				t.Skip(err)
			}
			h := newHarness(t)
			hook := h.ok("", "hook", shell)
			dir := t.TempDir()
			const unsetInjected = `for _mac_secrets_name in ${MAC_SECRETS_INJECTED-}; do
  case $_mac_secrets_name in ''|*[!A-Za-z0-9_]*|[0-9]*) continue ;; esac
  unset "$_mac_secrets_name"
done
`
			stub := `#!/bin/sh
printf '%s\0' "$@" >> "$STUB_LOG"
if [ "$1" = __inject-script ]; then
  case "$2" in
    one) cat <<'SCRIPT'
` + unsetInjected + `export FIRST='first value'
export EXTRA='extra'
export MAC_SECRETS_INJECTED='FIRST EXTRA'
export MAC_SECRETS_SESSION='one/env'
SCRIPT
      ;;
    two) cat <<'SCRIPT'
` + unsetInjected + `export SECOND='second value'
export EXTRA2='extra2'
export MAC_SECRETS_INJECTED='SECOND EXTRA2'
export MAC_SECRETS_SESSION='two/env'
SCRIPT
      ;;
    fail) exit 23 ;;
  esac
else
  exit 37
fi
`
			if err := os.WriteFile(filepath.Join(dir, "mac-secrets"), []byte(stub), 0o700); err != nil {
				t.Fatal(err)
			}
			script := hook + `
mac-secrets inject one 'arg with space' || exit 1
[ "$FIRST" = 'first value' ] && [ "$MAC_SECRETS_INJECTED" = "FIRST EXTRA" ] && [ "$MAC_SECRETS_SESSION" = one/env ] || exit 2
mac-secrets inject two || exit 3
[ -z "${FIRST+x}" ] && [ -z "${EXTRA+x}" ] && [ "$SECOND" = 'second value' ] && [ "$MAC_SECRETS_SESSION" = two/env ] || exit 4
mac-secrets inject fail
[ $? -eq 23 ] && [ "$SECOND" = 'second value' ] && [ "$MAC_SECRETS_INJECTED" = "SECOND EXTRA2" ] && [ "$MAC_SECRETS_SESSION" = two/env ] || exit 5
mac-secrets eject || exit 6
[ -z "${SECOND+x}" ] && [ -z "${EXTRA2+x}" ] && [ -z "${MAC_SECRETS_INJECTED+x}" ] && [ -z "${MAC_SECRETS_SESSION+x}" ] || exit 7
mac-secrets eject || exit 8
mac-secrets -p p -e a -e b,c --env=d inject || exit 10
mac-secrets status 'a b' '' 'c*d'
[ $? -eq 37 ] || exit 9
`
			args := []string{"-f", "-c", script}
			if shell == "bash" {
				args = []string{"--norc", "--noprofile", "-c", script}
			}
			cmd := exec.Command(path, args...)
			log := filepath.Join(dir, "args")
			cmd.Env = append(os.Environ(), "PATH="+dir+":/usr/bin:/bin", "STUB_LOG="+log)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("shell: %v: %s", err, out)
			}
			if !strings.Contains(string(out), "Ejected 2 secrets") || !strings.Contains(string(out), "Nothing injected") {
				t.Fatalf("messages: %s", out)
			}
			data, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"__inject-script", "one", "arg with space", "__inject-script", "two", "__inject-script", "fail", "__inject-script", "-p", "p", "-e", "a", "-e", "b,c", "--env=d", "status", "a b", "", "c*d"}
			got := strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00")
			if !slices.Equal(got, want) {
				t.Fatalf("args = %q, want %q", got, want)
			}
		})
	}
}

func TestDeniedShellNames(t *testing.T) {
	names := []string{
		"PATH", "HOME", "SHELL", "USER", "LOGNAME", "TMPDIR", "PWD", "OLDPWD",
		"IFS", "PS1", "PS2", "PS3", "PS4", "PROMPT", "PROMPT_COMMAND", "RPROMPT",
		"ENV", "BASH_ENV", "ZDOTDIR", "CDPATH", "FPATH", "TERM",
		"LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "MAC_SECRETS_FOO", "_MAC_SECRETS_PREV_X",
	}
	h := newHarness(t)
	for _, name := range names {
		h.ok("", "add", name, "secret-"+name)
	}
	h.ok("", "add", "API_KEY", "kept")
	for _, command := range []string{"shell", "__inject-script"} {
		stdout, stderr, err := h.run("", command)
		if err != nil {
			t.Fatalf("%s: %v %s", command, err, stderr)
		}
		for _, name := range names {
			if !strings.Contains(stderr, fmt.Sprintf("skipping %q", name)) {
				t.Errorf("%s did not warn for %s:\n%s", command, name, stderr)
			}
			if strings.Contains(stdout, shellQuote("secret-"+name)) || strings.Contains(strings.Join(h.execd, "\n"), name+"=secret-"+name) {
				t.Errorf("%s passed %s", command, name)
			}
		}
		if command == "shell" && !slices.Contains(h.execd, "API_KEY=kept") {
			t.Fatalf("shell dropped API_KEY: %q", h.execd)
		}
		if command == "__inject-script" && !strings.Contains(stdout, "export API_KEY=") {
			t.Fatalf("script:\n%s", stdout)
		}
	}
	h.execd = nil
	_, stderr, err := h.run("", "run", "-k", "PATH", "--", "cmd")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stderr, "skipping") || !slices.Contains(h.execd, "PATH=secret-PATH") {
		t.Fatalf("run PATH: %q %s", h.execd, stderr)
	}
}

func TestHookFlagPosition(t *testing.T) {
	for _, shell := range []string{"zsh", "bash"} {
		t.Run(shell, func(t *testing.T) {
			bin := "/bin/" + shell
			if _, err := os.Stat(bin); err != nil {
				t.Skip(err)
			}
			h := newHarness(t)
			hook := h.ok("", "hook", shell)
			dir := t.TempDir()
			stub := `#!/bin/sh
printf '%s\0' "$@" >> "$STUB_LOG"
if [ "$1" = __inject-script ]; then
  printf ':\n'
  exit 0
fi
exit 37
`
			if err := os.WriteFile(filepath.Join(dir, "mac-secrets"), []byte(stub), 0o700); err != nil {
				t.Fatal(err)
			}
			script := hook + `
mac-secrets -p myapp -e dev inject -k A || exit 1
mac-secrets --db x eject || exit 2
`
			args := []string{"-f", "-c", script}
			if shell == "bash" {
				args = []string{"--norc", "--noprofile", "-c", script}
			}
			log := filepath.Join(dir, "args")
			cmd := exec.Command(bin, args...)
			cmd.Env = append(os.Environ(), "PATH="+dir+":/usr/bin:/bin", "STUB_LOG="+log)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("shell: %v: %s", err, out)
			}
			if !strings.Contains(string(out), "Nothing injected") {
				t.Fatalf("eject: %s", out)
			}
			data, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00")
			want := []string{"__inject-script", "-p", "myapp", "-e", "dev", "-k", "A"}
			if !slices.Equal(got, want) {
				t.Fatalf("args = %#v, want %#v", got, want)
			}
		})
	}
}

func TestInjectRestoresShellState(t *testing.T) {
	tricky := "a b 'c' $(touch PWNED) `date` \"q\"\nline2\n"
	for _, shell := range []string{"zsh", "bash"} {
		t.Run(shell, func(t *testing.T) {
			bin := "/bin/" + shell
			if _, err := os.Stat(bin); err != nil {
				t.Skip(err)
			}
			h := newHarness(t)
			h.ok("", "add", "EDITOR", "secret-editor")
			h.ok("", "add", "API_KEY", "secret-key")
			h.ok("", "add", "PATH", "/evil/bin")
			h.ok("", "add", "WEIRD", "secret-weird")
			both, _, err := h.run("", "__inject-script", "-k", "EDITOR", "-k", "API_KEY")
			if err != nil {
				t.Fatal(err)
			}
			onlyKey, _, err := h.run("", "__inject-script", "-k", "API_KEY")
			if err != nil {
				t.Fatal(err)
			}
			editor, _, err := h.run("", "__inject-script", "-k", "EDITOR")
			if err != nil {
				t.Fatal(err)
			}
			weird, _, err := h.run("", "__inject-script", "-k", "WEIRD")
			if err != nil {
				t.Fatal(err)
			}
			pathScript, stderr, err := h.run("", "__inject-script", "-k", "PATH", "-k", "API_KEY")
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(stderr, `skipping "PATH"`) || strings.Contains(pathScript, "export PATH=") {
				t.Fatalf("PATH deny: %s\n%s", stderr, pathScript)
			}
			hook := h.ok("", "hook", shell)
			dir := t.TempDir()
			for name, body := range map[string]string{
				"both": both, "onlykey": onlyKey, "editor": editor, "weird": weird, "pathset": pathScript,
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(dir, "tricky"), []byte(tricky), 0o600); err != nil {
				t.Fatal(err)
			}
			stub := `#!/bin/sh
if [ "$1" = __inject-script ]; then
  cat "$SCRIPT_DIR/$2"
  exit 0
fi
exit 37
`
			if err := os.WriteFile(filepath.Join(dir, "mac-secrets"), []byte(stub), 0o700); err != nil {
				t.Fatal(err)
			}
			script := hook + `
export EDITOR=vim
unset API_KEY || true
mac-secrets inject both || exit 1
[ "$EDITOR" = secret-editor ] && [ "$API_KEY" = secret-key ] || exit 2
mac-secrets eject || exit 3
[ "$EDITOR" = vim ] && [ -z "${API_KEY+x}" ] || exit 4
[ -z "${MAC_SECRETS_INJECTED+x}" ] && [ -z "${MAC_SECRETS_SESSION+x}" ] || exit 5
[ -z "${_MAC_SECRETS_HAD_EDITOR+x}" ] && [ -z "${_MAC_SECRETS_PREV_EDITOR+x}" ] || exit 6

export EDITOR=vim
unset API_KEY || true
mac-secrets inject both || exit 7
mac-secrets inject onlykey || exit 8
[ "$EDITOR" = vim ] && [ "$API_KEY" = secret-key ] || exit 9
mac-secrets eject || exit 10
[ "$EDITOR" = vim ] && [ -z "${API_KEY+x}" ] || exit 11

export EDITOR=vim
mac-secrets inject editor || exit 12
mac-secrets inject editor || exit 13
mac-secrets eject || exit 14
[ "$EDITOR" = vim ] || exit 15

tricky=$(printf x; cat "$TRICKY"; printf x)
tricky=${tricky#x}
tricky=${tricky%x}
export WEIRD="$tricky"
mac-secrets inject weird || exit 16
[ "$WEIRD" = secret-weird ] || exit 17
mac-secrets eject || exit 18
printf '%s' "$WEIRD" > "$DIR/got"
printf '%s' "$tricky" > "$DIR/want"
cmp -s "$DIR/got" "$DIR/want" || exit 19
[ ! -e "$DIR/PWNED" ] || exit 20

saved=$PATH
mac-secrets inject pathset || exit 21
[ "$PATH" = "$saved" ] || exit 22
`
			args := []string{"-f", "-c", script}
			if shell == "bash" {
				args = []string{"--norc", "--noprofile", "-c", script}
			}
			cmd := exec.Command(bin, args...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"PATH="+dir+":/usr/bin:/bin",
				"SCRIPT_DIR="+dir,
				"TRICKY="+filepath.Join(dir, "tricky"),
				"DIR="+dir,
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("shell: %v\n%s", err, out)
			}
		})
	}
}
