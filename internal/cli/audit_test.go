package cli

import (
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/store"
)

func (h *harness) events(args ...string) []store.Event {
	h.t.Helper()
	var evs []store.Event
	out := h.ok("", append([]string{"history", "--json", "--all", "-n", "0"}, args...)...)
	if err := json.Unmarshal([]byte(out), &evs); err != nil {
		h.t.Fatalf("history --json: %v\n%s", err, out)
	}
	return evs
}

func lastOf(t *testing.T, evs []store.Event, action string) store.Event {
	t.Helper()
	for i := len(evs) - 1; i >= 0; i-- {
		if evs[i].Action == action {
			return evs[i]
		}
	}
	t.Fatalf("no %s in %+v", action, evs)
	return store.Event{}
}

func TestRunRecordsCommandAndWhere(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "DB_URL", "postgres://app:value-in-vault@db/app")
	h.ok("", "-e", "default", "run", "-k", "DB_URL", "--", "psql", "postgres://admin:typed-pw@db/app", "--password=hunter2", "-c", "select 1")
	ev := lastOf(t, h.events(), store.ActionSecretReveal)
	inv := ev.Invocation
	if inv == nil {
		t.Fatal("reveal has no context")
	}
	u, _ := user.Current()
	wd, _ := os.Getwd()
	wantArgv := []string{"psql", "postgres://admin:***@db/app", "--password=***", "-c", "select 1"}
	if ev.Auth != "prompt" || ev.Detail != "run" || inv.Channel != "cli" || inv.Command != "run" ||
		inv.ExecPath != "/bin/psql" || strings.Join(inv.ExecArgv, "|") != strings.Join(wantArgv, "|") ||
		inv.Flags != "--env=default --key=DB_URL" || inv.Output != "environment of the command" ||
		inv.User != u.Username || inv.UID != u.Uid || inv.Cwd != wd || inv.PID != os.Getpid() {
		t.Fatalf("event %+v\ncontext %+v", ev, inv)
	}
	if runtime.GOOS == "darwin" && (len(inv.Parents) == 0 || inv.Parents[0].PID != os.Getppid()) {
		t.Fatalf("parents %+v", inv.Parents)
	}
	raw, _ := json.Marshal(h.events())
	for _, leaked := range []string{"typed-pw", "hunter2", "value-in-vault"} {
		if strings.Contains(string(raw), leaked) {
			t.Fatalf("history contains %q: %s", leaked, raw)
		}
	}
}

func TestValuesPassedAsArgumentsAreNotRecorded(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "TOKEN", "positional-secret-value")
	h.ok("", "update", "TOKEN", "second-positional-value")
	evs := h.events()
	add := lastOf(t, evs, store.ActionSecretAdd)
	if add.Invocation == nil || add.Invocation.Command != "add" || add.Auth != "" {
		t.Fatalf("add %+v %+v", add, add.Invocation)
	}
	if up := lastOf(t, evs, store.ActionSecretUpdate); up.Auth != "prompt" || up.Invocation.Command != "update" {
		t.Fatalf("update %+v", up)
	}
	raw, _ := json.Marshal(evs)
	if strings.Contains(string(raw), "positional") {
		t.Fatalf("a value passed as an argument was recorded: %s", raw)
	}
}

func TestExportRecordsOutputFile(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "A", "one")
	path := filepath.Join(t.TempDir(), ".env")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h.stdoutFile = f
	h.ok("", "export", "--format", "dotenv")
	h.stdoutFile = nil
	inv := lastOf(t, h.events(), store.ActionSecretReveal).Invocation
	want := "stdout"
	if runtime.GOOS == "darwin" {
		real, _ := filepath.EvalSymlinks(path)
		want = "stdout: file " + real
	}
	if inv.Command != "export" || inv.Output != want || inv.Flags != "--format=dotenv" {
		t.Fatalf("%+v, want output %q", inv, want)
	}
}

func TestCopyShellInjectAndImportContext(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "A", "one")
	h.ok("", "cp", "A", "--clear-after", "10s")
	if inv := lastOf(t, h.events(), store.ActionSecretReveal).Invocation; inv.Output != "clipboard (cleared after 10s)" || inv.Flags != "--clear-after=10s" {
		t.Fatalf("cp %+v", inv)
	}
	h.env["SHELL"] = "/bin/zsh"
	h.ok("", "shell")
	if inv := lastOf(t, h.events(), store.ActionSecretReveal).Invocation; inv.Command != "shell" || inv.ExecPath != "/bin/zsh" || strings.Join(inv.ExecArgv, " ") != "zsh -i" {
		t.Fatalf("shell %+v", inv)
	}
	h.ok("", "__inject-script")
	if inv := lastOf(t, h.events(), store.ActionSecretReveal).Invocation; inv.Command != "inject" {
		t.Fatalf("inject %+v", inv)
	}
	src := filepath.Join(t.TempDir(), "in.env")
	os.WriteFile(src, []byte("B=two\n"), 0o600)
	h.ok("", "import", src)
	if inv := lastOf(t, h.events(), store.ActionSecretAdd).Invocation; inv.Command != "import" || inv.Input != src {
		t.Fatalf("import %+v", inv)
	}
	h.ok("B=three\n", "import", "--overwrite")
	if ev := lastOf(t, h.events(), store.ActionSecretUpdate); ev.Invocation.Input != "stdin" || ev.Auth != "prompt" {
		t.Fatalf("import stdin %+v %+v", ev, ev.Invocation)
	}
}

func TestRefusedPromptShowsInHistory(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "A", "one")
	h.auth.Err = auth.ErrCanceled
	h.fail("canceled", "show", "A")
	h.auth.Err = nil
	evs := h.events("--action", "denied")
	if len(evs) != 1 || evs[0].Auth != "denied" || evs[0].Invocation.Command != "show" ||
		evs[0].Detail != `reveal secret "A" from default/default: authentication canceled` {
		t.Fatalf("%+v", evs)
	}
	out := h.ok("", "history")
	u, _ := user.Current()
	for _, want := range []string{"WHO", "VIA", "auth.denied", u.Username, "cli show", "cli add"} {
		if !strings.Contains(out, want) {
			t.Fatalf("history missing %q:\n%s", want, out)
		}
	}
}

func TestHistoryVerbose(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "A", "one")
	h.ok("", "add", "B", "two")
	h.ok("", "run", "--", "myapp", "API_TOKEN=typed")
	out := h.ok("", "history", "-v", "--action", "reveal")
	for _, want := range []string{"secret.reveal  default/default/A  (run)", "auth      prompt", "who       ", "via       cli run",
		"exec      /bin/myapp  argv: myapp API_TOKEN=***", "output    environment of the command", "cwd       ", "process   ",
		"context   same invocation as above"} {
		if !strings.Contains(out, want) {
			t.Fatalf("verbose history missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "typed") {
		t.Fatalf("redaction failed:\n%s", out)
	}
	if _, _, err := h.run("", "history", "-v", "--json"); err == nil {
		t.Fatal("--verbose and --json together should fail")
	}
}

// Every string flag must be classified: its value is either safe to record
// (auditedFlags) or deliberately hidden (redactedFlags).
func TestEveryStringFlagIsClassified(t *testing.T) {
	var walk func(*cobra.Command)
	walk = func(c *cobra.Command) {
		c.LocalFlags().VisitAll(func(f *pflag.Flag) {
			if plainFlagType(f.Value.Type()) {
				return
			}
			if !auditedFlags[f.Name] && !redactedFlags[f.Name] {
				t.Errorf("flag --%s of %q (%s) is in neither auditedFlags nor redactedFlags", f.Name, c.CommandPath(), f.Value.Type())
			}
		})
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(NewRootCmd(&App{}))
}
