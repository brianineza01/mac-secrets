package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/brianineza/mac-secrets/internal/vaultsync"
)

// twoMacs returns harnesses with their own database and Keychain that share
// one bucket.
func twoMacs(t *testing.T) (*harness, *harness) {
	bucket := vaultsync.NewMemory()
	a, b := newHarness(t), newHarness(t)
	a.bucket, b.bucket = bucket, bucket
	a.agent, b.agent = &fakeAgent{}, &fakeAgent{}
	a.deviceName, b.deviceName = "MacBook Pro", "Mac Studio"
	return a, b
}

func TestSyncCommands(t *testing.T) {
	a, b := twoMacs(t)
	a.ok("", "project", "add", "app", "-E", "dev")
	a.ok("", "-p", "app/dev", "add", "API_KEY", "sk-live-123456")

	_, _, err := a.run("secret\n", "sync", "setup")
	if err == nil || !strings.Contains(err.Error(), "--account") {
		t.Fatalf("setup without settings: %v", err)
	}
	code := strings.TrimSpace(a.ok("secret\n", "sync", "setup", "--account", "acct", "--bucket", "vault", "--access-key-id", "id"))
	if !strings.HasPrefix(code, "mssync1-") {
		t.Fatalf("setup printed %q", code)
	}
	if len(a.agent.installed) != 1 {
		t.Fatal("setup did not install the agent")
	}
	for _, spec := range a.agent.installed {
		if strings.Join(spec.Args[:3], " ") != "sync agent run" || spec.Args[4] != a.db {
			t.Fatalf("agent args = %v", spec.Args)
		}
	}
	a.fail("already set up", "sync", "setup", "--account", "acct", "--bucket", "vault", "--access-key-id", "id")

	key := strings.TrimSpace(a.ok("", "key", "export"))
	if !strings.HasPrefix(key, "msk1-") || a.auth.Reasons[len(a.auth.Reasons)-1] != "export the master key of this vault" {
		t.Fatalf("export = %q, reasons %q", key, a.auth.Reasons)
	}

	// b joins without the key first, then imports it.
	_, stderr, err := b.run(code+"\n\n", "sync", "join")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr, "key import") {
		t.Fatalf("join stderr = %q", stderr)
	}
	b.fail("key import", "-p", "app/dev", "show", "API_KEY")
	b.ok(key+"\n", "key", "import")
	if got := b.ok("", "-p", "app/dev", "show", "API_KEY"); got != "sk-live-123456" {
		t.Fatalf("b show = %q", got)
	}

	// Writes push after the command; reads pull before it.
	b.ok("", "-p", "app/dev", "add", "FROM_B", "value-from-b")
	if got := a.ok("", "-p", "app/dev", "show", "FROM_B"); got != "value-from-b" {
		t.Fatalf("a show FROM_B = %q", got)
	}
	if got := a.ok("", "-p", "app/dev", "ls"); got != "API_KEY\nFROM_B\n" {
		t.Fatalf("a ls = %q", got)
	}

	// Concurrent edits: b's later change wins, a's value is kept.
	a.bucket.Offline = true
	a.ok("", "-p", "app/dev", "update", "FROM_B", "edit-on-a") // works offline; upload waits
	a.bucket.Offline = false
	time.Sleep(3 * time.Millisecond) // versions have millisecond resolution
	b.ok("", "-p", "app/dev", "update", "FROM_B", "edit-on-b")
	if !strings.Contains(a.ok("", "sync", "status"), "Waiting     1 change to upload") {
		t.Fatalf("offline edit not waiting:\n%s", a.ok("", "sync", "status"))
	}
	a.ok("", "sync", "now")
	if got := a.ok("", "-p", "app/dev", "show", "FROM_B"); got != "edit-on-b" {
		t.Fatalf("after conflict a = %q", got)
	}
	var conflicts []struct {
		ID         int64  `json:"id"`
		Secret     string `json:"secret"`
		DeviceName string `json:"device_name"`
	}
	if err := json.Unmarshal([]byte(a.ok("", "sync", "conflicts", "--json")), &conflicts); err != nil {
		t.Fatal(err)
	}
	if len(conflicts) != 1 || conflicts[0].Secret != "FROM_B" || conflicts[0].DeviceName != "MacBook Pro" {
		t.Fatalf("conflicts = %+v", conflicts)
	}
	a.fail("--keep", "sync", "resolve", "1")
	a.ok("", "sync", "resolve", "1", "--keep", "other")
	if got := b.ok("", "-p", "app/dev", "show", "FROM_B"); got != "edit-on-a" {
		t.Fatalf("restored value on b = %q", got)
	}

	status := a.ok("", "sync", "status")
	for _, want := range []string{"bucket vault (https://acct.r2.cloudflarestorage.com)", "MacBook Pro", "Mac Studio", "Conflicts   0", "running"} {
		if !strings.Contains(status, want) {
			t.Fatalf("status missing %q:\n%s", want, status)
		}
	}
	hist := a.ok("", "-p", "app/dev", "history", "-v", "FROM_B")
	if !strings.Contains(hist, "from      Mac Studio") {
		t.Fatalf("history -v lacks the device:\n%s", hist)
	}

	if got := strings.TrimSpace(a.ok("", "sync", "code")); got != code {
		t.Fatal("sync code differs from setup")
	}
	a.ok("", "sync", "leave")
	if len(a.agent.installed) != 0 {
		t.Fatal("leave kept the agent")
	}
	if !strings.Contains(a.ok("", "sync", "status"), "off") {
		t.Fatal("status after leave")
	}
	// The local vault is untouched.
	if got := a.ok("", "-p", "app/dev", "show", "API_KEY"); got != "sk-live-123456" {
		t.Fatalf("after leave = %q", got)
	}
}

func TestJoinNeedsKeyForLocalSecrets(t *testing.T) {
	a, b := twoMacs(t)
	code := strings.TrimSpace(a.ok("secret\n", "sync", "setup", "--account", "acct", "--bucket", "v", "--access-key-id", "id", "--no-agent"))
	b.ok("", "add", "MINE", "mine-value-1")
	_, _, err := b.run(code+"\n\n", "sync", "join")
	if err == nil || !strings.Contains(err.Error(), "key export") {
		t.Fatalf("join = %v", err)
	}
	if _, _, err := b.run(code+"\nbogus\n", "sync", "join"); err == nil || !strings.Contains(err.Error(), "not a msk1 code") {
		t.Fatalf("join with a bad key = %v", err)
	}
	key := strings.TrimSpace(a.ok("", "add", "X", "x-value-123") + a.ok("", "key", "export"))
	b.ok(code+"\n"+key+"\n", "sync", "join", "--no-agent")
	if got := a.ok("", "show", "MINE"); got != "mine-value-1" {
		t.Fatalf("a show MINE = %q", got)
	}
}
