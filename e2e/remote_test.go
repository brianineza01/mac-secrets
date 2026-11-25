//go:build e2e

package e2e

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// startServe runs `mac-secrets serve` for http://localhost:<port>, which
// browsers treat as a secure context, so passkeys work without a tunnel.
func (h *harness) startServe() (origin string, stop func()) {
	h.t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		h.t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	origin = fmt.Sprintf("http://localhost:%d", port)
	c := exec.Command(binary, "serve", "--public-url", origin, "--listen", fmt.Sprintf("127.0.0.1:%d", port))
	c.Env = h.env()
	stderr, _ := c.StderrPipe()
	c.Stdout = io.Discard
	if err := c.Start(); err != nil {
		h.t.Fatal(err)
	}
	ready := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(stderr)
		once := false
		for sc.Scan() {
			if !once && strings.HasPrefix(sc.Text(), "Serving ") {
				once = true
				close(ready)
			}
		}
	}()
	select {
	case <-ready:
	case <-time.After(20 * time.Second):
		c.Process.Kill()
		h.t.Fatal("serve did not start")
	}
	stop = func() {
		c.Process.Signal(os.Interrupt)
		done := make(chan struct{})
		go func() { c.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			c.Process.Kill()
		}
	}
	h.t.Cleanup(stop)
	return origin, stop
}

// startChrome opens headless Chrome with a virtual platform authenticator
// (resident keys, user verification, PRF) that answers every passkey prompt.
func startChrome(t *testing.T, chrome string) *ws {
	t.Helper()
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	c := exec.CommandContext(ctx, chrome, append(chromeFlags(dir), "--remote-debugging-port=0", "about:blank")...)
	c.Stdout, c.Stderr = io.Discard, io.Discard
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); c.Wait() })
	var port string
	if !waitFor(20*time.Second, func() bool {
		b, err := os.ReadFile(filepath.Join(dir, "DevToolsActivePort"))
		if err != nil {
			return false
		}
		port = strings.SplitN(string(b), "\n", 2)[0]
		return port != ""
	}) {
		t.Fatal("chrome did not open a DevTools port")
	}
	addr := "127.0.0.1:" + port
	var wsURL string
	if !waitFor(10*time.Second, func() bool {
		resp, err := http.Get("http://" + addr + "/json/list")
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		var targets []struct {
			Type string `json:"type"`
			WS   string `json:"webSocketDebuggerUrl"`
		}
		json.NewDecoder(resp.Body).Decode(&targets)
		for _, tg := range targets {
			if tg.Type == "page" {
				wsURL = tg.WS
				return true
			}
		}
		return false
	}) {
		t.Fatal("chrome has no page target")
	}
	conn, err := wsDial(addr, strings.TrimPrefix(wsURL, "ws://"+addr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.conn.Close() })
	for _, step := range []struct {
		method string
		params any
	}{
		{"Page.enable", nil},
		{"Emulation.setDeviceMetricsOverride", map[string]any{"width": 390, "height": 844, "deviceScaleFactor": 2, "mobile": true}},
		{"WebAuthn.enable", map[string]any{"enableUI": false}},
		{"WebAuthn.addVirtualAuthenticator", map[string]any{"options": map[string]any{
			"protocol": "ctap2", "transport": "internal", "hasResidentKey": true, "hasUserVerification": true,
			"isUserVerified": true, "automaticPresenceSimulation": true, "hasPrf": true,
		}}},
	} {
		if _, err := conn.call(step.method, step.params); err != nil {
			t.Fatal(err)
		}
	}
	return conn
}

func (w *ws) text(t *testing.T, want string) string {
	t.Helper()
	var text string
	waitFor(20*time.Second, func() bool {
		text, _ = w.eval(`document.body ? document.body.innerText : ""`)
		return strings.Contains(text, want)
	})
	if !strings.Contains(text, want) {
		t.Fatalf("page lacks %q:\n%s", want, text)
	}
	return text
}

// press clicks the first element matching selector whose text contains label,
// with real mouse events at its center.
func (w *ws) press(t *testing.T, selector, label string) {
	t.Helper()
	js := fmt.Sprintf(`(function(){var e=[].slice.call(document.querySelectorAll(%q)).filter(function(x){return x.textContent.indexOf(%q)>=0 && !x.disabled})[0]; if(!e) return ''; e.scrollIntoView({block:'center'}); var r=e.getBoundingClientRect(); return (r.left+r.width/2)+','+(r.top+r.height/2)})()`, selector, label)
	var at string
	waitFor(10*time.Second, func() bool { at, _ = w.eval(js); return at != "" })
	if at == "" {
		t.Fatalf("no %s with text %q", selector, label)
	}
	var x, y float64
	fmt.Sscanf(at, "%g,%g", &x, &y)
	for _, typ := range []string{"mousePressed", "mouseReleased"} {
		if _, err := w.call("Input.dispatchMouseEvent", map[string]any{"type": typ, "x": x, "y": y, "button": "left", "clickCount": 1}); err != nil {
			t.Fatal(err)
		}
	}
}

func (w *ws) screenshot(t *testing.T, path string) {
	t.Helper()
	res, err := w.call("Page.captureScreenshot", map[string]any{"format": "png"})
	if err != nil {
		t.Fatal(err)
	}
	var shot struct {
		Data string `json:"data"`
	}
	json.Unmarshal(res, &shot)
	b, err := base64.StdEncoding.DecodeString(shot.Data)
	if err != nil || len(b) < 5000 {
		t.Fatalf("screenshot: %d bytes, %v", len(b), err)
	}
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("screenshot %s", path)
}

// L: remote access through mac-secrets serve: a passkey in real Chrome and a
// device client, with no Touch ID sheet for anything that happens remotely.
func TestLRemoteAccess(t *testing.T) {
	chrome := findChrome()
	if chrome == "" {
		t.Skip("Google Chrome is not installed")
	}
	h := newHarness(t)
	dir := artifacts(t)
	h.check("", 0, "", "project", "add", "myapp", "-E", "dev", "-E", "ai", "-E", "prod")
	h.check("sk-dev-0123456789", 0, "", "-p", "myapp/dev", "add", "API_KEY")
	h.check("sk-ai-0123456789", 0, "", "-p", "myapp/ai", "add", "API_KEY")
	h.check("postgres://ai", 0, "", "-p", "myapp/ai", "add", "DATABASE_URL")
	h.check("sk-prod-0123456789", 0, "", "-p", "myapp/prod", "add", "API_KEY")
	h.check("", 1, "change unlock policy of myapp/ai to 4h", "-p", "myapp/ai", "env", "policy", "--unlock", "timed")
	h.check("", 1, "allow remote access to myapp/dev", "-p", "myapp/dev", "env", "remote", "on")
	h.check("", 1, "allow remote access to myapp/ai", "-p", "myapp/ai", "env", "remote", "on")
	if out := h.check("", 0, "", "-p", "myapp/prod", "env", "remote"); strings.TrimSpace(out) != "off" {
		t.Fatalf("prod remote = %q", out)
	}

	origin, _ := h.startServe()
	link := strings.TrimSpace(h.check("", 1, `add a passkey named "chrome" for remote access`, "passkey", "add", "--name", "chrome"))
	if !strings.HasPrefix(link, origin+"/r/enroll#") {
		t.Fatalf("link = %q", link)
	}
	w := startChrome(t, chrome)
	remotePrompts := h.count()

	h.step("enroll_passkey_and_reveal", func(t *testing.T) {
		if _, err := w.call("Page.navigate", map[string]any{"url": link}); err != nil {
			t.Fatal(err)
		}
		w.text(t, "Add a passkey")
		w.screenshot(t, filepath.Join(dir, "remote-1-enroll.png"))
		w.press(t, "button", "Create passkey")
		text := w.text(t, "Signed in with chrome")
		if strings.Contains(text, "myapp/prod") {
			t.Errorf("prod is listed though remote access is off:\n%s", text)
		}
		if href, _ := w.eval("location.href"); strings.Contains(href, "#") {
			t.Errorf("enroll token left in the address bar: %s", href)
		}
		w.press(t, "[data-slot=listbox-item]", "myapp/dev")
		w.text(t, "Passkey on every read")
		w.press(t, "button", "Reveal")
		w.text(t, "sk-dev-0123456789")
		h.reveals++
		w.screenshot(t, filepath.Join(dir, "remote-2-reveal.png"))
		w.press(t, "button[aria-label='Hide now']", "")
		if !waitFor(10*time.Second, func() bool {
			n, _ := w.eval(`document.querySelectorAll('[data-slot=dialog-content]').length`)
			return n == "0"
		}) {
			t.Fatal("reveal dialog did not close")
		}
		out := h.check("", 0, "", "passkey", "ls")
		if !strings.Contains(out, "chrome") || !strings.Contains(out, "localhost") || !strings.Contains(out, "active") {
			t.Errorf("passkey ls:\n%s", out)
		}
	})

	cfg := filepath.Join(h.dir, "device", "remote.json")
	device := func(args ...string) result {
		c := h.command("", args...)
		c.Env = append(c.Env, "MAC_SECRETS_REMOTE_CONFIG="+cfg)
		return h.runCmd(c)
	}
	h.step("device_enroll_and_locked_read", func(t *testing.T) {
		out := strings.TrimSpace(h.check("", 1, `let device "vps" read myapp/ai`, "device", "add", "--name", "vps", "--env", "myapp/ai"))
		args := strings.Fields(out)
		if len(args) != 5 || args[3] != origin {
			t.Fatalf("device add printed %q", out)
		}
		remotePrompts = h.count()
		if r := device(args[1:]...); r.err != nil {
			t.Fatalf("enroll: %v %s", r.err, r.stderr)
		}
		if fi, err := os.Stat(cfg); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("device config: %v %v", fi, err)
		}
		r := device("remote", "show", "API_KEY")
		if r.err == nil || !strings.Contains(r.stderr, "is locked") {
			t.Fatalf("locked read: %v %q %q", r.err, r.out, r.stderr)
		}
		if r := device("remote", "-p", "myapp/dev", "show", "API_KEY"); r.err == nil || !strings.Contains(r.stderr, "may not read") {
			t.Fatalf("out of scope: %v %q", r.err, r.stderr)
		}
	})

	h.step("passkey_unlock_lets_the_device_read", func(t *testing.T) {
		w.press(t, "[data-slot=listbox-item]", "myapp/ai")
		w.text(t, "Unlocks for 4h")
		w.press(t, "button", "Unlock")
		w.text(t, "left")
		w.screenshot(t, filepath.Join(dir, "remote-3-unlocked.png"))
		r := device("remote", "show", "DATABASE_URL")
		if r.err != nil || r.out != "postgres://ai" {
			t.Fatalf("device read: %v %q %q", r.err, r.out, r.stderr)
		}
		h.reveals++
		r = device("remote", "run", "--", "/bin/sh", "-c", `printf %s "$API_KEY"`)
		if r.err != nil || r.out != "sk-ai-0123456789" {
			t.Fatalf("device run: %v %q %q", r.err, r.out, r.stderr)
		}
		h.reveals += 2
		r = device("remote", "status")
		if r.err != nil || !strings.Contains(r.out, "readable until") {
			t.Fatalf("status: %v %q %q", r.err, r.out, r.stderr)
		}
	})

	h.step("nothing_remote_opened_a_sheet", func(t *testing.T) {
		if got := h.count(); got != remotePrompts {
			t.Errorf("remote actions opened %d Touch ID sheets: %+v", got-remotePrompts, h.entries()[remotePrompts:])
		}
	})

	h.step("revocation", func(t *testing.T) {
		h.check("", 0, "", "device", "rm", "1")
		if r := device("remote", "show", "DATABASE_URL"); r.err == nil {
			t.Fatal("revoked device still reads")
		}
		h.check("", 0, "", "passkey", "rm", "1")
		// The next request finds the session gone and returns to sign-in.
		w.press(t, "[data-slot=listbox-item]", "myapp/dev")
		w.text(t, "Sign in with a passkey")
	})
	h.step("audit_reveals", h.auditRevealsStep)
}
