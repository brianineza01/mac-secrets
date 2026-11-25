//go:build e2e

package e2e

import (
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
	"regexp"
	"strings"
	"testing"
	"time"
)

// startShareServe runs `mac-secrets serve` on a free loopback port with
// notifications off; its localhost origin stands in for a tunnel.
func (h *harness) startShareServe() string {
	h.t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		h.t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	// localhost, not 127.0.0.1: the passkey feature on the same listener needs a domain.
	origin := fmt.Sprintf("http://localhost:%d", l.Addr().(*net.TCPAddr).Port)
	ctx, cancel := context.WithCancel(context.Background())
	c := exec.CommandContext(ctx, binary, "serve", "--public-url", origin, "--listen", addr, "--client-ip-header", "")
	c.Env = h.env("MAC_SECRETS_SHARE_NOTIFY=off")
	c.Stdout, c.Stderr = io.Discard, io.Discard
	if err := c.Start(); err != nil {
		cancel()
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { cancel(); c.Wait() })
	if !waitFor(15*time.Second, func() bool {
		resp, err := http.Get(origin + "/healthz")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == 200
	}) {
		h.t.Fatal("serve did not answer /healthz")
	}
	return origin
}

// page is a headless Chrome tab driven over the DevTools protocol.
type page struct {
	t    *testing.T
	conn *ws
}

func openPage(t *testing.T, chrome, url string) *page {
	t.Helper()
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	c := exec.CommandContext(ctx, chrome, append(chromeFlags(dir), "--remote-debugging-port=0", "about:blank")...)
	c.Stdout, c.Stderr = io.Discard, io.Discard
	if err := c.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); c.Wait() })
	var port string
	if !waitFor(20*time.Second, func() bool {
		b, err := os.ReadFile(filepath.Join(dir, "DevToolsActivePort"))
		port = strings.SplitN(string(b), "\n", 2)[0]
		return err == nil && port != ""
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
		var targets []struct{ Type, WebSocketDebuggerUrl string }
		json.NewDecoder(resp.Body).Decode(&targets)
		for _, tg := range targets {
			if tg.Type == "page" {
				wsURL = tg.WebSocketDebuggerUrl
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
	p := &page{t, conn}
	p.call("Page.enable", nil)
	p.call("Emulation.setDeviceMetricsOverride", map[string]any{"width": 900, "height": 1000, "deviceScaleFactor": 1, "mobile": false})
	p.call("Page.navigate", map[string]any{"url": url})
	return p
}

func (p *page) call(method string, params any) {
	p.t.Helper()
	if _, err := p.conn.call(method, params); err != nil {
		p.t.Fatal(err)
	}
}

func (p *page) eval(js string) string {
	p.t.Helper()
	out, err := p.conn.eval(js)
	if err != nil {
		p.t.Fatal(err)
	}
	return out
}

func (p *page) waitText(want string, timeout time.Duration) string {
	p.t.Helper()
	var text string
	if !waitFor(timeout, func() bool {
		text, _ = p.conn.eval(`document.body ? document.body.innerText : ""`)
		return strings.Contains(text, want)
	}) {
		p.t.Fatalf("page never showed %q:\n%s", want, text)
	}
	return text
}

// fill sets a React-managed input the way typing does.
func (p *page) fill(selector, value string) {
	p.t.Helper()
	js := fmt.Sprintf(`(function(){var el=document.querySelector(%q); if(!el) return 'missing';
		Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(el,%q);
		el.dispatchEvent(new Event('input',{bubbles:true})); return 'ok'})()`, selector, value)
	if got := p.eval(js); got != "ok" {
		p.t.Fatalf("fill %s: %s", selector, got)
	}
}

func (p *page) clickText(text string) {
	p.t.Helper()
	js := fmt.Sprintf(`(function(){var b=[].slice.call(document.querySelectorAll('button')).filter(function(x){return x.textContent.trim()===%q})[0]; if(!b) return 'missing'; b.click(); return 'ok'})()`, text)
	if got := p.eval(js); got != "ok" {
		p.t.Fatalf("click %q: %s", text, got)
	}
}

func (p *page) screenshot(path string) {
	p.t.Helper()
	res, err := p.conn.call("Page.captureScreenshot", map[string]any{"format": "png"})
	if err != nil {
		p.t.Fatal(err)
	}
	var shot struct{ Data string }
	json.Unmarshal(res, &shot)
	b, err := base64.StdEncoding.DecodeString(shot.Data)
	if err != nil || len(b) < 5000 {
		p.t.Fatalf("screenshot: %d bytes, %v", len(b), err)
	}
	if err := os.WriteFile(path, b, 0600); err != nil {
		p.t.Fatal(err)
	}
}

var shareLink = regexp.MustCompile(`Link: +(\S+)\nPassword: +(\S+)`)

// M: share links end to end. serve answers the recipient's real Chrome tab,
// the owner approves in the CLI with (fake) Touch ID, and the page decrypts.
func TestMShareLinks(t *testing.T) {
	chrome := findChrome()
	if chrome == "" {
		t.Skip("Google Chrome is not installed")
	}
	h := newHarness(t)
	dir := artifacts(t)
	const value = "sk-share-e2e-0123456789"
	h.check("", 0, "", "env", "add", "timed")
	h.check("", 1, "change unlock policy of default/timed to 1h", "-e", "timed", "env", "policy", "--unlock", "1h")
	h.check(value, 0, "", "-e", "timed", "add", "SHARED_TOKEN")
	h.check("", 1, "unlock default/timed for 1h (reads only)", "-e", "timed", "unlock")
	h.check("", 0, "", "-e", "timed", "show", "SHARED_TOKEN")
	h.reveals++
	origin := h.startShareServe()

	// Creating a link never prompts; serve's origin is the default.
	out := h.check("", 0, "", "-e", "timed", "share", "create", "SHARED_TOKEN", "--label", "e2e")
	m := shareLink.FindStringSubmatch(out)
	if m == nil || !strings.HasPrefix(m[1], origin+"/s/") {
		t.Fatalf("share create output:\n%s", out)
	}
	link, password := m[1], m[2]

	p := openPage(t, chrome, link)
	p.waitText("Someone shared secrets with you", 20*time.Second)
	p.fill(`input[name="name"], [data-slot="field"] input:not([type="password"])`, "E2E Recipient")
	p.fill(`input[type="password"]`, strings.ToLower(password))
	p.clickText("Request access")
	p.waitText("Waiting for approval", 20*time.Second)
	code := p.eval(`document.querySelector('.share-code-big').textContent`)
	if !regexp.MustCompile(`^\d{3} \d{3}$`).MatchString(code) {
		t.Fatalf("code %q", code)
	}
	p.screenshot(filepath.Join(dir, "share-1-waiting.png"))

	ls := h.check("", 0, "", "share", "ls")
	if !strings.Contains(ls, code) || !strings.Contains(ls, "E2E Recipient") {
		t.Fatalf("share ls lacks the request:\n%s", ls)
	}
	reqID := regexp.MustCompile(`(?m)^(\S{8})\s+E2E Recipient`).FindStringSubmatch(ls)
	if reqID == nil {
		t.Fatalf("no request id in:\n%s", ls)
	}
	// The environment is unlocked, yet sharing still asks for Touch ID.
	h.check("", 1, fmt.Sprintf(`share secret "SHARED_TOKEN" from default/timed with "E2E Recipient" (code %s)`, code), "share", "approve", reqID[1])
	h.reveals++

	text := p.waitText("Your secret", 40*time.Second)
	if strings.Contains(text, value) {
		t.Fatal("the value is shown before the recipient asks for it")
	}
	if !strings.Contains(text, "SHARED_TOKEN") {
		t.Fatalf("delivered page:\n%s", text)
	}
	p.clickText("Show")
	p.waitText(value, 5*time.Second)
	if frag := p.eval(`location.hash`); frag != "" {
		t.Errorf("link secret still in the address bar: %q", frag)
	}
	p.screenshot(filepath.Join(dir, "share-2-delivered.png"))

	if n := h.sql(`SELECT COUNT(*) FROM share_requests WHERE envelope IS NOT NULL`); n != "0" {
		t.Errorf("%s envelopes left in the database", n)
	}
	if got := h.check("", 0, "", "share", "ls", "--all"); !strings.Contains(got, "used") {
		t.Errorf("share ls --all:\n%s", got)
	}
	hist := h.check("", 0, "", "history", "--all", "-n", "0", "--action", "share.create,share.request,share.approve,share.deliver")
	for _, want := range []string{"share.create", "share.request", "share.approve", "share.deliver"} {
		if !strings.Contains(hist, want) {
			t.Errorf("history lacks %s:\n%s", want, hist)
		}
	}
	h.auditReveals()

	// A used link refuses the next visitor without bothering the owner.
	before := h.count()
	q := openPage(t, chrome, link)
	q.waitText("Someone shared secrets with you", 20*time.Second)
	q.fill(`[data-slot="field"] input:not([type="password"])`, "Second")
	q.fill(`input[type="password"]`, password)
	q.clickText("Request access")
	q.waitText("not valid", 20*time.Second)
	if h.count() != before {
		t.Error("a request on a used link prompted")
	}

	// A whole-environment share approved from the admin UI's Shares view.
	h.check("other-value-abcdef", 0, "", "-e", "timed", "add", "SECOND_TOKEN")
	out = h.check("", 0, "", "-e", "timed", "share", "create", "--all", "--label", "ui approval")
	m = shareLink.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("share create --all output:\n%s", out)
	}
	r := openPage(t, chrome, m[1])
	r.waitText("Someone shared secrets with you", 20*time.Second)
	r.fill(`[data-slot="field"] input:not([type="password"])`, "UI Recipient")
	r.fill(`input[type="password"]`, m[2])
	r.clickText("Request access")
	r.waitText("Waiting for approval", 20*time.Second)
	code = r.eval(`document.querySelector('.share-code-big').textContent`)

	srv := h.startUI("10m", "-e", "timed")
	admin := openPage(t, chrome, srv.login)
	admin.waitText("Secrets", 20*time.Second)
	nav := `(function(){var b=[].slice.call(document.querySelectorAll('nav[aria-label="Workspace"] button')).filter(function(x){return x.textContent.trim().indexOf('Shares')===0})[0]; if(!b) return 'missing'; b.click(); return b.textContent})()`
	if got := admin.eval(nav); !strings.Contains(got, "1") {
		t.Errorf("Shares nav item lacks the pending badge: %q", got)
	}
	admin.waitText(code, 20*time.Second)
	admin.waitText("UI Recipient", 5*time.Second)
	admin.screenshot(filepath.Join(dir, "share-3-admin-pending.png"))
	before = h.count()
	admin.clickText("Approve")
	text = r.waitText("Your 2 secrets", 40*time.Second)
	if !strings.Contains(text, "SECOND_TOKEN") || !strings.Contains(text, "SHARED_TOKEN") {
		t.Fatalf("whole-environment delivery:\n%s", text)
	}
	entries := h.entries()
	h.expectPrompts([]string{"ui approve"}, before, entries, 1, fmt.Sprintf(`share 2 secrets from default/timed with "UI Recipient" (code %s)`, code))
	h.reveals += 2
	admin.waitText("No requests waiting", 20*time.Second)
	admin.screenshot(filepath.Join(dir, "share-4-admin-after.png"))
	h.auditReveals()

	// Creating a link from a secret's menu in the admin UI never prompts.
	before = h.count()
	admin.eval(`[].slice.call(document.querySelectorAll('nav[aria-label="Workspace"] button')).filter(function(x){return x.textContent.trim()==='Secrets'})[0].click()`)
	admin.waitText("SECOND_TOKEN", 20*time.Second)
	admin.eval(`document.querySelector('[aria-label="More actions for SECOND_TOKEN"]').click()`)
	if !waitFor(5*time.Second, func() bool {
		got, _ := admin.conn.eval(`(function(){var i=[].slice.call(document.querySelectorAll('[role="menuitem"]')).filter(function(x){return x.textContent.trim()==='Share…'})[0]; if(!i) return 'missing'; i.click(); return 'ok'})()`)
		return got == "ok"
	}) {
		t.Fatal("no Share… menu item")
	}
	admin.waitText("Share SECOND_TOKEN", 10*time.Second)
	admin.fill(`[role="dialog"] input[name="label"], [role="dialog"] [data-slot="field"] input`, "from the UI")
	admin.clickText("Create link")
	admin.waitText("Link ready", 10*time.Second)
	link = admin.eval(`document.querySelector('[role="dialog"] input[readonly]').value`)
	if !strings.HasPrefix(link, origin+"/s/") || !strings.Contains(link, "#") {
		t.Errorf("link in the dialog: %q", link)
	}
	admin.screenshot(filepath.Join(dir, "share-5-admin-created.png"))
	if h.count() != before {
		t.Error("creating a link in the UI prompted")
	}
}
