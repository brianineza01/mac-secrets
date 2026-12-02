//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	be "encoding/binary"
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

const chromeApp = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

func findChrome() string {
	if _, err := os.Stat(chromeApp); err == nil {
		return chromeApp
	}
	for _, name := range []string{"google-chrome", "chromium"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return ""
}

// chromeFlags keep headless Chrome from showing anything: no window, no
// first-run UI and, importantly, a mock Keychain so it never asks for
// "Chrome Safe Storage" access.
func chromeFlags(userData string) []string {
	return []string{"--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
		"--use-mock-keychain", "--password-store=basic", "--disable-extensions", "--disable-sync",
		"--user-data-dir=" + userData, "--window-size=1400,900"}
}

// shoot loads url in headless Chrome, writes a PNG with --screenshot and returns the rendered DOM text.
func shoot(t *testing.T, chrome, url, png string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	args := append(chromeFlags(t.TempDir()), "--virtual-time-budget=8000", "--screenshot="+png, "--dump-dom", url)
	var out, stderr bytes.Buffer
	c := exec.CommandContext(ctx, chrome, args...)
	c.Stdout, c.Stderr = &out, &stderr
	if err := c.Run(); err != nil {
		t.Fatalf("chrome: %v\n%s", err, stderr.String())
	}
	fi, err := os.Stat(png)
	if err != nil || fi.Size() < 5000 {
		t.Fatalf("screenshot %s missing or empty: %v", png, err)
	}
	return out.String()
}

// Minimal WebSocket client for the Chrome DevTools protocol (text frames only).
type ws struct {
	conn net.Conn
	r    *bufio.Reader
	next int
}

func wsDial(addr, path string) (*ws, error) {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	key := make([]byte, 16)
	rand.Read(key)
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", path, addr, base64.StdEncoding.EncodeToString(key))
	w := &ws{conn: conn, r: bufio.NewReader(conn)}
	status, err := w.r.ReadString('\n')
	if err != nil || !strings.Contains(status, "101") {
		conn.Close()
		return nil, fmt.Errorf("websocket handshake: %q %v", status, err)
	}
	for {
		line, err := w.r.ReadString('\n')
		if err != nil {
			conn.Close()
			return nil, err
		}
		if line == "\r\n" {
			return w, nil
		}
	}
}

func (w *ws) send(payload []byte) error {
	var hdr []byte
	hdr = append(hdr, 0x81)
	switch n := len(payload); {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n < 1<<16:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, 0x80|127)
		hdr = be.BigEndian.AppendUint64(hdr, uint64(n))
	}
	mask := make([]byte, 4)
	rand.Read(mask)
	hdr = append(hdr, mask...)
	body := make([]byte, len(payload))
	for i := range payload {
		body[i] = payload[i] ^ mask[i%4]
	}
	_, err := w.conn.Write(append(hdr, body...))
	return err
}

func (w *ws) recv() ([]byte, error) {
	var msg []byte
	for {
		b0, err := w.r.ReadByte()
		if err != nil {
			return nil, err
		}
		b1, err := w.r.ReadByte()
		if err != nil {
			return nil, err
		}
		n := uint64(b1 & 0x7f)
		switch n {
		case 126:
			var v [2]byte
			if _, err := io.ReadFull(w.r, v[:]); err != nil {
				return nil, err
			}
			n = uint64(be.BigEndian.Uint16(v[:]))
		case 127:
			var v [8]byte
			if _, err := io.ReadFull(w.r, v[:]); err != nil {
				return nil, err
			}
			n = be.BigEndian.Uint64(v[:])
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(w.r, payload); err != nil {
			return nil, err
		}
		switch b0 & 0x0f {
		case 0x8:
			return nil, io.EOF
		case 0x1, 0x0, 0x2:
			msg = append(msg, payload...)
			if b0&0x80 != 0 {
				return msg, nil
			}
		}
	}
}

func (w *ws) call(method string, params any) (json.RawMessage, error) {
	w.next++
	id := w.next
	b, _ := json.Marshal(map[string]any{"id": id, "method": method, "params": params})
	if err := w.send(b); err != nil {
		return nil, err
	}
	w.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	for {
		raw, err := w.recv()
		if err != nil {
			return nil, err
		}
		var resp struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(raw, &resp) != nil || resp.ID != id {
			continue // an event
		}
		if resp.Error != nil {
			return nil, fmt.Errorf("%s: %s", method, resp.Error.Message)
		}
		return resp.Result, nil
	}
}

func (w *ws) eval(js string) (string, error) {
	res, err := w.call("Runtime.evaluate", map[string]any{"expression": js, "returnByValue": true})
	if err != nil {
		return "", err
	}
	var r struct {
		Result struct {
			Value any `json:"value"`
		} `json:"result"`
	}
	if err := json.Unmarshal(res, &r); err != nil {
		return "", err
	}
	return fmt.Sprint(r.Result.Value), nil
}

type chromeSession struct {
	t    *testing.T
	conn *ws
	stop func()
}

func startChrome(t *testing.T, chrome string) *ws {
	t.Helper()
	s := startChromeSession(t, chrome)
	t.Cleanup(s.stop)
	return s.conn
}

func openChrome(t *testing.T, chrome, url string) *chromeSession {
	t.Helper()
	s := startChromeSession(t, chrome)
	if _, err := s.conn.call("Page.navigate", map[string]any{"url": url}); err != nil {
		s.stop()
		t.Fatal(err)
	}
	return s
}

func startChromeSession(t *testing.T, chrome string) *chromeSession {
	t.Helper()
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	c := exec.CommandContext(ctx, chrome, append(chromeFlags(dir), "--remote-debugging-port=0", "about:blank")...)
	c.Stdout, c.Stderr = io.Discard, io.Discard
	if err := c.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	cleanup := func() {
		cancel()
		c.Wait()
	}
	var port string
	if !waitFor(20*time.Second, func() bool {
		b, err := os.ReadFile(filepath.Join(dir, "DevToolsActivePort"))
		if err != nil {
			return false
		}
		port = strings.SplitN(string(b), "\n", 2)[0]
		return port != ""
	}) {
		cleanup()
		t.Fatal("chrome did not open a DevTools port")
	}
	addr := "127.0.0.1:" + port
	var target struct {
		Type string `json:"type"`
		WS   string `json:"webSocketDebuggerUrl"`
	}
	var found bool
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
		if json.NewDecoder(resp.Body).Decode(&targets) != nil {
			return false
		}
		for _, tg := range targets {
			if tg.Type == "page" {
				target.WS, found = tg.WS, true
				return true
			}
		}
		return false
	}) || !found {
		cleanup()
		t.Fatal("chrome has no page target")
	}
	conn, err := wsDial(addr, strings.TrimPrefix(target.WS, "ws://"+addr))
	if err != nil {
		cleanup()
		t.Fatal(err)
	}
	for _, step := range []struct {
		method string
		params any
	}{
		{"Page.enable", nil},
		{"Emulation.setDeviceMetricsOverride", map[string]any{"width": 1400, "height": 900, "deviceScaleFactor": 1, "mobile": false}},
	} {
		if _, err := conn.call(step.method, step.params); err != nil {
			conn.conn.Close()
			cleanup()
			t.Fatal(err)
		}
	}
	return &chromeSession{
		t:    t,
		conn: conn,
		stop: func() {
			conn.conn.Close()
			cleanup()
		},
	}
}

func (s *chromeSession) waitText(want string) string {
	s.t.Helper()
	var text string
	waitFor(20*time.Second, func() bool {
		text, _ = s.conn.eval(`document.body ? document.body.innerText : ""`)
		return strings.Contains(text, want)
	})
	return text
}

func (s *chromeSession) clickNav(nav string) {
	s.t.Helper()
	click := fmt.Sprintf(`(function(){var b=[].slice.call(document.querySelectorAll('nav[aria-label="Workspace"] a')).filter(function(x){return x.textContent.trim()===%q})[0]; if(!b) return 'missing'; b.click(); return 'clicked'})()`, nav)
	if got, err := s.conn.eval(click); err != nil || got != "clicked" {
		s.t.Fatalf("click %q: %q %v", nav, got, err)
	}
}

func (s *chromeSession) screenshot(png string) {
	s.t.Helper()
	saveChromeScreenshot(s.t, s.conn, png)
}

func saveChromeScreenshot(t *testing.T, conn *ws, png string) {
	t.Helper()
	res, err := conn.call("Page.captureScreenshot", map[string]any{"format": "png"})
	if err != nil {
		t.Fatal(err)
	}
	var shot struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(res, &shot); err != nil {
		t.Fatal(err)
	}
	b, err := base64.StdEncoding.DecodeString(shot.Data)
	if err != nil || len(b) < 5000 {
		t.Fatalf("screenshot data: %d bytes, %v", len(b), err)
	}
	if err := os.WriteFile(png, b, 0600); err != nil {
		t.Fatal(err)
	}
}

// driveChrome starts headless Chrome with a DevTools port, opens url, clicks the
// sidebar item `nav`, and saves a screenshot. It returns the page text.
func driveChrome(t *testing.T, chrome, url, nav, wantText, png string) string {
	t.Helper()
	s := openChrome(t, chrome, url)
	defer s.stop()
	if text := s.waitText("Secrets"); !strings.Contains(text, "Secrets") {
		t.Fatalf("the secrets page did not render:\n%s", text)
	}
	s.clickNav(nav)
	text := s.waitText(wantText)
	if !strings.Contains(text, wantText) {
		t.Fatalf("page %q lacks %q:\n%s", nav, wantText, text)
	}
	s.screenshot(png)
	return text
}

// K: the real UI in headless Chrome. Login links are single-use, so each page
// load gets a fresh server; unlock grants live in the database and carry over.
func TestKChromeScreenshots(t *testing.T) {
	chrome := findChrome()
	if chrome == "" {
		t.Skip("Google Chrome is not installed")
	}
	h := newHarness(t)
	dir := artifacts(t)
	h.check("sk-live-abcdef123456", 0, "", "add", "API_TOKEN")
	h.check("hunter2hunter2", 0, "", "add", "DB_PASSWORD")
	h.check("", 0, "", "env", "add", "timed")
	h.check("timed-token-0123456", 0, "", "-e", "timed", "add", "TIMED_TOKEN")

	h.step("secrets_page_in_an_always_environment", func(t *testing.T) {
		srv := h.startUI("10m", "-p", "default", "-e", "default")
		dom := shoot(t, chrome, srv.login, filepath.Join(dir, "1-secrets-always.png"))
		for _, want := range []string{"API_TOKEN", "DB_PASSWORD", "Asks every time"} {
			if !strings.Contains(dom, want) {
				t.Errorf("rendered page lacks %q", want)
			}
		}
	})
	h.step("unlocked_until_after_timed_policy_and_api_reveal", func(t *testing.T) {
		api := h.startUI("10m", "-p", "default", "-e", "timed")
		c := api.client()
		c.expect(200, 1, "change unlock policy of default/timed to 4h", "POST", "/api/environments/policy", sel{"project": "default", "env": "timed", "unlock": "timed"}, nil)
		var vals map[string]string
		c.expect(200, 1, "unlock default/timed for 4h (reads only)", "POST", "/api/reveal", sel{"project": "default", "env": "timed", "names": []string{"TIMED_TOKEN"}}, &vals)
		h.reveals++
		if vals["TIMED_TOKEN"] != "timed-token-0123456" {
			t.Errorf("reveal = %v", vals)
		}
		api.stop()
		srv := h.startUI("10m", "-p", "default", "-e", "timed")
		dom := shoot(t, chrome, srv.login, filepath.Join(dir, "2-secrets-timed-unlocked.png"))
		if !strings.Contains(dom, "Unlocked until") || !strings.Contains(dom, "TIMED_TOKEN") {
			t.Errorf("rendered page lacks 'Unlocked until' / TIMED_TOKEN")
		}
		if got := h.count(); got != 2 {
			t.Errorf("rendering the page prompted: %d total prompts, want 2 (policy + reveal)", got)
		}
	})
	h.step("vault_page", func(t *testing.T) {
		srv := h.startUI("10m", "-p", "default", "-e", "default")
		text := driveChrome(t, chrome, srv.login, "Vault", "Where your secrets live", filepath.Join(dir, "3-vault.png"))
		if !strings.Contains(text, "This session") {
			t.Errorf("vault page text:\n%s", text)
		}
	})
	h.step("transfer_import_and_review_dialog", func(t *testing.T) {
		srv := h.startUI("10m", "-p", "default", "-e", "default")
		s := openChrome(t, chrome, srv.login)
		defer s.stop()
		if text := s.waitText("Secrets"); !strings.Contains(text, "Secrets") {
			t.Fatalf("the secrets page did not render:\n%s", text)
		}
		s.clickNav("Import & export")
		text := s.waitText("Import plan")
		if !strings.Contains(text, "Import plan") {
			t.Fatalf("transfer page did not render:\n%s", text)
		}
		tabsOrder, err := s.conn.eval(`JSON.stringify([].slice.call(document.querySelectorAll('[role="tab"]')).map(function(el){return el.textContent.trim()+':'+el.getAttribute('aria-selected')}))`)
		if err != nil || tabsOrder != `["Import:true","Export:false"]` {
			t.Fatalf("tab order/default: %q %v", tabsOrder, err)
		}
		moreExpanded, err := s.conn.eval(`(function(){var el=document.querySelector('.more-options [data-slot="collapsible-trigger"]'); return el ? el.getAttribute('aria-expanded') : 'missing'})()`)
		if err != nil || moreExpanded != "false" {
			t.Fatalf("more options initial aria-expanded = %q (%v)", moreExpanded, err)
		}
		setInput := `(function(){
			var el = document.querySelector('textarea[aria-label="Contents to import"]');
			if (!el) return 'missing';
			var setter = Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value').set;
			setter.call(el, "API_TOKEN=sk-live-rotated-999999\nDB_PASSWORD=keep-original-value\nSTRIPE_WEBHOOK_SECRET=whsec_live_123456\n");
			el.dispatchEvent(new Event('input', { bubbles: true }));
			return 'ok';
		})()`
		if got, err := s.conn.eval(setInput); err != nil || got != "ok" {
			t.Fatalf("set import text: %q %v", got, err)
		}
		planText := s.waitText("STRIPE_WEBHOOK_SECRET")
		for _, want := range []string{"Detected .env (dotenv)", "API_TOKEN", "DB_PASSWORD", "STRIPE_WEBHOOK_SECRET", "Existing keys are updated by default"} {
			if !strings.Contains(planText, want) {
				t.Errorf("live import plan lacks %q:\n%s", want, planText)
			}
		}
		s.screenshot(filepath.Join(dir, "4-transfer-import-plan.png"))

		clickImport := `(function(){var b=document.querySelector('aside[aria-label="Import plan"] button'); if(!b) return 'missing'; b.click(); return 'clicked'})()`
		if got, err := s.conn.eval(clickImport); err != nil || got != "clicked" {
			t.Fatalf("click Import: %q %v", got, err)
		}
		dialogText := s.waitText("Review import")
		for _, want := range []string{"Review import", "Already in default", "New keys", "API_TOKEN", "DB_PASSWORD", "STRIPE_WEBHOOK_SECRET"} {
			if !strings.Contains(dialogText, want) {
				t.Errorf("review dialog lacks %q:\n%s", want, dialogText)
			}
		}
		skipDB := `(function(){
			var g = document.querySelector('[aria-label="When DB_PASSWORD exists"]');
			if (!g) return 'missing-group';
			var b = [].slice.call(g.querySelectorAll('[data-slot="segmented-control-item"]')).filter(function(el){return el.textContent.trim()==='Skip'})[0];
			if (!b) return 'missing-skip';
			b.click();
			return 'clicked';
		})()`
		if got, err := s.conn.eval(skipDB); err != nil || got != "clicked" {
			t.Fatalf("toggle DB_PASSWORD skip: %q %v", got, err)
		}
		dialogText = s.waitText("Adds 1, updates 1 and skips 1")
		if !strings.Contains(dialogText, "Adds 1, updates 1 and skips 1") {
			t.Fatalf("review dialog summary did not update:\n%s", dialogText)
		}
		s.screenshot(filepath.Join(dir, "5-transfer-review-dialog.png"))

		before := h.count()
		clickSubmit := `(function(){var b=document.querySelector('[role="dialog"] button[type="submit"]'); if(!b) return 'missing'; b.click(); return 'clicked'})()`
		if got, err := s.conn.eval(clickSubmit); err != nil || got != "clicked" {
			t.Fatalf("submit review dialog: %q %v", got, err)
		}
		toastText := s.waitText("Imported into default/default")
		if !strings.Contains(toastText, "1 added, 1 updated, 1 skipped") {
			t.Fatalf("import toast text:\n%s", toastText)
		}
		if got := h.count() - before; got != 1 {
			t.Errorf("import prompted %d times, want 1", got)
		}
		if got := h.reveal("", 1, `reveal secret "API_TOKEN" from default/default`, "show", "API_TOKEN"); got != "sk-live-rotated-999999\n" {
			t.Errorf("API_TOKEN = %q, want updated value", got)
		}
		if got := h.reveal("", 1, `reveal secret "DB_PASSWORD" from default/default`, "show", "DB_PASSWORD"); got != "hunter2hunter2\n" {
			t.Errorf("DB_PASSWORD = %q, want skipped original value", got)
		}
		if got := h.reveal("", 1, `reveal secret "STRIPE_WEBHOOK_SECRET" from default/default`, "show", "STRIPE_WEBHOOK_SECRET"); got != "whsec_live_123456\n" {
			t.Errorf("STRIPE_WEBHOOK_SECRET = %q, want added value", got)
		}
	})
	h.step("screenshots_are_non_empty", func(t *testing.T) {
		for _, name := range []string{"1-secrets-always.png", "2-secrets-timed-unlocked.png", "3-vault.png", "4-transfer-import-plan.png", "5-transfer-review-dialog.png"} {
			fi, err := os.Stat(filepath.Join(dir, name))
			if err != nil || fi.Size() < 5000 {
				t.Errorf("%s: %v size %v", name, err, fi)
				continue
			}
			t.Logf("screenshot %s (%d bytes)", filepath.Join(dir, name), fi.Size())
		}
	})
	h.step("audit_reveals", h.auditRevealsStep)
}
