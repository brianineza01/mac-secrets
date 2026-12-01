//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	shareKey    = "SHARE_TOKEN"
	shareValue  = "e2e share value: héllo ✓"
	shareNote   = "Use this for the test deployment."
	shareReason = "share secret \"SHARE_TOKEN\" from " + always
)

type shareCredentials struct {
	URL       string    `json:"url"`
	Password  string    `json:"password"`
	ExpiresAt time.Time `json:"expires_at"`
}

type shareProcess struct {
	t *testing.T
	shareCredentials
	url    *url.URL
	cmd    *exec.Cmd
	exited chan struct{}
	err    error
	stderr bytes.Buffer
}

func (h *harness) startShare(flags ...string) *shareProcess {
	h.t.Helper()
	before := h.count()
	args := append([]string{"share", shareKey, "--tunnel", "none"}, flags...)
	c := h.command("", args...)
	stdout, err := os.CreateTemp(h.dir, "share-output-")
	if err != nil {
		h.t.Fatal(err)
	}
	defer stdout.Close()
	c.Stdout = stdout
	s := &shareProcess{t: h.t, cmd: c, exited: make(chan struct{})}
	c.Stderr = &s.stderr
	if err := c.Start(); err != nil {
		h.t.Fatal(err)
	}
	go func() {
		s.err = c.Wait()
		close(s.exited)
	}()
	h.t.Cleanup(func() {
		select {
		case <-s.exited:
			return
		default:
		}
		c.Process.Signal(os.Interrupt)
		select {
		case <-s.exited:
		case <-time.After(5 * time.Second):
			c.Process.Kill()
			<-s.exited
		}
	})

	asJSON := slices.Contains(flags, "--json")
	if !waitFor(10*time.Second, func() bool {
		raw, err := os.ReadFile(stdout.Name())
		if err != nil {
			h.t.Fatal(err)
		}
		if len(raw) != 0 && raw[len(raw)-1] == '\n' {
			if asJSON {
				if err := json.Unmarshal(raw, &s.shareCredentials); err != nil {
					h.t.Fatalf("share --json: %v", err)
				}
				return true
			}
			// The expiry line marks the end of the human-readable output.
			if bytes.Contains(raw, []byte("\nExpires:")) {
				for _, line := range strings.Split(string(raw), "\n") {
					if value, ok := strings.CutPrefix(line, "Link:"); ok {
						s.URL = strings.TrimSpace(value)
					}
					if value, ok := strings.CutPrefix(line, "Password:"); ok {
						if fields := strings.Fields(value); len(fields) != 0 {
							s.Password = fields[0]
						}
					}
				}
				return true
			}
		}
		select {
		case <-s.exited:
			h.t.Fatalf("share exited before printing credentials: %v, stderr=%q", s.err, s.stderr.String())
		default:
		}
		return false
	}) {
		h.t.Fatal("share did not print its link and password")
	}
	s.url = checkLocalShare(h.t, s.shareCredentials)
	h.expectPrompts(args, before, h.entries(), 1, shareReason)
	return s
}

func checkLocalShare(t *testing.T, creds shareCredentials) *url.URL {
	t.Helper()
	u, err := url.Parse(creds.URL)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" ||
		u.Port() == "" || u.Path == "" || u.Fragment == "" || creds.Password == "" {
		t.Fatal("expected a local share URL with a fragment and a separate password")
	}
	return u
}

func (s *shareProcess) wait(wantError string) {
	s.t.Helper()
	select {
	case <-s.exited:
	case <-time.After(10 * time.Second):
		s.t.Fatal("share did not exit")
	}
	if wantError == "" {
		if s.err != nil || !strings.Contains(s.stderr.String(), "Share closed (delivered)") {
			s.t.Fatalf("share was not delivered: err=%v stderr=%q", s.err, s.stderr.String())
		}
		return
	}
	var exit *exec.ExitError
	if !errors.As(s.err, &exit) || exit.ExitCode() <= 0 ||
		!strings.Contains(s.stderr.String(), wantError) {
		s.t.Fatalf("expected share to exit with %q, got err=%v stderr=%q", wantError, s.err, s.stderr.String())
	}
}

func (s *shareProcess) checkPortClosed() {
	s.t.Helper()
	conn, err := net.DialTimeout("tcp", s.url.Host, time.Second)
	if err == nil {
		conn.Close()
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		s.t.Errorf("share listener: expected connection refused, got %v", err)
	}
}

func (h *harness) receiveShare(creds shareCredentials, note string) {
	h.t.Helper()
	before := h.count()
	r := h.run(creds.Password+"\n", "receive", creds.URL)
	if r.err != nil || r.out != shareValue || !strings.Contains(r.stderr, fmt.Sprintf("Received %q\n%s\n", shareKey, note)) {
		h.t.Fatalf("receive: err=%v stdout=%q stderr=%q", r.err, r.out, r.stderr)
	}
	h.expectPrompts([]string{"receive"}, before, h.entries(), 0, "")
}

func TestMShareCLI(t *testing.T) {
	h := newHarness(t)
	h.check(shareValue, 0, "", "add", shareKey)

	h.step("round_trip_and_history", func(t *testing.T) {
		prompts := h.count()
		s := h.startShare("--note", shareNote)
		h.receiveShare(s.shareCredentials, shareNote)
		s.wait("")
		h.expectPrompts([]string{"share", "receive"}, prompts, h.entries(), 1, shareReason)
		history := h.check("", 0, "", "history", "--all", "-n", "0")
		if strings.Contains(history, s.url.Fragment) || strings.Contains(history, s.Password) {
			t.Fatal("history exposed the share key or password")
		}
		for _, action := range []string{"share.create", "share.claim", "share.close"} {
			var matches int
			for _, line := range strings.Split(history, "\n") {
				fields := strings.Fields(line)
				i := slices.Index(fields, action)
				if i < 0 {
					continue
				}
				matches++
				if i+1 >= len(fields) || fields[i+1] != always+"/"+shareKey {
					t.Errorf("incorrect share audit target: %q", line)
					continue
				}
				if action == "share.close" && strings.Join(fields[i+2:], " ") != "delivered" {
					t.Errorf("incorrect share close reason: %q", line)
				}
			}
			if matches != 1 {
				t.Errorf("history contains %d %s events, want 1", matches, action)
			}
		}
		s.checkPortClosed()
	})

	h.step("wrong_passwords_destroy_link", func(t *testing.T) {
		s := h.startShare("--attempts", "2")
		h.fail("incorrect-password\n", "1 attempts left", 0, "receive", s.URL)
		h.fail("incorrect-password\n", "share is destroyed", 0, "receive", s.URL)
		s.wait("link was destroyed")
		h.fail(s.Password+"\n", "connection refused", 0, "receive", s.URL)
	})

	h.step("expires_without_being_opened", func(t *testing.T) {
		s := h.startShare("--expires", "2s")
		s.wait("link expired")
		s.checkPortClosed()
	})

	h.step("json_and_cancel", func(t *testing.T) {
		started := time.Now()
		s := h.startShare("--json", "--expires", "1m")
		if s.ExpiresAt.Before(started.Add(time.Minute)) || s.ExpiresAt.After(time.Now().Add(time.Minute)) {
			t.Errorf("unexpected expiry in JSON: %s", s.ExpiresAt)
		}
		if err := s.cmd.Process.Signal(os.Interrupt); err != nil {
			t.Fatal(err)
		}
		s.wait("Share cancelled")
		h.fail(s.Password+"\n", "connection refused", 0, "receive", s.URL)
	})

	h.step("denied_auth_does_not_create_share", func(t *testing.T) {
		before := h.check("", 0, "", "history", "--action", "share.create", "-n", "0")
		h.mode = "deny"
		defer func() { h.mode = "approve" }()
		prompts := h.count()
		args := []string{"share", shareKey, "--tunnel", "none"}
		r := h.run("", args...)
		if r.err == nil || r.out != "" || !strings.Contains(r.stderr, "Authentication canceled") {
			t.Fatalf("denied share: err=%v stdout=%q stderr=%q", r.err, r.out, r.stderr)
		}
		h.expectPrompts(args, prompts, h.entries(), 1, shareReason)
		if got := h.check("", 0, "", "history", "--action", "share.create", "-n", "0"); got != before {
			t.Error("denied share reached creation")
		}
	})

	h.step("save_and_reject_existing_name_before_claim", func(t *testing.T) {
		s := h.startShare()
		h.fail(s.Password+"\n", "already exists", 0, "receive", s.URL, "--save", "--as", shareKey)
		if out := h.check(s.Password+"\n", 0, "", "receive", s.URL, "--save", "--as", "RECEIVED_TOKEN"); out != "" {
			t.Errorf("receive --save printed %q", out)
		}
		s.wait("")
		if got := h.check("", 1, revealReason("RECEIVED_TOKEN"), "show", "RECEIVED_TOKEN"); got != shareValue {
			t.Errorf("saved value = %q, want %q", got, shareValue)
		}
	})
}

func chromeCall(t *testing.T, conn *ws, method string, params any) json.RawMessage {
	t.Helper()
	out, err := conn.call(method, params)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func chromeEval(t *testing.T, conn *ws, js string, out any) {
	t.Helper()
	raw := chromeCall(t, conn, "Runtime.evaluate", map[string]any{
		"expression": js, "returnByValue": true, "awaitPromise": true, "userGesture": true,
	})
	var result struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		Exception json.RawMessage `json:"exceptionDetails"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Exception) != 0 {
		t.Fatalf("browser evaluation failed: %s", result.Exception)
	}
	if out != nil {
		if err := json.Unmarshal(result.Result.Value, out); err != nil {
			t.Fatalf("browser evaluation returned %s: %v", result.Result.Value, err)
		}
	}
}

func waitForPageText(t *testing.T, conn *ws, want ...string) {
	t.Helper()
	var text string
	if !waitFor(10*time.Second, func() bool {
		text, _ = conn.eval(`document.body?.innerText ?? ""`)
		return slices.ContainsFunc(want, func(s string) bool { return strings.Contains(text, s) })
	}) {
		t.Fatalf("page lacks any of %q, rendered text:\n%s", want, text)
	}
}

func clickShareButton(t *testing.T, conn *ws, label string) {
	t.Helper()
	chromeEval(t, conn, fmt.Sprintf(`(() => {
		const button = [...document.querySelectorAll('button')].find(b => b.textContent.trim() === %q)
		if (!button || button.disabled) throw new Error('Missing enabled button')
		button.click()
	})()`, label), nil)
}

func TestNShareRecipientChrome(t *testing.T) {
	chrome := findChrome()
	if chrome == "" {
		t.Skip("Google Chrome is not installed")
	}
	h := newHarness(t)
	h.check(shareValue, 0, "", "add", shareKey)
	conn := startChrome(t, chrome)
	chromeCall(t, conn, "Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": `
		window.shareCSPViolations = []
		document.addEventListener('securitypolicyviolation', event => {
			window.shareCSPViolations.push(event.violatedDirective + ': ' + event.blockedURI)
		})
	`})

	s := h.startShare("--note", shareNote, "--attempts", "2")
	page := *s.url
	page.Fragment = ""
	chromeCall(t, conn, "Page.navigate", map[string]any{"url": s.URL})
	waitForPageText(t, conn, "Reveal secret")
	var href string
	chromeEval(t, conn, "location.href", &href)
	if href != page.String() {
		t.Error("recipient page did not remove the key fragment from location.href")
	}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(page.String() + "/meta")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var meta struct {
		Claimed      bool `json:"claimed"`
		AttemptsLeft int  `json:"attempts_left"`
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("share not live after page load: %s", resp.Status)
	}
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		t.Fatal(err)
	}
	if meta.Claimed || meta.AttemptsLeft != 2 {
		t.Errorf("loading the page used the share: %+v", meta)
	}
	dir := artifacts(t)
	saveChromeScreenshot(t, conn, filepath.Join(dir, "4-share-password.png"))

	submit := func(password string) {
		t.Helper()
		chromeEval(t, conn, `document.querySelector('input[type=password]').focus()`, nil)
		// The page selects the wrong password, but explicitly select the contents
		// so this also works if React hasn't run that effect yet.
		chromeEval(t, conn, `document.querySelector('input[type=password]').select()`, nil)
		chromeCall(t, conn, "Input.insertText", map[string]any{"text": password})
		clickShareButton(t, conn, "Reveal secret")
	}
	submit("incorrect-password")
	waitForPageText(t, conn, "Wrong password. 1 attempt left.")
	saveChromeScreenshot(t, conn, filepath.Join(dir, "5-share-wrong-password.png"))

	submit(s.Password)
	waitForPageText(t, conn, shareNote)
	var title, masked string
	chromeEval(t, conn, "document.querySelector('h1').innerText", &title)
	chromeEval(t, conn, "document.querySelector('#secret-value').textContent", &masked)
	if title != shareKey || !strings.Contains(masked, "Value hidden") || strings.Contains(masked, shareValue) {
		t.Errorf("unexpected recipient result: heading=%q value block=%q", title, masked)
	}
	saveChromeScreenshot(t, conn, filepath.Join(dir, "6-share-masked.png"))
	clickShareButton(t, conn, "Show")
	var value string
	chromeEval(t, conn, "document.querySelector('#secret-value').textContent", &value)
	if value != shareValue {
		t.Errorf("Show displayed %q, want %q", value, shareValue)
	}

	t.Run("copy_to_clipboard", func(t *testing.T) {
		origin := s.url.Scheme + "://" + s.url.Host
		if _, err := conn.call("Browser.grantPermissions", map[string]any{
			"origin": origin, "permissions": []string{"clipboardReadWrite", "clipboardSanitizedWrite"},
		}); err != nil {
			t.Skipf("Chrome clipboard permission unavailable: %v", err)
		}
		var canRead bool
		chromeEval(t, conn, "navigator.clipboard.readText().then(() => true, () => false)", &canRead)
		if !canRead {
			t.Skip("Chrome clipboard reads are unavailable")
		}
		clickShareButton(t, conn, "Copy")
		waitForPageText(t, conn, "Copied to clipboard.")
		var copied string
		chromeEval(t, conn, "navigator.clipboard.readText()", &copied)
		if copied != shareValue {
			t.Errorf("clipboard = %q, want %q", copied, shareValue)
		}
	})
	var violations []string
	chromeEval(t, conn, "window.shareCSPViolations", &violations)
	if len(violations) != 0 {
		t.Errorf("recipient CSP violations: %v", violations)
	}
	s.wait("")

	t.Run("reload_after_delivery", func(t *testing.T) {
		chromeCall(t, conn, "Page.reload", nil)
		// In local mode the listener has stopped by the time the sender exits.
		waitForPageText(t, conn, "This link has already been opened, has expired, or was cancelled.", "ERR_CONNECTION_REFUSED")
		saveChromeScreenshot(t, conn, filepath.Join(dir, "7-share-reload.png"))
	})
}

type webShareStatus struct {
	shareCredentials
	ID      string `json:"id"`
	State   string `json:"state"`
	Reason  string `json:"reason"`
	Claimed bool   `json:"claimed"`
	Error   string `json:"error"`
}

func TestOShareWebUI(t *testing.T) {
	chrome := findChrome()
	if chrome == "" {
		t.Skip("Google Chrome is not installed")
	}
	h := newHarness(t)
	h.check(shareValue, 0, "", "add", shareKey)
	srv := h.startUIWithFlags("10m", []string{"--share-tunnel", "none"})
	conn := startChrome(t, chrome)
	chromeCall(t, conn, "Page.navigate", map[string]any{"url": srv.login})
	if !waitFor(10*time.Second, func() bool {
		origin, _ := conn.eval("location.origin")
		return origin == srv.base
	}) {
		t.Fatal("browser did not load the UI origin")
	}

	before := h.count()
	body, err := json.Marshal(sel{"project": "default", "env": "default", "name": shareKey, "note": shareNote})
	if err != nil {
		t.Fatal(err)
	}
	var created webShareStatus
	chromeEval(t, conn, fmt.Sprintf(`(async () => {
		const session = await fetch('/api/session', {signal: AbortSignal.timeout(5000)})
		if (!session.ok) throw new Error('GET /api/session: ' + session.status)
		const {csrf_token} = await session.json()
		const response = await fetch('/api/shares', {
			method: 'POST',
			headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf_token},
			body: JSON.stringify(%s),
			signal: AbortSignal.timeout(5000)
		})
		if (!response.ok) throw new Error('POST /api/shares: ' + response.status)
		return response.json()
	})()`, body), &created)
	if created.ID == "" {
		t.Fatal("POST /api/shares did not return an ID")
	}
	h.expectPrompts([]string{"POST", "/api/shares"}, before, h.entries(), 1, shareReason)

	waitForState := func(want string) webShareStatus {
		t.Helper()
		var status webShareStatus
		if !waitFor(10*time.Second, func() bool {
			var shares []webShareStatus
			chromeEval(t, conn, `(async () => {
				const response = await fetch('/api/shares', {signal: AbortSignal.timeout(5000)})
				if (!response.ok) throw new Error('GET /api/shares: ' + response.status)
				return response.json()
			})()`, &shares)
			for _, share := range shares {
				if share.ID == created.ID {
					status = share
					break
				}
			}
			if status.State == "closed" && want != "closed" {
				t.Fatalf("share closed before becoming live: %s (%s)", status.Reason, status.Error)
			}
			return status.State == want
		}) {
			t.Fatalf("expected %q from GET /api/shares, got %q", want, status.State)
		}
		return status
	}

	live := waitForState("live")
	checkLocalShare(t, live.shareCredentials)
	h.receiveShare(live.shareCredentials, shareNote)
	closed := waitForState("closed")
	if !closed.Claimed || closed.Reason != "delivered" || closed.URL != "" || closed.Password != "" {
		t.Errorf("closed share: claimed=%t reason=%q, hasURL=%t hasPassword=%t",
			closed.Claimed, closed.Reason, closed.URL != "", closed.Password != "")
	}

	// Receive a CLI share through this UI: decrypted by the server, saved here.
	post := func(path string, payload map[string]any) (int, map[string]any) {
		t.Helper()
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		var out struct {
			Status int            `json:"status"`
			Body   map[string]any `json:"body"`
		}
		chromeEval(t, conn, fmt.Sprintf(`(async () => {
			const session = await fetch('/api/session', {signal: AbortSignal.timeout(5000)})
			const {csrf_token} = await session.json()
			const response = await fetch(%q, {
				method: 'POST',
				headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf_token},
				body: JSON.stringify(%s),
				signal: AbortSignal.timeout(30000)
			})
			return {status: response.status, body: await response.json()}
		})()`, path, body), &out)
		return out.Status, out.Body
	}
	s := h.startShare("--attempts", "2")
	if status, info := post("/api/receive/inspect", map[string]any{"link": s.URL}); status != 200 || info["password"] != true || info["attempts_left"] != float64(2) {
		t.Fatalf("inspect: %d %v", status, info)
	}
	if status, body := post("/api/receive", map[string]any{"link": s.URL, "password": "AAAA-AAAA-AAAA"}); status != 422 || !strings.Contains(fmt.Sprint(body["error"]), "1 attempts left") {
		t.Fatalf("wrong password: %d %v", status, body)
	}
	before = h.count()
	status, got := post("/api/receive", map[string]any{"link": s.URL, "password": s.Password, "save": true, "project": "default", "env": "default", "name": "WEB_RECEIVED"})
	if status != 200 || got["saved"] != true || got["name"] != "WEB_RECEIVED" || got["value"] != nil {
		t.Fatalf("receive: %d %v", status, got)
	}
	if h.count() != before {
		t.Error("receiving prompted for Touch ID")
	}
	s.wait("")
	if value := h.check("", 1, revealReason("WEB_RECEIVED"), "show", "WEB_RECEIVED"); value != shareValue {
		t.Errorf("saved value = %q, want %q", value, shareValue)
	}
}
