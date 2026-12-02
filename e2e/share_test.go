//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

	bundleAlpha       = "BUNDLE_ALPHA"
	bundleBeta        = "BUNDLE_BETA"
	alphaVal          = "alpha-bundle-plain"
	betaVal           = "beta-bundle-plain"
	oldBeta           = "beta-before-receive"
	bundleNote        = "Use both of these for the test deployment."
	bundleMultiReason = "share 2 secrets from " + always
	bundleAllReason   = "share all secrets from " + always
	inboxEnv          = "default/inbox"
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
	return h.startShareCmd(shareReason, append([]string{"share", shareKey, "--tunnel", "none"}, flags...)...)
}

func (h *harness) startShareCmd(reason string, args ...string) *shareProcess {
	h.t.Helper()
	before := h.count()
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

	asJSON := slices.Contains(args, "--json")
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
	h.expectPrompts(args, before, h.entries(), 1, reason)
	return s
}

func bundleDotenv() string {
	return bundleAlpha + "='" + alphaVal + "'\n" + bundleBeta + "='" + betaVal + "'\n"
}

func (s *shareProcess) running() bool {
	select {
	case <-s.exited:
		return false
	default:
		return true
	}
}

func (s *shareProcess) meta() (claimed bool, attempts int) {
	s.t.Helper()
	u := *s.url
	u.Fragment = ""
	u.Path = strings.TrimSuffix(u.Path, "/") + "/meta"
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get(u.String())
	if err != nil {
		s.t.Fatalf("share meta: %v", err)
	}
	defer resp.Body.Close()
	var body struct {
		Claimed      bool `json:"claimed"`
		AttemptsLeft int  `json:"attempts_left"`
	}
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		s.t.Fatalf("share meta: %s %s", resp.Status, raw)
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		s.t.Fatal(err)
	}
	return body.Claimed, body.AttemptsLeft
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
	r := h.run(creds.Password+"\n", "receive", "--allow-local", creds.URL)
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
		h.fail(s.Password+"\n", "Loopback shares are disabled", 0, "receive", s.URL)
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
		h.fail("incorrect-password\n", "1 attempt left", 0, "receive", "--allow-local", s.URL)
		h.fail("incorrect-password\n", "share has been destroyed", 0, "receive", "--allow-local", s.URL)
		s.wait("link was destroyed")
		h.fail(s.Password+"\n", "connection refused", 0, "receive", "--allow-local", s.URL)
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
		h.fail(s.Password+"\n", "connection refused", 0, "receive", "--allow-local", s.URL)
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
		h.fail(s.Password+"\n", "already exists", 0, "receive", "--allow-local", s.URL, "--save", "--as", shareKey)
		if out := h.check(s.Password+"\n", 0, "", "receive", "--allow-local", s.URL, "--save", "--as", "RECEIVED_TOKEN"); out != "" {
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

// pageIsVisibleJS checks display, visibility, ancestor opacity, and a non-empty
// layout box (covering cosmetic display:none rules; not clipping or occlusion).
const pageIsVisibleJS = `const isVisible = el => {
	const rect = el.getBoundingClientRect()
	if (rect.width <= 0 || rect.height <= 0) return false
	for (let cur = el; cur; cur = cur.parentElement) {
		const style = getComputedStyle(cur)
		if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) <= 0) return false
	}
	return true
}`

func clickShareButton(t *testing.T, conn *ws, label string) {
	t.Helper()
	clickExact(t, conn, label)
}

func clickExact(t *testing.T, conn *ws, label string) {
	t.Helper()
	chromeEval(t, conn, fmt.Sprintf(`(() => {
		%s
		const buttons = [...document.querySelectorAll('button')]
		const button = buttons.find(b => b.textContent.trim() === %q)
		if (!button || button.disabled) throw new Error('missing enabled ' + %q + '; buttons=' + buttons.map(b => b.textContent.trim()).join(' | '))
		if (!isVisible(button)) throw new Error(%q + ' button is hidden (display, visibility or empty box); a content blocker could hide it')
		button.click()
	})()`, pageIsVisibleJS, label, label, label), nil)
}

// Class and id names that upstream social-widget filter lists (AdGuard Social,
// Fanboy Social) hide with cosmetic rules, plus the generic share- prefix.
const blockerSelectors = `.share-button, .share-toolbar, .share-message, .share-footer, .share-title, .share-actions, .share-card, .share-dialog, #share-card, #share-title, [class*="share-"], [id*="share-"]`

// simulateContentBlocker applies the upstream filters as a user stylesheet,
// which the page's CSP doesn't cover, as a content-blocker extension would.
func simulateContentBlocker(t *testing.T, conn *ws) {
	t.Helper()
	chromeCall(t, conn, "DOM.enable", nil)
	chromeCall(t, conn, "CSS.enable", nil)
	var tree struct {
		FrameTree struct {
			Frame struct {
				ID string `json:"id"`
			} `json:"frame"`
		} `json:"frameTree"`
	}
	if err := json.Unmarshal(chromeCall(t, conn, "Page.getFrameTree", nil), &tree); err != nil {
		t.Fatal(err)
	}
	var sheet struct {
		StyleSheetID string `json:"styleSheetId"`
	}
	if err := json.Unmarshal(chromeCall(t, conn, "CSS.createStyleSheet", map[string]any{"frameId": tree.FrameTree.Frame.ID}), &sheet); err != nil {
		t.Fatal(err)
	}
	chromeCall(t, conn, "CSS.setStyleSheetText", map[string]any{
		"styleSheetId": sheet.StyleSheetID,
		"text":         blockerSelectors + " { display: none !important }",
	})
}

// checkRecipientNotBlockable fails when the recipient page uses a class or id
// that content-blocker lists target, or when any control or text on it is
// invisible (which includes being hidden by simulateContentBlocker).
func checkRecipientNotBlockable(t *testing.T, conn *ws, state string) {
	t.Helper()
	var report struct {
		Matches int      `json:"matches"`
		Hidden  []string `json:"hidden"`
		Buttons int      `json:"buttons"`
		Footer  bool     `json:"footer"`
		Text    string   `json:"text"`
		Heading bool     `json:"heading"`
	}
	chromeEval(t, conn, fmt.Sprintf(`(() => {
		%s
		const hidden = []
		for (const el of document.querySelectorAll('main h1, main p, main button, main pre, main footer, main time, main label, main input')) {
			if (!el.textContent.trim() && el.tagName !== 'INPUT') continue
			if (!isVisible(el)) hidden.push(el.tagName + '.' + el.className + ': ' + el.textContent.trim().slice(0, 40))
		}
		const rects = [...document.querySelectorAll('main button')].map(b => [b.textContent.trim(), b.getBoundingClientRect()])
		for (let i = 0; i < rects.length; i++) for (let j = i + 1; j < rects.length; j++) {
			const [nameA, a] = rects[i], [nameB, b] = rects[j]
			if (Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 1) hidden.push('buttons overlap: ' + nameA + ' / ' + nameB)
		}
		return {
			matches: document.querySelectorAll(%q).length,
			hidden,
			buttons: document.querySelectorAll('main button').length,
			footer: Boolean(document.querySelector('footer')),
			text: document.body.innerText,
			heading: Boolean(document.querySelector('main h1')),
		}
	})()`, pageIsVisibleJS, blockerSelectors), &report)
	if report.Matches != 0 {
		t.Errorf("%s: %d elements match content-blocker selectors", state, report.Matches)
	}
	if len(report.Hidden) != 0 {
		t.Errorf("%s: invisible elements: %q", state, report.Hidden)
	}
	for _, forbidden := range []string{"URL fragment", "tunnel host", "mac-secrets receive"} {
		if strings.Contains(report.Text, forbidden) {
			t.Errorf("%s: recipient page contains %q", state, forbidden)
		}
	}
	if report.Buttons == 0 || report.Footer || !report.Heading {
		t.Errorf("%s: missing page structure: %+v", state, report)
	}
}

func clickAria(t *testing.T, conn *ws, label string) {
	t.Helper()
	chromeEval(t, conn, fmt.Sprintf(`(() => {
		const el = document.querySelector('[aria-label=%q]')
		if (!el) {
			const labels = [...document.querySelectorAll('[aria-label]')].map(e => e.getAttribute('aria-label'))
			throw new Error('missing ' + %q + '; labels=' + labels.join(' | '))
		}
		el.click()
	})()`, label, label), nil)
}

func pressEscape(t *testing.T, conn *ws) {
	t.Helper()
	for _, kind := range []string{"keyDown", "keyUp"} {
		chromeCall(t, conn, "Input.dispatchKeyEvent", map[string]any{
			"type": kind, "key": "Escape", "code": "Escape",
			"windowsVirtualKeyCode": 27, "nativeVirtualKeyCode": 27,
		})
	}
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
	page.Path += "/"
	page.Fragment = ""
	respPage, err := (&http.Client{Timeout: 5 * time.Second}).Get(page.String())
	if err != nil {
		t.Fatal(err)
	}
	csp := respPage.Header.Get("Content-Security-Policy")
	pageHTML, err := io.ReadAll(respPage.Body)
	respPage.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	const noncePrefix = `<meta property="csp-nonce" content="`
	_, nonceTail, ok := strings.Cut(string(pageHTML), noncePrefix)
	responseNonce, _, found := strings.Cut(nonceTail, `"`)
	if !ok || !found || responseNonce == "" || !strings.Contains(csp, "'nonce-"+responseNonce+"'") {
		t.Errorf("CSP nonce mismatch: header=%q nonce=%q", csp, responseNonce)
	}
	withSlash := *s.url
	withSlash.Path += "/"
	chromeCall(t, conn, "Page.navigate", map[string]any{"url": withSlash.String()})
	waitForPageText(t, conn, "Reveal secret")
	var href string
	chromeEval(t, conn, "location.href", &href)
	if href != page.String() {
		t.Error("recipient page did not remove the key fragment from location.href")
	}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(strings.TrimSuffix(page.String(), "/") + "/meta")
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
	var pageInfo struct {
		Nonce      string `json:"nonce"`
		Font       string `json:"font"`
		Footer     bool   `json:"footer"`
		Text       string `json:"text"`
		Backdrop   bool   `json:"backdrop"`
		BrandMark  bool   `json:"brandMark"`
		BrandName  string `json:"brandName"`
		FaviconImg bool   `json:"faviconImg"`
		CardRadius string `json:"cardRadius"`
		CardBlur   string `json:"cardBlur"`
	}
	chromeEval(t, conn, `({
		nonce: document.querySelector('meta[property="csp-nonce"]')?.content,
		font: getComputedStyle(document.body).fontFamily,
		footer: Boolean(document.querySelector('footer')),
		text: document.body.innerText,
		backdrop: Boolean(document.querySelector('body svg.backdrop')),
		brandMark: Boolean(document.querySelector('header .brand-mark svg')),
		brandName: document.querySelector('header strong')?.textContent,
		faviconImg: Boolean(document.querySelector('img[src="/favicon.svg"]')),
		cardRadius: getComputedStyle(document.querySelector('main section')).borderRadius,
		cardBlur: getComputedStyle(document.querySelector('main section')).backdropFilter,
	})`, &pageInfo)
	if pageInfo.Nonce == "" {
		t.Error("recipient page has empty CSP nonce")
	}
	if !strings.Contains(strings.ToLower(pageInfo.Font), "comic sans") || !pageInfo.Backdrop || !pageInfo.BrandMark ||
		pageInfo.BrandName != "mac-secrets" || pageInfo.FaviconImg || pageInfo.CardRadius != "24px" || pageInfo.CardBlur == "none" || pageInfo.CardBlur == "" {
		t.Errorf("recipient page does not match the main app's branding: %+v", pageInfo)
	}
	if pageInfo.Footer || strings.Contains(pageInfo.Text, "URL fragment") || strings.Contains(pageInfo.Text, "tunnel host") || strings.Contains(pageInfo.Text, "mac-secrets receive") {
		t.Errorf("unexpected recipient trust copy: %+v", pageInfo)
	}
	checkRecipientNotBlockable(t, conn, "ready")
	simulateContentBlocker(t, conn)
	checkRecipientNotBlockable(t, conn, "ready with content blocker")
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
	waitForPageText(t, conn, "Link closed. Copy before leaving.")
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
	checkRecipientNotBlockable(t, conn, "revealed with content blocker")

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
		waitForPageText(t, conn, "Copied.")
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
		waitForPageText(t, conn, "Link unavailable", "ERR_CONNECTION_REFUSED")
		saveChromeScreenshot(t, conn, filepath.Join(dir, "7-share-reload.png"))
	})
}

func TestOShareWebUI(t *testing.T) {
	chrome := findChrome()
	if chrome == "" {
		t.Skip("Google Chrome is not installed")
	}
	h := newHarness(t)
	h.check(shareValue, 0, "", "add", shareKey)
	srv := h.startUIWithFlags("10m", []string{"--share-tunnel", "none", "-p", "default", "-e", "default"})
	conn := startChrome(t, chrome)
	chromeCall(t, conn, "Page.navigate", map[string]any{"url": srv.login})
	waitForPageText(t, conn, shareKey)

	click := func(selector string) {
		t.Helper()
		chromeEval(t, conn, fmt.Sprintf(`(() => { const e = document.querySelector(%q); if (!e || e.disabled) throw new Error('missing enabled element: ' + %q); e.click() })()`, selector, selector), nil)
	}
	typeText := func(selector, value string) {
		t.Helper()
		chromeEval(t, conn, fmt.Sprintf(`(() => { const e = document.querySelector(%q); if (!e) throw new Error('missing input'); e.focus(); e.select() })()`, selector), nil)
		chromeCall(t, conn, "Input.insertText", map[string]any{"text": value})
	}
	create := func(note string) shareCredentials {
		t.Helper()
		click(`[data-secret-menu="SHARE_TOKEN"]`)
		waitForPageText(t, conn, "Share…")
		chromeEval(t, conn, `(() => { const e = [...document.querySelectorAll('[role=menuitem]')].find(x => x.textContent.trim() === 'Share…'); if (!e) throw new Error('missing share action'); e.click() })()`, nil)
		waitForPageText(t, conn, "Wrong passwords allowed")
		// Change the default allowance from five to three.
		chromeEval(t, conn, `(() => { const all = document.querySelectorAll('.msc-dialog [role=combobox]'); if (!all[1]) throw new Error('missing attempts'); all[1].click() })()`, nil)
		chromeEval(t, conn, `(() => { const e = [...document.querySelectorAll('[role=option]')].find(x => x.textContent.trim() === '3'); if (!e) throw new Error('missing attempts option'); e.click() })()`, nil)
		typeText(".msc-dialog textarea", note)
		before := h.count()
		chromeEval(t, conn, `window.shareOpeningText = []; window.shareObserver = new MutationObserver(() => { const d = document.querySelector('.msc-dialog'); if (d) window.shareOpeningText.push(d.innerText) }); window.shareObserver.observe(document.body, {subtree:true, childList:true, characterData:true})`, nil)
		clickShareButton(t, conn, "Create share")
		waitForPageText(t, conn, "Share is live.")
		h.expectPrompts([]string{"POST", "/api/shares"}, before, h.entries(), 1, shareReason)
		var blockable int
		chromeEval(t, conn, `document.querySelectorAll('[class*="share-"], [id*="share-"]').length`, &blockable)
		if blockable != 0 {
			t.Errorf("share dialog uses %d class or id names that content blockers target", blockable)
		}
		var details struct {
			Text     string   `json:"text"`
			Observed string   `json:"observed"`
			Values   []string `json:"values"`
		}
		chromeEval(t, conn, `(window.shareObserver.disconnect(), {text: document.querySelector('.msc-dialog').innerText, observed: window.shareOpeningText.join("\n"), values: [...document.querySelectorAll('.msc-dialog .msc-copy-value')].map(e => e.textContent)})`, &details)
		if strings.Contains(details.Text+details.Observed, "Opening a Cloudflare tunnel…") || len(details.Values) != 2 {
			t.Fatalf("unexpected share dialog: %+v", details)
		}
		creds := shareCredentials{URL: details.Values[0], Password: details.Values[1]}
		checkLocalShare(t, creds)
		clickShareButton(t, conn, "Done")
		return creds
	}
	live := create(shareNote)
	create("second share")
	chromeEval(t, conn, `(() => { const e = [...document.querySelectorAll('nav[aria-label="Workspace"] a')].find(x => x.textContent.trim().startsWith('Shares')); if (!e) throw new Error('missing Shares navigation'); e.click() })()`, nil)
	waitForPageText(t, conn, "Live and recent single-use links")
	var rows int
	chromeEval(t, conn, `document.querySelectorAll('.msc-list-row').length`, &rows)
	if rows != 2 {
		t.Fatalf("expected two shares, got %d", rows)
	}
	click(`.msc-list-row button[data-variant="destructive"]`)
	waitForPageText(t, conn, "You canceled the share.")
	var rowStates []string
	chromeEval(t, conn, `[...document.querySelectorAll('.msc-list-row')].map(e => e.innerText)`, &rowStates)
	if len(rowStates) != 2 || !slices.ContainsFunc(rowStates, func(s string) bool { return strings.Contains(s, "Waiting") && strings.Contains(s, "Copy link") }) || !slices.ContainsFunc(rowStates, func(s string) bool {
		return strings.Contains(s, "You canceled the share.") && !strings.Contains(s, "Cancel share")
	}) {
		t.Fatalf("unexpected share rows after cancellation: %q", rowStates)
	}
	clickShareButton(t, conn, "Receive a link")
	typeText(".receive-link-input", live.URL)
	clickShareButton(t, conn, "Continue")
	waitForPageText(t, conn, "3 attempts left.")
	typeText(`.receive-dialog input[type=password]`, "incorrect-password")
	clickShareButton(t, conn, "Receive secret")
	waitForPageText(t, conn, "2 attempts left.")
	var errorText string
	chromeEval(t, conn, `document.querySelector('.receive-dialog .form-error')?.innerText ?? ''`, &errorText)
	if !strings.Contains(strings.ToLower(errorText), "wrong password") {
		t.Fatalf("wrong-password error missing: %q", errorText)
	}
	typeText(`.receive-dialog input[type=password]`, live.Password)
	typeText(`.receive-dialog input[placeholder="Sender’s name"]`, "WEB_RECEIVED")
	clickShareButton(t, conn, "Receive secret")
	waitForPageText(t, conn, "Saved WEB_RECEIVED")
	clickShareButton(t, conn, "Done")
	chromeEval(t, conn, `(() => { const e = [...document.querySelectorAll('nav[aria-label="Workspace"] a')].find(x => x.textContent.trim() === 'Secrets'); if (!e) throw new Error('missing Secrets navigation'); e.click() })()`, nil)
	waitForPageText(t, conn, "WEB_RECEIVED")
	if value := h.check("", 1, revealReason("WEB_RECEIVED"), "show", "WEB_RECEIVED"); value != shareValue {
		t.Errorf("saved value = %q, want %q", value, shareValue)
	}
}

func TestPShareBundleCLI(t *testing.T) {
	h := newHarness(t)
	h.check("", 0, "", "add", bundleAlpha, alphaVal)
	h.check("", 0, "", "add", bundleBeta, betaVal)
	h.check("", 1, "change unlock policy of "+always+" to 1h", "env", "policy", "--unlock", "1h")
	h.check("", 1, "unlock "+always+" for 1h (reads only)", "unlock")
	if got := h.check("", 0, "", "show", bundleAlpha); got != alphaVal {
		t.Fatalf("timed unlock did not serve %s: %q", bundleAlpha, got)
	}

	h.step("two_keys_one_forced_prompt_and_dotenv_receive", func(t *testing.T) {
		if got := h.check("", 0, "", "show", bundleBeta); got != betaVal {
			t.Fatalf("unlock lapsed before share: %q", got)
		}
		s := h.startShareCmd(bundleMultiReason, "share", bundleAlpha, bundleBeta, "--tunnel", "none")
		if !s.running() {
			t.Fatal("share exited before receive")
		}
		before := h.count()
		r := h.run(s.Password+"\n", "receive", "--allow-local", s.URL)
		if r.err != nil || r.out != bundleDotenv() || strings.TrimSpace(r.stderr) != "Received 2 secrets" {
			t.Fatalf("receive bundle: err=%v stdout=%q stderr=%q", r.err, r.out, r.stderr)
		}
		if got := h.count() - before; got != 0 {
			t.Fatalf("receive prompted %d times", got)
		}
		s.wait("")
		stderr := s.stderr.String()
		if !strings.Contains(stderr, "Sharing 2 secrets from "+always) || strings.Contains(stderr, "Sharing all") ||
			strings.Contains(stderr, alphaVal) || strings.Contains(stderr, betaVal) {
			t.Fatalf("share stderr: %q", stderr)
		}
		s.checkPortClosed()
	})

	h.step("all_conflict_releases_then_overwrite", func(t *testing.T) {
		if got := h.check("", 0, "", "show", bundleAlpha); got != alphaVal {
			t.Fatalf("unlock lapsed before --all: %q", got)
		}
		h.check("", 0, "", "env", "add", "inbox")
		h.check("", 0, "", "-e", "inbox", "add", bundleBeta, oldBeta)

		s := h.startShareCmd(bundleAllReason, "share", "--all", "--tunnel", "none")
		before := h.count()
		r := h.run(s.Password+"\n", "-e", "inbox", "receive", "--allow-local", s.URL, "--save")
		if r.err == nil || r.out != "" || !strings.Contains(r.stderr, "Not saved; secrets already exist in "+inboxEnv+": "+bundleBeta) ||
			!strings.Contains(r.stderr, "--overwrite") ||
			strings.Contains(r.out+r.stderr, alphaVal) || strings.Contains(r.out+r.stderr, betaVal) || strings.Contains(r.out+r.stderr, oldBeta) ||
			strings.Contains(r.stderr, "destroyed") || strings.Contains(r.stderr, "burned") {
			t.Fatalf("conflict receive: err=%v stdout=%q stderr=%q", r.err, r.out, r.stderr)
		}
		if got := h.count() - before; got != 0 {
			t.Fatalf("conflict receive prompted %d times: %+v", got, h.entries()[before:])
		}
		if !s.running() {
			t.Fatal("conflicting save closed the share")
		}
		claimed, attempts := s.meta()
		if claimed || attempts != 5 {
			t.Fatalf("share after released conflict: claimed=%v attempts=%d", claimed, attempts)
		}
		if got := h.check("", 0, "", "-e", "inbox", "ls"); got != bundleBeta+"\n" {
			t.Fatalf("inbox after rejected save: %q", got)
		}
		if got := h.check("", 1, `reveal secret "BUNDLE_BETA" from `+inboxEnv, "-e", "inbox", "show", bundleBeta); got != oldBeta {
			t.Fatalf("colliding value changed: %q", got)
		}

		before = h.count()
		r = h.run(s.Password+"\n", "-e", "inbox", "receive", "--allow-local", s.URL, "--save", "--overwrite")
		wantSaved := "Saved 2 secrets to " + inboxEnv + ": " + bundleAlpha + ", " + bundleBeta
		if r.err != nil || r.out != "" || !strings.Contains(r.stderr, wantSaved) ||
			strings.Contains(r.out+r.stderr, alphaVal) || strings.Contains(r.out+r.stderr, betaVal) {
			t.Fatalf("overwrite receive: err=%v stdout=%q stderr=%q", r.err, r.out, r.stderr)
		}
		h.expectPrompts([]string{"receive", "--save", "--overwrite"}, before, h.entries(), 1, "overwrite 1 secret in "+inboxEnv)
		s.wait("")
		stderr := s.stderr.String()
		if !strings.Contains(stderr, "Sharing all 2 secrets from "+always) || strings.Contains(stderr, alphaVal) || strings.Contains(stderr, betaVal) ||
			strings.Contains(stderr, "destroyed") {
			t.Fatalf("share stderr: %q", stderr)
		}
		if got := h.check("", 0, "", "-e", "inbox", "ls"); got != bundleAlpha+"\n"+bundleBeta+"\n" {
			t.Fatalf("inbox after overwrite: %q", got)
		}
		if got := h.check("", 1, `reveal secret "BUNDLE_ALPHA" from `+inboxEnv, "-e", "inbox", "show", bundleAlpha); got != alphaVal {
			t.Fatalf("saved %s = %q", bundleAlpha, got)
		}
		if got := h.check("", 1, `reveal secret "BUNDLE_BETA" from `+inboxEnv, "-e", "inbox", "show", bundleBeta); got != betaVal {
			t.Fatalf("overwritten %s = %q", bundleBeta, got)
		}
		if got := h.check("", 0, "", "show", bundleAlpha); got != alphaVal {
			t.Fatalf("source %s changed: %q", bundleAlpha, got)
		}
		s.checkPortClosed()
	})
}

func TestQShareBundleRecipientChrome(t *testing.T) {
	chrome := findChrome()
	if chrome == "" {
		t.Skip("Google Chrome is not installed")
	}
	h := newHarness(t)
	h.check("", 0, "", "add", bundleAlpha, alphaVal)
	h.check("", 0, "", "add", bundleBeta, betaVal)
	conn := startChrome(t, chrome)
	chromeCall(t, conn, "Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": `
		window.shareCSPViolations = []
		document.addEventListener('securitypolicyviolation', event => {
			window.shareCSPViolations.push(event.violatedDirective + ': ' + event.blockedURI)
		})
	`})

	s := h.startShareCmd(bundleAllReason, "share", "--all", "--tunnel", "none", "--note", bundleNote)
	page := *s.url
	page.Path += "/"
	page.Fragment = ""
	withSlash := *s.url
	withSlash.Path += "/"
	chromeCall(t, conn, "Page.navigate", map[string]any{"url": withSlash.String()})
	waitForPageText(t, conn, "Reveal secret")
	var href string
	chromeEval(t, conn, "location.href", &href)
	if href != page.String() {
		t.Error("recipient page did not remove the key fragment from location.href")
	}

	checkRecipientNotBlockable(t, conn, "bundle ready")
	simulateContentBlocker(t, conn)
	checkRecipientNotBlockable(t, conn, "bundle ready with content blocker")
	chromeEval(t, conn, `document.querySelector('input[type=password]').focus()`, nil)
	chromeEval(t, conn, `document.querySelector('input[type=password]').select()`, nil)
	chromeCall(t, conn, "Input.insertText", map[string]any{"text": s.Password})
	clickExact(t, conn, "Reveal secret")
	waitForPageText(t, conn, bundleNote)
	waitForPageText(t, conn, "Link closed. Copy before leaving.")

	var presented struct {
		Title   string   `json:"title"`
		Badge   string   `json:"badge"`
		Note    string   `json:"note"`
		Names   []string `json:"names"`
		Values  []string `json:"values"`
		Buttons []string `json:"buttons"`
	}
	chromeEval(t, conn, `({
		title: document.querySelector('h1').innerText,
		badge: document.querySelector('.msr-badge')?.innerText ?? '',
		note: document.querySelector('.msr-note')?.innerText ?? '',
		names: [...document.querySelectorAll('.msr-secret-name')].map(e => e.textContent),
		values: [...document.querySelectorAll('.msr-secret-value')].map(e => e.textContent),
		buttons: [...document.querySelectorAll('button')].map(e => e.textContent.trim()),
	})`, &presented)
	if presented.Title != always || presented.Badge != "2 secrets" || presented.Note != bundleNote ||
		!slices.Equal(presented.Names, []string{bundleAlpha, bundleBeta}) {
		t.Fatalf("bundle presentation: %+v", presented)
	}
	for _, value := range presented.Values {
		if !strings.Contains(value, "Value hidden") || strings.Contains(value, alphaVal) || strings.Contains(value, betaVal) {
			t.Fatalf("secret row leaked plaintext: %q", value)
		}
	}
	for _, label := range []string{"Reveal all", "Copy all (.env)", "Download .env", "Show", "Copy"} {
		if !slices.Contains(presented.Buttons, label) {
			t.Fatalf("bundle controls %q missing: %q", label, presented.Buttons)
		}
	}
	checkRecipientNotBlockable(t, conn, "bundle revealed with content blocker")
	dir := artifacts(t)
	saveChromeScreenshot(t, conn, filepath.Join(dir, "8-share-bundle-masked.png"))

	clickExact(t, conn, "Reveal all")
	var revealed []string
	chromeEval(t, conn, `[...document.querySelectorAll('.msr-secret-value')].map(e => e.textContent)`, &revealed)
	if !slices.Equal(revealed, []string{alphaVal, betaVal}) {
		t.Fatalf("revealed rows = %q", revealed)
	}
	saveChromeScreenshot(t, conn, filepath.Join(dir, "9-share-bundle-revealed.png"))

	clickExact(t, conn, "Download .env")
	waitForPageText(t, conn, "Downloaded.")

	t.Run("copy_dotenv", func(t *testing.T) {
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
		clickExact(t, conn, "Copy all (.env)")
		waitForPageText(t, conn, "Copied.")
		var copied string
		chromeEval(t, conn, "navigator.clipboard.readText()", &copied)
		if copied != bundleDotenv() {
			t.Errorf("clipboard = %q, want %q", copied, bundleDotenv())
		}
	})

	var violations []string
	chromeEval(t, conn, "window.shareCSPViolations", &violations)
	if len(violations) != 0 {
		t.Errorf("recipient CSP violations: %v", violations)
	}
	s.wait("")
	s.checkPortClosed()

	t.Run("blocker_named_secret", func(t *testing.T) {
		const blockerName, blockerVal = "share-button", "visible-under-blocker"
		h.check("", 0, "", "add", blockerName, blockerVal)
		sb := h.startShareCmd(bundleMultiReason, "share", bundleAlpha, blockerName, "--tunnel", "none")
		chromeCall(t, conn, "Page.navigate", map[string]any{"url": sb.URL})
		waitForPageText(t, conn, "Reveal secret")
		simulateContentBlocker(t, conn)
		chromeEval(t, conn, `document.querySelector('input[type=password]').focus()`, nil)
		chromeEval(t, conn, `document.querySelector('input[type=password]').select()`, nil)
		chromeCall(t, conn, "Input.insertText", map[string]any{"text": sb.Password})
		clickExact(t, conn, "Reveal secret")
		waitForPageText(t, conn, "Link closed. Copy before leaving.")
		checkRecipientNotBlockable(t, conn, "bundle with share-button secret")
		clickAria(t, conn, "Show "+blockerName)
		var values []string
		chromeEval(t, conn, `[...document.querySelectorAll('.msr-secret-value')].map(e => e.textContent)`, &values)
		if !slices.Contains(values, blockerVal) {
			t.Fatalf("revealed values = %q, want %q", values, blockerVal)
		}
		checkRecipientNotBlockable(t, conn, "bundle with share-button revealed")
		sb.wait("")
		sb.checkPortClosed()
	})
}

func TestRShareBundleWebUI(t *testing.T) {
	chrome := findChrome()
	if chrome == "" {
		t.Skip("Google Chrome is not installed")
	}
	h := newHarness(t)
	h.check("", 0, "", "add", bundleAlpha, alphaVal)
	h.check("", 0, "", "add", bundleBeta, betaVal)
	srv := h.startUIWithFlags("10m", []string{"--share-tunnel", "none", "-p", "default", "-e", "default"})
	conn := startChrome(t, chrome)
	chromeCall(t, conn, "Page.navigate", map[string]any{"url": srv.login})
	waitForPageText(t, conn, bundleAlpha)
	waitForPageText(t, conn, bundleBeta)

	clickCSS := func(selector string) {
		t.Helper()
		chromeEval(t, conn, fmt.Sprintf(`(() => { const e = document.querySelector(%q); if (!e || e.disabled) throw new Error('missing enabled element: ' + %q); e.click() })()`, selector, selector), nil)
	}
	typeText := func(selector, value string) {
		t.Helper()
		chromeEval(t, conn, fmt.Sprintf(`(() => { const e = document.querySelector(%q); if (!e) throw new Error('missing input'); e.focus(); e.select() })()`, selector), nil)
		chromeCall(t, conn, "Input.insertText", map[string]any{"text": value})
	}
	readShare := func(reason string) shareCredentials {
		t.Helper()
		before := h.count()
		clickExact(t, conn, "Create share")
		waitForPageText(t, conn, "Share is live.")
		h.expectPrompts([]string{"POST", "/api/shares"}, before, h.entries(), 1, reason)
		var values []string
		chromeEval(t, conn, `[...document.querySelectorAll('.msc-dialog .msc-copy-value')].map(e => e.textContent)`, &values)
		if len(values) != 2 {
			t.Fatalf("share dialog values: %q", values)
		}
		creds := shareCredentials{URL: values[0], Password: values[1]}
		checkLocalShare(t, creds)
		var opening string
		chromeEval(t, conn, `document.querySelector('.msc-dialog')?.innerText ?? ''`, &opening)
		if strings.Contains(opening, "Opening a Cloudflare tunnel…") {
			t.Fatalf("local share announced a tunnel: %q", opening)
		}
		clickExact(t, conn, "Done")
		if !waitFor(10*time.Second, func() bool {
			var open bool
			chromeEval(t, conn, `Boolean(document.querySelector('.msc-dialog'))`, &open)
			return !open
		}) {
			t.Fatal("share dialog stayed open")
		}
		return creds
	}

	clickAria(t, conn, "Select "+bundleAlpha)
	clickAria(t, conn, "Select "+bundleBeta)
	waitForPageText(t, conn, "Share selected (2)")
	clickExact(t, conn, "Share selected (2)")
	waitForPageText(t, conn, "Share 2 secrets")
	waitForPageText(t, conn, bundleAlpha+", "+bundleBeta)
	multi := readShare(bundleMultiReason)

	clickExact(t, conn, "Share environment")
	waitForPageText(t, conn, "All 2 secrets in this environment")
	whole := readShare(bundleAllReason)

	chromeEval(t, conn, `(() => { const e = [...document.querySelectorAll('nav[aria-label="Workspace"] a')].find(x => x.textContent.trim().startsWith('Shares')); if (!e) throw new Error('missing Shares navigation'); e.click() })()`, nil)
	waitForPageText(t, conn, "Live and recent single-use links")
	var rows []struct {
		Title string `json:"title"`
		Names string `json:"names"`
		Text  string `json:"text"`
	}
	chromeEval(t, conn, `[...document.querySelectorAll('.msc-list-row')].map(row => ({title: row.querySelector('h2')?.innerText ?? '', names: row.querySelector('.msc-names')?.innerText ?? '', text: row.innerText}))`, &rows)
	wantNames := bundleAlpha + ", " + bundleBeta
	var sawMulti, sawAll bool
	for _, row := range rows {
		if !strings.Contains(row.Text, "Waiting") {
			continue
		}
		switch row.Title {
		case "2 secrets":
			sawMulti = row.Names == wantNames
		case "All secrets (2)":
			sawAll = row.Names == wantNames
		}
	}
	if len(rows) != 2 || !sawMulti || !sawAll {
		t.Fatalf("share rows: %+v", rows)
	}

	openReceive := func(link string) {
		t.Helper()
		clickExact(t, conn, "Receive a link")
		waitForPageText(t, conn, "mac-secrets decrypts the secret on this Mac.")
		typeText(".receive-link-input", link)
		clickExact(t, conn, "Continue")
		waitForPageText(t, conn, "Password required.")
	}
	receiveBundle := func() {
		t.Helper()
		clickExact(t, conn, "Receive secret")
	}

	openReceive(multi.URL)
	var saveOn bool
	chromeEval(t, conn, `document.querySelector('.receive-dialog [role=switch]')?.getAttribute('aria-checked') === 'true'`, &saveOn)
	if !saveOn {
		t.Fatal("save switch did not start checked")
	}
	clickCSS(`.receive-dialog [role=switch]`)
	chromeEval(t, conn, `document.querySelector('.receive-dialog [role=switch]')?.getAttribute('aria-checked') === 'true'`, &saveOn)
	if saveOn {
		t.Fatal("save switch stayed on for view-only receive")
	}
	typeText(`.receive-dialog input[type=password]`, multi.Password)
	receiveBundle()
	waitForPageText(t, conn, "Received 2 secrets")
	waitForPageText(t, conn, "won\u2019t close this dialog")
	var viewed struct {
		Names  []string `json:"names"`
		Text   string   `json:"text"`
		Hidden int      `json:"hidden"`
	}
	chromeEval(t, conn, `({
		names: [...document.querySelectorAll('.received-secret .secret-name')].map(e => e.textContent),
		text: document.querySelector('.receive-dialog')?.innerText ?? '',
		hidden: document.querySelectorAll('.received-secret .visually-hidden').length,
	})`, &viewed)
	if !slices.Equal(viewed.Names, []string{bundleAlpha, bundleBeta}) || viewed.Hidden != 2 ||
		strings.Contains(viewed.Text, alphaVal) || strings.Contains(viewed.Text, betaVal) {
		t.Fatalf("view-only bundle: %+v", viewed)
	}
	pressEscape(t, conn)
	waitForPageText(t, conn, "Press Close and discard to dismiss. These secrets cannot be recovered once dismissed.")
	var stillOpen bool
	chromeEval(t, conn, `Boolean(document.querySelector('.receive-dialog')) && document.querySelector('.receive-dialog').innerText.includes('Received 2 secrets')`, &stillOpen)
	if !stillOpen {
		t.Fatal("Escape dismissed the unsaved bundle")
	}
	clickExact(t, conn, "Close and discard")
	if !waitFor(10*time.Second, func() bool {
		var open bool
		chromeEval(t, conn, `Boolean(document.querySelector('.receive-dialog'))`, &open)
		return !open
	}) {
		t.Fatal("Close and discard left the receive dialog open")
	}

	openReceive(whole.URL)
	chromeEval(t, conn, `document.querySelector('.receive-dialog [role=switch]')?.getAttribute('aria-checked') === 'true'`, &saveOn)
	if !saveOn {
		t.Fatal("save switch was off for the whole-environment receive")
	}
	typeText(`.receive-dialog input[type=password]`, whole.Password)
	receiveBundle()
	waitForPageText(t, conn, "The link is still active.")
	waitForPageText(t, conn, "Already in "+always)
	waitForPageText(t, conn, wantNames)
	chromeEval(t, conn, `(() => { const box = document.querySelector('.receive-conflict [role=checkbox]'); if (!box) throw new Error('missing overwrite checkbox'); box.click() })()`, nil)
	var overwrite bool
	if !waitFor(5*time.Second, func() bool {
		chromeEval(t, conn, `document.querySelector('.receive-conflict [role=checkbox]')?.getAttribute('aria-checked') === 'true'`, &overwrite)
		return overwrite
	}) {
		t.Fatal("overwrite checkbox did not check")
	}
	dir := artifacts(t)
	saveChromeScreenshot(t, conn, filepath.Join(dir, "10-share-web-conflict.png"))
	receiveBundle()
	waitForPageText(t, conn, "Saved 2 secrets")
	var saved []string
	chromeEval(t, conn, `[...document.querySelectorAll('.saved-names li')].map(e => e.textContent)`, &saved)
	if !slices.Equal(saved, []string{bundleAlpha, bundleBeta}) {
		t.Fatalf("saved names = %q", saved)
	}
	saveChromeScreenshot(t, conn, filepath.Join(dir, "11-share-web-saved.png"))
	clickExact(t, conn, "Done")

	if got := h.check("", 1, revealReason(bundleAlpha), "show", bundleAlpha); got != alphaVal {
		t.Errorf("saved %s = %q", bundleAlpha, got)
	}
	if got := h.check("", 1, revealReason(bundleBeta), "show", bundleBeta); got != betaVal {
		t.Errorf("saved %s = %q", bundleBeta, got)
	}
}
