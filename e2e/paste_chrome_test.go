//go:build e2e

package e2e

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// openChrome starts headless Chrome on url with a DevTools connection.
func openChrome(t *testing.T, chrome, url string) *ws {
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
		if json.NewDecoder(resp.Body).Decode(&targets) != nil {
			return false
		}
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
		{"Emulation.setDeviceMetricsOverride", map[string]any{"width": 1400, "height": 1000, "deviceScaleFactor": 1, "mobile": false}},
		{"Page.navigate", map[string]any{"url": url}},
	} {
		if _, err := conn.call(step.method, step.params); err != nil {
			t.Fatal(err)
		}
	}
	return conn
}

func (w *ws) screenshot(t *testing.T, png string) {
	t.Helper()
	res, err := w.call("Page.captureScreenshot", map[string]any{"format": "png"})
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
	t.Logf("screenshot %s", png)
}

const (
	jsDialogText = `(function(){var d=document.querySelector('[role=dialog]');return d?d.innerText:''})()`
	jsBodyText   = `document.body?document.body.innerText:''`
)

// until polls a JS expression's string result until it satisfies cond.
func until(t *testing.T, w *ws, what, js string, cond func(string) bool) string {
	t.Helper()
	var got string
	if !waitFor(20*time.Second, func() bool {
		got, _ = w.eval(js)
		return cond(got)
	}) {
		t.Fatalf("timed out waiting for %s; last value:\n%s", what, got)
	}
	return got
}

func contains(want string) func(string) bool {
	return func(s string) bool { return strings.Contains(s, want) }
}

// clickText clicks the first clickable element inside scope whose text is exactly text.
func clickText(t *testing.T, w *ws, scope, text string) {
	t.Helper()
	js := fmt.Sprintf(`(function(){var root=document.querySelector(%q)||document.body;var els=[].slice.call(root.querySelectorAll('button,[role=radio],[role=tab],label,a')).filter(function(x){return x.textContent.trim()===%q&&!x.disabled});if(!els.length)return 'missing';els[0].click();return 'clicked'})()`, scope, text)
	if !waitFor(10*time.Second, func() bool { got, _ := w.eval(js); return got == "clicked" }) {
		t.Fatalf("no clickable %q in %q", text, scope)
	}
}

// setText types into the first textarea in scope the way a user's edit does (a React-visible input event).
func setText(t *testing.T, w *ws, scope, text string) {
	t.Helper()
	js := fmt.Sprintf(`(function(){var ta=document.querySelector(%q+' textarea');if(!ta)return 'missing';var set=Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype,'value').set;set.call(ta,%q);ta.dispatchEvent(new Event('input',{bubbles:true}));return 'ok'})()`, scope, text)
	if got, err := w.eval(js); err != nil || got != "ok" {
		t.Fatalf("set text in %q: %q %v", scope, got, err)
	}
}

func submitState(t *testing.T, w *ws) (label string, disabled bool) {
	t.Helper()
	got, _ := w.eval(`(function(){var b=document.querySelector('[role=dialog] button[type=submit]');return b?b.textContent.trim()+'|'+b.disabled:'missing'})()`)
	label, dis, _ := strings.Cut(got, "|")
	return label, dis == "true"
}

// P: pasting several variables into the Add secret dialog, and the Import tab, in a real browser.
func TestPPasteChrome(t *testing.T) {
	chrome := findChrome()
	if chrome == "" {
		t.Skip("Google Chrome is not installed")
	}
	h := newHarness(t)
	dir := artifacts(t)
	h.check("old-access-value", 0, "", "add", "AWS_ACCESS_KEY_ID")
	srv := h.startUI("15m", "-p", "default", "-e", "default")
	w := openChrome(t, chrome, srv.login)
	until(t, w, "the secrets page", jsBodyText, contains("AWS_ACCESS_KEY_ID"))

	block := "export AWS_ACCESS_KEY_ID=AKIAEXAMPLE1234\nexport AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG\nexport AWS_REGION=eu-west-1"
	h.step("paste_switches_to_multiple_and_previews", func(t *testing.T) {
		clickText(t, w, "main", "Add secret")
		until(t, w, "the Add secret dialog", jsDialogText, contains("Add secret"))
		paste := fmt.Sprintf(`(function(){var i=document.querySelector('[role=dialog] input[placeholder^="e.g."]');if(!i)return 'missing';i.focus();var dt=new DataTransfer();dt.setData('text/plain',%q);var e=new ClipboardEvent('paste',{clipboardData:dt,bubbles:true,cancelable:true});i.dispatchEvent(e);return e.defaultPrevented?'prevented':'not prevented'})()`, block)
		if got, err := w.eval(paste); err != nil || got != "prevented" {
			t.Fatalf("paste into Name: %q %v", got, err)
		}
		text := until(t, w, "the multi-key preview", jsDialogText, contains("Save 3 secrets"))
		for _, bad := range []string{"Generate randomly", "Skip the plaintext hint", "Enter a value"} {
			if strings.Contains(text, bad) {
				t.Errorf("multiple mode still shows %q:\n%s", bad, text)
			}
		}
		rows, _ := w.eval(`[].slice.call(document.querySelectorAll('[role=dialog] .import-preview tbody tr')).map(function(r){return r.innerText.replace(/\s+/g,' ').trim()}).join('\n')`)
		for _, want := range []string{"AWS_ACCESS_KEY_ID Update 15 chars", "AWS_SECRET_ACCESS_KEY New 21 chars", "AWS_REGION New 9 chars"} {
			if !strings.Contains(rows, want) {
				t.Errorf("preview lacks row %q:\n%s", want, rows)
			}
		}
		preview, _ := w.eval(`document.querySelector('[role=dialog] .import-preview').innerHTML`)
		for _, value := range []string{"AKIAEXAMPLE1234", "wJalrXUtnFEMI", "eu-west-1"} {
			if strings.Contains(preview, value) {
				t.Errorf("the preview leaked a value %q", value)
			}
		}
		if label, disabled := submitState(t, w); label != "Save 3 secrets" || disabled {
			t.Errorf("save button %q disabled=%v", label, disabled)
		}
		w.screenshot(t, filepath.Join(dir, "4-paste-multi-key-preview.png"))
	})
	h.step("error_line_disables_save", func(t *testing.T) {
		setText(t, w, "[role=dialog]", block+"\nthis line is not valid")
		text := until(t, w, "the error row", jsDialogText, contains("can't parse"))
		if !strings.Contains(text, "1 line needs fixing") {
			t.Errorf("dialog lacks the error summary:\n%s", text)
		}
		until(t, w, "save disabled", `(function(){var b=document.querySelector('[role=dialog] button[type=submit]');return b?String(b.disabled):''})()`, contains("true"))
		w.screenshot(t, filepath.Join(dir, "5-paste-parse-error.png"))
		setText(t, w, "[role=dialog]", block)
		until(t, w, "the preview to recover", jsDialogText, contains("Save 3 secrets"))
		if _, disabled := submitState(t, w); disabled {
			t.Errorf("save is still disabled after fixing the text")
		}
	})
	h.step("single_multiple_toggle", func(t *testing.T) {
		clickText(t, w, "[role=dialog]", "Single")
		text := until(t, w, "single mode", jsDialogText, contains("Save secret"))
		if !strings.Contains(text, "Generate randomly") || strings.Contains(text, "Pasted variables") {
			t.Errorf("single mode:\n%s", text)
		}
		clickText(t, w, "[role=dialog]", "Multiple")
		until(t, w, "multiple mode", jsDialogText, contains("Pasted variables"))
		until(t, w, "the preview again", jsDialogText, contains("Save 3 secrets"))
	})
	h.step("save_adds_updates_and_prompts_once", func(t *testing.T) {
		before := h.count()
		clickText(t, w, "[role=dialog]", "Save 3 secrets")
		until(t, w, "the summary toast", jsBodyText, contains("Added 2 · Updated 1 (AWS_ACCESS_KEY_ID)"))
		h.expectPrompts([]string{"ui paste save"}, before, h.entries(), 1, "overwrite 1 secret in "+always)
		until(t, w, "the dialog to close", jsDialogText, func(s string) bool { return s == "" })
		if got := h.reveal("", 1, revealReason("AWS_REGION"), "show", "AWS_REGION"); got != "eu-west-1" {
			t.Errorf("AWS_REGION = %q", got)
		}
		if got := h.reveal("", 1, revealReason("AWS_ACCESS_KEY_ID"), "show", "AWS_ACCESS_KEY_ID"); got != "AKIAEXAMPLE1234" {
			t.Errorf("AWS_ACCESS_KEY_ID = %q", got)
		}
	})
	h.step("import_tab_requires_decisions", func(t *testing.T) {
		clickText(t, w, `nav[aria-label="Workspace"]`, "Import & export")
		until(t, w, "the transfer page", jsBodyText, contains("Reveal export"))
		clickText(t, w, "main", "Import")
		until(t, w, "the import panel", jsBodyText, contains("Add contents and the plan appears here"))
		// Focus the Contents textarea of the visible panel.
		contents := "AWS_REGION=us-east-1\nAWS_ACCESS_KEY_ID=AKIA-second\nbrand_new=1"
		js := fmt.Sprintf(`(function(){var tas=[].slice.call(document.querySelectorAll('main textarea')).filter(function(x){return x.offsetParent!==null});if(!tas.length)return 'missing';var ta=tas[0];var set=Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype,'value').set;set.call(ta,%q);ta.dispatchEvent(new Event('input',{bubbles:true}));return 'ok'})()`, contents)
		if got, err := w.eval(js); err != nil || got != "ok" {
			t.Fatalf("type contents: %q %v", got, err)
		}
		until(t, w, "the import plan", jsBodyText, contains("2 to decide"))
		btn := `(function(){var b=[].slice.call(document.querySelectorAll('main button')).filter(function(x){return x.textContent.indexOf('Import into')===0})[0];return b?String(b.disabled):'missing'})()`
		if got, _ := w.eval(btn); got != "true" {
			t.Errorf("Import button disabled = %q before any decision, want true", got)
		}
		if got, _ := w.eval(`(function(){var s=document.querySelector('main .preview-scroll');return s&&s.scrollWidth>s.clientWidth+1?'clipped '+s.scrollWidth+'>'+s.clientWidth:'fits'})()`); got != "fits" {
			t.Errorf("the Import plan table overflows its panel: %s", got)
		}
		w.screenshot(t, filepath.Join(dir, "6-import-tab-undecided.png"))
		clickText(t, w, "main", "Skip all")
		until(t, w, "the plan to be ready", jsBodyText, contains("Ready"))
		if got, _ := w.eval(btn); got != "false" {
			t.Errorf("Import button disabled = %q after Skip all, want false", got)
		}
		clickText(t, w, "main", "Update all")
		until(t, w, "ready after Update all", jsBodyText, contains("Ready"))
		w.screenshot(t, filepath.Join(dir, "7-import-tab-ready.png"))
		before := h.count()
		clickText(t, w, "main", "Import into default")
		until(t, w, "the import summary", jsBodyText, contains("Added 1 · Updated 2"))
		h.expectPrompts([]string{"ui import tab"}, before, h.entries(), 1, "overwrite 2 secrets in "+always)
		if got := h.reveal("", 1, revealReason("brand_new"), "show", "brand_new"); got != "1" {
			t.Errorf("brand_new = %q", got)
		}
	})
	h.step("activity_shows_via_badges", func(t *testing.T) {
		clickText(t, w, `nav[aria-label="Workspace"]`, "Activity")
		text := until(t, w, "activity events", jsBodyText, contains("via paste"))
		if !strings.Contains(text, "via import") {
			t.Errorf("activity lacks 'via import':\n%s", text)
		}
		w.screenshot(t, filepath.Join(dir, "8-activity-via.png"))
	})
	h.step("audit_reveals", h.auditRevealsStep)
}
