//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type server struct {
	h      *harness
	cmd    *exec.Cmd
	login  string
	base   string
	exited chan struct{} // closed when the process has been reaped
	err    error
	mu     sync.Mutex
	log    bytes.Buffer
}

// startUI runs `mac-secrets <global...> ui --no-open --port 0 --idle-timeout <idle>`
// and parses the login URL from stderr. The process uses the harness's current
// auth mode for its whole life.
func (h *harness) startUI(idle string, global ...string) *server {
	h.t.Helper()
	args := append(append([]string{}, global...), "ui", "--no-open", "--port", "0", "--idle-timeout", idle)
	c := exec.Command(binary, args...)
	c.Env = h.env()
	stderr, err := c.StderrPipe()
	if err != nil {
		h.t.Fatal(err)
	}
	c.Stdout = io.Discard
	if err := c.Start(); err != nil {
		h.t.Fatal(err)
	}
	s := &server{h: h, cmd: c, exited: make(chan struct{})}
	h.t.Cleanup(s.stop)
	go func() { s.err = c.Wait(); close(s.exited) }()
	lines := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		first := true
		for sc.Scan() {
			line := sc.Text()
			s.mu.Lock()
			s.log.WriteString(line + "\n")
			s.mu.Unlock()
			if first && strings.HasPrefix(line, "http://127.0.0.1:") {
				first = false
				lines <- line
			}
		}
	}()
	select {
	case line := <-lines:
		s.login = line
	case <-s.exited:
		h.t.Fatalf("ui exited before printing a login URL: %v\n%s", s.err, s.stderr())
	case <-time.After(20 * time.Second):
		h.t.Fatalf("no login URL after 20s:\n%s", s.stderr())
	}
	u, err := url.Parse(s.login)
	if err != nil || u.Path != "/login" || u.Query().Get("token") == "" {
		h.t.Fatalf("login URL %q", s.login)
	}
	s.base = u.Scheme + "://" + u.Host
	return s
}

func (s *server) stderr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.log.String()
}

func (s *server) stop() {
	select {
	case <-s.exited:
		return
	default:
	}
	s.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-s.exited:
	case <-time.After(5 * time.Second):
		s.cmd.Process.Kill()
		<-s.exited
	}
}

type api struct {
	h    *harness
	base string
	hc   *http.Client
	csrf string
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// client returns a cookie-keeping client that logs in with the (single-use) token.
func (s *server) client() *api {
	s.h.t.Helper()
	jar, _ := cookiejar.New(nil)
	a := &api{h: s.h, base: s.base, hc: &http.Client{Jar: jar, CheckRedirect: noRedirect, Timeout: 60 * time.Second}}
	resp, err := a.hc.Get(s.login)
	if err != nil {
		s.h.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		s.h.t.Fatalf("login status %d", resp.StatusCode)
	}
	var session struct {
		CSRF string `json:"csrf_token"`
	}
	if st := a.do("GET", "/api/session", nil, &session); st != 200 || session.CSRF == "" {
		s.h.t.Fatalf("session: %d %+v", st, session)
	}
	a.csrf = session.CSRF
	return a
}

// do sends a JSON request with the Origin, CSRF token and content type the page uses.
func (a *api) do(method, path string, body any, out any) int {
	a.h.t.Helper()
	status, _ := a.doRaw(method, path, body, out, nil)
	return status
}

func (a *api) doRaw(method, path string, body any, out any, mutate func(*http.Request)) (int, []byte) {
	a.h.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			a.h.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, a.base+path, rd)
	if err != nil {
		a.h.t.Fatal(err)
	}
	if method != "GET" {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", a.base)
		req.Header.Set("X-CSRF-Token", a.csrf)
	}
	if mutate != nil {
		mutate(req)
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		a.h.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil && resp.StatusCode == 200 {
		if err := json.Unmarshal(raw, out); err != nil {
			a.h.t.Fatalf("%s %s: bad JSON %q: %v", method, path, raw, err)
		}
	}
	return resp.StatusCode, raw
}

// expect sends a request and requires a status and a number of fake prompts.
func (a *api) expect(status, prompts int, reason, method, path string, body any, out any) []byte {
	a.h.t.Helper()
	before := a.h.count()
	got, raw := a.doRaw(method, path, body, out, nil)
	if got != status {
		a.h.t.Errorf("%s %s: status %d want %d: %s", method, path, got, status, raw)
	}
	a.h.expectPrompts([]string{method, path}, before, a.h.entries(), prompts, reason)
	return raw
}

type envView struct {
	Project          string     `json:"project"`
	Name             string     `json:"name"`
	UnlockTTLSeconds int        `json:"unlock_ttl_seconds"`
	UnlockedUntil    *time.Time `json:"unlocked_until"`
}

func (a *api) env(project, name string) envView {
	a.h.t.Helper()
	var envs []envView
	if st := a.do("GET", "/api/environments?project="+url.QueryEscape(project), nil, &envs); st != 200 {
		a.h.t.Fatalf("list environments: %d", st)
	}
	for _, e := range envs {
		if e.Name == name {
			return e
		}
	}
	a.h.t.Fatalf("environment %s/%s not listed: %+v", project, name, envs)
	return envView{}
}

type sel map[string]any

func with(s sel, kv ...any) sel {
	out := sel{}
	for k, v := range s {
		out[k] = v
	}
	for i := 0; i < len(kv); i += 2 {
		out[kv[i].(string)] = kv[i+1]
	}
	return out
}

// J: the web UI over HTTP.
func TestJWebUI(t *testing.T) {
	h := newHarness(t)
	srv := h.startUI("10m")
	def := sel{"project": "default", "env": "default"}
	timed := sel{"project": "default", "env": "timed"}
	var c *api

	h.step("single_use_login_and_request_checks", func(t *testing.T) {
		raw := &http.Client{CheckRedirect: noRedirect, Timeout: 30 * time.Second}
		// Wrong Host, before and after login: 421.
		req, _ := http.NewRequest("GET", srv.base+"/api/session", nil)
		req.Host = "evil.example"
		resp, err := raw.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 421 {
			t.Errorf("wrong Host: %d, want 421", resp.StatusCode)
		}
		if resp, err = raw.Get(srv.base + "/api/status"); err != nil || resp.StatusCode != 401 {
			t.Errorf("unauthenticated API: %v %v", resp, err)
		} else {
			resp.Body.Close()
		}
		// Single-use login: 303 with a strict HttpOnly cookie, then 401.
		jar, _ := cookiejar.New(nil)
		first := &http.Client{Jar: jar, CheckRedirect: noRedirect, Timeout: 30 * time.Second}
		resp, err = first.Get(srv.login)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
			t.Errorf("first login: %d Location %q", resp.StatusCode, resp.Header.Get("Location"))
		}
		set := resp.Header.Get("Set-Cookie")
		if !strings.Contains(set, "HttpOnly") || !strings.Contains(set, "SameSite=Strict") {
			t.Errorf("cookie attributes: %q", set)
		}
		if resp, err = raw.Get(srv.login); err != nil || resp.StatusCode != 401 {
			t.Errorf("second login: %v %v", resp, err)
		} else {
			resp.Body.Close()
		}
		// Use the cookie from the first login for the rest.
		c = &api{h: h, base: srv.base, hc: first}
		var session struct {
			CSRF string `json:"csrf_token"`
		}
		if st := c.do("GET", "/api/session", nil, &session); st != 200 {
			t.Fatalf("session: %d", st)
		}
		c.csrf = session.CSRF

		// Security headers on the page and the API.
		for _, path := range []string{"/", "/api/status"} {
			resp, err := first.Get(srv.base + path)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			csp := resp.Header.Get("Content-Security-Policy")
			if !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe-inline") {
				t.Errorf("%s CSP: %q", path, csp)
			}
			if resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
				t.Errorf("%s headers: %v", path, resp.Header)
			}
			if resp.StatusCode != 200 {
				t.Errorf("%s: %d", path, resp.StatusCode)
			}
		}
		// Mutations without the right Origin / CSRF / content type are refused and change nothing.
		body := sel{"name": "BLOCKED", "value": "x"}
		for name, mutate := range map[string]func(*http.Request){
			"foreign origin":      func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") },
			"missing origin":      func(r *http.Request) { r.Header.Del("Origin") },
			"missing csrf":        func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
			"wrong csrf":          func(r *http.Request) { r.Header.Set("X-CSRF-Token", strings.Repeat("0", 64)) },
			"form content type":   func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") },
			"foreign host":        func(r *http.Request) { r.Host = "evil.example" },
			"localhost rebinding": func(r *http.Request) { r.Host = "attacker.test:" + strings.Split(srv.base, ":")[2] },
		} {
			want := 403
			if name == "form content type" {
				want = 415
			}
			if name == "foreign host" || name == "localhost rebinding" {
				want = 421
			}
			if st, raw := c.doRaw("POST", "/api/secrets", body, nil, mutate); st != want {
				t.Errorf("%s: status %d want %d: %s", name, st, want, raw)
			}
		}
		if got := h.check("", 0, "", "ls"); got != "" {
			t.Errorf("a refused request stored a secret: %q", got)
		}
	})
	if c == nil {
		t.Fatal("login did not complete")
	}

	h.step("secret_crud", func(t *testing.T) {
		var created map[string]bool
		c.expect(200, 0, "", "POST", "/api/secrets", with(def, "name", "A", "value", "alpha"), &created)
		if !created["created"] {
			t.Errorf("created = %v", created)
		}
		c.expect(409, 0, "", "POST", "/api/secrets", with(def, "name", "A", "value", "again"), nil)
		c.expect(200, 0, "", "POST", "/api/secrets", with(def, "name", "G", "generate", true, "length", 24), nil)
		c.expect(200, 0, "", "POST", "/api/secrets/set", with(def, "name", "S", "value", "new-set"), nil)
		c.expect(200, 1, updateReason("S"), "POST", "/api/secrets/set", with(def, "name", "S", "value", "set-again"), nil)
		c.expect(200, 1, updateReason("A"), "PUT", "/api/secrets", with(def, "name", "A", "value", "alpha2"), nil)
		c.expect(200, 1, `rename secret "S" to "T" in `+always, "POST", "/api/secrets/rename", with(def, "name", "S", "new_name", "T"), nil)
		var secrets []struct {
			Name string `json:"name"`
		}
		c.expect(200, 0, "", "GET", "/api/secrets?project=default&env=default", nil, &secrets)
		names := ""
		for _, s := range secrets {
			names += s.Name + " "
		}
		if names != "A G T " {
			t.Errorf("secrets listed: %q", names)
		}
		c.expect(200, 1, `remove secret "T" from `+always, "POST", "/api/secrets/remove", with(def, "names", []string{"T"}), nil)
		c.expect(404, 0, "", "POST", "/api/reveal", with(def, "names", []string{"T"}), nil)
		// Import: dry run and new keys are silent, overwrite prompts once.
		c.expect(200, 0, "", "POST", "/api/import", with(def, "text", "N=1\nA=over\n", "format", "dotenv", "dry_run", true, "overwrite", true), nil)
		c.expect(200, 0, "", "POST", "/api/import", with(def, "text", "N=1\n", "format", "dotenv"), nil)
		c.expect(200, 1, "overwrite 1 secret in "+always, "POST", "/api/import", with(def, "text", "A=alpha\n", "format", "dotenv", "overwrite", true), nil)
		// The CLI sees what the UI wrote.
		if got := h.reveal("", 1, revealReason("A"), "show", "A"); got != "alpha" {
			t.Errorf("CLI show A = %q", got)
		}
	})

	h.step("reveal_copy_export_one_prompt_each", func(t *testing.T) {
		var vals map[string]string
		c.expect(200, 1, revealReason("A"), "POST", "/api/reveal", with(def, "names", []string{"A"}), &vals)
		if vals["A"] != "alpha" {
			t.Errorf("reveal = %v", vals)
		}
		h.reveals++
		sentinel(t)
		var copied map[string]string
		c.expect(200, 1, `copy secret "A" from `+always, "POST", "/api/copy", with(def, "name", "A", "clear_after", "0"), &copied)
		h.reveals++
		if got := clip(t); got != "alpha" {
			t.Errorf("clipboard after UI copy = %q", got)
		}
		var exported struct {
			Text string `json:"text"`
		}
		c.expect(200, 1, "export 2 secrets from "+always, "POST", "/api/export", with(def, "format", "dotenv", "names", []string{"A", "N"}), &exported)
		h.reveals += 2
		if exported.Text != "A='alpha'\nN='1'\n" {
			t.Errorf("export text = %q", exported.Text)
		}
		// Audit trail: ui-show / ui-copy / ui-export.
		var events []struct{ Action, Detail string }
		c.expect(200, 0, "", "GET", "/api/history?all=true&limit=0&action=reveal", nil, &events)
		seen := map[string]int{}
		for _, e := range events {
			seen[e.Detail]++
		}
		if seen["ui-show"] != 1 || seen["ui-copy"] != 1 || seen["ui-export"] != 2 || seen["show"] != 1 {
			t.Errorf("reveal event details: %v", seen)
		}
	})

	h.step("policy_unlock_lock", func(t *testing.T) {
		c.expect(200, 0, "", "POST", "/api/environments", sel{"project": "default", "name": "timed"}, nil)
		c.expect(200, 0, "", "POST", "/api/secrets", with(timed, "name", "T", "value", "timed-value"), nil)
		var info envView
		c.expect(200, 1, "change unlock policy of default/timed to 4h", "POST", "/api/environments/policy", with(timed, "unlock", "timed"), &info)
		if info.UnlockTTLSeconds != 14400 {
			t.Errorf("timed policy = %d seconds, want 14400", info.UnlockTTLSeconds)
		}
		if got := c.env("default", "timed").UnlockTTLSeconds; got != 14400 {
			t.Errorf("listed unlock_ttl_seconds = %d", got)
		}
		// 1m policy so that explicit-unlock bounds can be tested.
		c.expect(200, 1, "change unlock policy of default/timed to 1m", "POST", "/api/environments/policy", with(timed, "unlock", "1m"), nil)
		var vals map[string]string
		c.expect(200, 1, "unlock default/timed for 1m (reads only)", "POST", "/api/reveal", with(timed, "names", []string{"T"}), &vals)
		h.reveals++
		if vals["T"] != "timed-value" {
			t.Errorf("timed reveal = %v", vals)
		}
		c.expect(200, 0, "", "POST", "/api/reveal", with(timed, "names", []string{"T"}), &vals)
		h.reveals++
		if c.env("default", "timed").UnlockedUntil == nil {
			t.Errorf("timed env should list an unlocked_until")
		}
		c.expect(400, 0, "", "POST", "/api/environments/unlock", with(timed, "for", "30s"), nil)
		c.expect(400, 0, "", "POST", "/api/environments/unlock", with(timed, "for", "2m"), nil)
		c.expect(200, 1, "unlock default/timed for 1m (reads only)", "POST", "/api/environments/unlock", with(timed, "for", "1m"), nil)
		c.expect(200, 1, `update secret "T" in default/timed`, "PUT", "/api/secrets", with(timed, "name", "T", "value", "timed-two"), nil)
		var locked struct {
			Locked []string `json:"locked"`
		}
		c.expect(200, 0, "", "POST", "/api/environments/lock", timed, &locked)
		if len(locked.Locked) != 1 || locked.Locked[0] != "default/timed" {
			t.Errorf("lock result %v", locked)
		}
		if c.env("default", "timed").UnlockedUntil != nil {
			t.Errorf("still unlocked after lock")
		}
		c.expect(200, 1, "unlock default/timed for 1m (reads only)", "POST", "/api/reveal", with(timed, "names", []string{"T"}), &vals)
		h.reveals++
		c.expect(200, 1, "change unlock policy of default/default to 1m", "POST", "/api/environments/policy", with(def, "unlock", "1m"), nil)
		c.expect(200, 1, "unlock default/default for 1m (reads only)", "POST", "/api/environments/unlock", def, nil)
		c.expect(200, 0, "", "POST", "/api/environments/lock", sel{"all": true}, &locked)
		if len(locked.Locked) != 2 {
			t.Errorf("lock all locked %v", locked.Locked)
		}
		c.expect(400, 0, "", "POST", "/api/environments/lock", sel{"all": true, "project": "default"}, nil)
		if c.env("default", "timed").UnlockedUntil != nil || c.env("default", "default").UnlockedUntil != nil {
			t.Errorf("environments still unlocked after lock all")
		}
		c.expect(200, 1, "change unlock policy of default/default to always", "POST", "/api/environments/policy", with(def, "unlock", "always"), nil)
	})
	h.step("audit_reveals", h.auditRevealsStep)

	h.step("paste_and_import_previews", func(t *testing.T) {
		pe := sel{"project": "default", "env": "pasteenv"}
		c.expect(200, 0, "", "POST", "/api/environments", sel{"project": "default", "name": "pasteenv"}, nil)
		c.expect(200, 0, "", "POST", "/api/secrets", with(pe, "name", "AWS_ACCESS_KEY_ID", "value", "old-access"), nil)
		c.expect(200, 0, "", "POST", "/api/secrets", with(pe, "name", "KEEP", "value", "keep-old"), nil)
		type row struct {
			Line            int
			Key, Written    string
			Status          string
			Length          int
			Error, Decision string
		}
		type importResp struct {
			Added, Updated, Skipped, Undecided []string
			Rows                               []row
			DryRun                             bool `json:"dry_run"`
		}
		batch := "export AWS_ACCESS_KEY_ID=AKIA1234\n" +
			"set AWS_REGION=eu-west-1\n" +
			"$Env:PS_VAR=\"powershell\"\n" +
			"set -gx FISH_VAR fishval\n" +
			"[default]\n" +
			"aws_secret_access_key = s3cr3tvalue\n" +
			"KEEP=keep-new\n"
		var dry importResp
		c.expect(200, 0, "", "POST", "/api/import", with(pe, "text", batch, "format", "env", "dry_run", true, "source", "paste"), &dry)
		want := map[string]struct {
			status string
			length int
		}{"AWS_ACCESS_KEY_ID": {"update", 8}, "AWS_REGION": {"new", 9}, "PS_VAR": {"new", 10}, "FISH_VAR": {"new", 7}, "aws_secret_access_key": {"new", 11}, "KEEP": {"update", 8}}
		if len(dry.Rows) != len(want) || !dry.DryRun {
			t.Fatalf("dry-run rows: %+v", dry)
		}
		for _, r := range dry.Rows {
			if w, ok := want[r.Key]; !ok || r.Status != w.status || r.Length != w.length {
				t.Errorf("row %+v, want %+v", r, w)
			}
		}
		if len(dry.Undecided) != 2 {
			t.Errorf("undecided = %v, want the two existing keys", dry.Undecided)
		}
		// Uppercase recomputes keys and statuses.
		var up importResp
		c.expect(200, 0, "", "POST", "/api/import", with(pe, "text", batch, "format", "env", "dry_run", true, "source", "paste", "uppercase_keys", []string{"aws_secret_access_key"}), &up)
		found := false
		for _, r := range up.Rows {
			if r.Written == "aws_secret_access_key" && r.Key == "AWS_SECRET_ACCESS_KEY" {
				found = true
			}
		}
		if !found {
			t.Errorf("uppercase_keys did not rename the row: %+v", up.Rows)
		}
		// A parse error row is previewed, but a real run refuses.
		bad := "OK=1\nthis is not valid\n"
		var badDry importResp
		c.expect(200, 0, "", "POST", "/api/import", with(pe, "text", bad, "format", "env", "dry_run", true, "source", "paste"), &badDry)
		errRows := 0
		for _, r := range badDry.Rows {
			if r.Status == "error" {
				errRows++
				if !strings.Contains(r.Error, "can't parse") || r.Line != 2 {
					t.Errorf("error row %+v", r)
				}
			}
		}
		if errRows != 1 {
			t.Errorf("error rows = %d: %+v", errRows, badDry.Rows)
		}
		c.expect(400, 0, "", "POST", "/api/import", with(pe, "text", bad, "format", "env", "source", "paste"), nil)
		// Import-tab style: undecided keys make a real run fail and write nothing.
		if st, raw := c.doRaw("POST", "/api/import", with(pe, "text", batch, "format", "env", "source", "import"), nil, nil); st < 400 || !strings.Contains(string(raw), "existing keys would be overwritten") {
			t.Errorf("undecided real run: %d %s", st, raw)
		}
		var secrets []struct {
			Name string `json:"name"`
		}
		c.expect(200, 0, "", "GET", "/api/secrets?project=default&env=pasteenv", nil, &secrets)
		if len(secrets) != 2 {
			t.Errorf("a failed import stored something: %+v", secrets)
		}
		// One update means one prompt; skipped KEEP keeps its old value.
		var applied importResp
		c.expect(200, 1, "overwrite 1 secret in default/pasteenv", "POST", "/api/import", with(pe, "text", batch, "format", "env", "source", "paste", "update", []string{"AWS_ACCESS_KEY_ID"}, "skip", []string{"KEEP"}), &applied)
		if len(applied.Added) != 4 || len(applied.Updated) != 1 || len(applied.Skipped) != 1 {
			t.Errorf("applied = %+v", applied)
		}
		var vals map[string]string
		if st := c.do("POST", "/api/reveal", with(pe, "names", []string{"AWS_ACCESS_KEY_ID", "KEEP", "aws_secret_access_key", "FISH_VAR", "PS_VAR"}), &vals); st != 200 {
			t.Fatalf("reveal: %d", st)
		}
		for k, v := range map[string]string{"AWS_ACCESS_KEY_ID": "AKIA1234", "KEEP": "keep-old", "aws_secret_access_key": "s3cr3tvalue", "FISH_VAR": "fishval", "PS_VAR": "powershell"} {
			if vals[k] != v {
				t.Errorf("%s = %q, want %q", k, vals[k], v)
			}
		}
		h.reveals += 5
		// An all-new batch never prompts.
		var fresh importResp
		c.expect(200, 0, "", "POST", "/api/import", with(pe, "text", "export N1=a\nexport N2=b\n", "format", "env", "source", "paste"), &fresh)
		if len(fresh.Added) != 2 || len(fresh.Updated) != 0 {
			t.Errorf("fresh = %+v", fresh)
		}
		// Events carry the source.
		var events []struct{ Action, Secret, Detail string }
		c.expect(200, 0, "", "GET", "/api/history?project=default&env=pasteenv&limit=0", nil, &events)
		via := map[string]string{}
		for _, e := range events {
			if strings.HasPrefix(e.Action, "secret.") && e.Detail == "via paste" {
				via[e.Secret] = e.Action
			}
		}
		for _, k := range []string{"AWS_ACCESS_KEY_ID", "FISH_VAR", "N1", "N2"} {
			if via[k] == "" {
				t.Errorf("no 'via paste' event for %s: %+v", k, events)
			}
		}
		if via["KEEP"] != "" {
			t.Errorf("skipped KEEP has a via paste event")
		}
	})

	h.step("deny_mode_changes_nothing", func(t *testing.T) {
		snapshot := func() string {
			var b strings.Builder
			for _, args := range [][]string{{"history", "--all", "-n", "0"}, {"ls", "--long"}, {"-e", "timed", "ls", "--long"}, {"env", "policy"}, {"-e", "timed", "env", "policy"}, {"-e", "timed", "status"}} {
				b.WriteString(h.check("", 0, "", args...))
			}
			return b.String()
		}
		h.check("", 1, "change unlock policy of default/timed to 4h", "-e", "timed", "env", "policy", "--unlock", "4h")
		baseline := snapshot()
		marker := sentinel(t)
		h.mode = "deny"
		denied := h.startUI("10m")
		dc := denied.client()
		cases := []struct {
			name, method, path string
			body               any
		}{
			{"reveal", "POST", "/api/reveal", with(def, "names", []string{"A"})},
			{"copy", "POST", "/api/copy", with(def, "name", "A", "clear_after", "0")},
			{"export", "POST", "/api/export", with(def, "format", "dotenv")},
			{"update", "PUT", "/api/secrets", with(def, "name", "A", "value", "hacked")},
			{"set", "POST", "/api/secrets/set", with(def, "name", "A", "value", "hacked")},
			{"rename", "POST", "/api/secrets/rename", with(def, "name", "A", "new_name", "Z")},
			{"remove", "POST", "/api/secrets/remove", with(def, "names", []string{"A"})},
			{"import_overwrite", "POST", "/api/import", with(def, "text", "A=hacked\n", "format", "dotenv", "overwrite", true)},
			{"policy", "POST", "/api/environments/policy", with(timed, "unlock", "always")},
			{"unlock", "POST", "/api/environments/unlock", timed},
			{"timed_first_reveal", "POST", "/api/reveal", with(timed, "names", []string{"T"})},
			{"env_remove", "DELETE", "/api/environments", with(timed, "force", true)},
		}
		for _, tc := range cases {
			h.step(tc.name, func(t *testing.T) {
				before := h.count()
				status, raw := dc.doRaw(tc.method, tc.path, tc.body, nil, nil)
				if status != 403 || !strings.Contains(string(raw), "authentication canceled") {
					t.Errorf("status %d body %s, want 403 authentication canceled", status, raw)
				}
				for _, secret := range []string{"alpha", "timed-value"} {
					if strings.Contains(string(raw), secret) {
						t.Errorf("response leaked a value: %s", raw)
					}
				}
				entries := h.entries()
				if len(entries)-before != 1 || entries[before].Result != "deny" {
					t.Errorf("want one denied prompt, got %+v", entries[before:])
				}
			})
		}
		h.mode = "approve"
		if got := clip(t); got != marker {
			t.Errorf("a denied UI request changed the clipboard: %q", got)
		}
		if got := snapshot(); got != baseline {
			t.Errorf("denied requests changed stored state:\n%s\nvs\n%s", got, baseline)
		}
	})

	h.step("idle_shutdown", func(t *testing.T) {
		idle := h.startUI("3s")
		start := time.Now()
		select {
		case <-idle.exited:
			if idle.err != nil {
				t.Errorf("idle shutdown exit status: %v\n%s", idle.err, idle.stderr())
			}
			if d := time.Since(start); d < 2*time.Second || d > 15*time.Second {
				t.Errorf("idle shutdown after %s, want about 3s", d)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("server still running 20s after start with --idle-timeout 3s")
		}
		if _, err := http.Get(idle.base + "/"); err == nil {
			t.Errorf("port still accepting connections after idle shutdown")
		}
	})
}
