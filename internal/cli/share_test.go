package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/dotenv"
	"github.com/brianineza/mac-secrets/internal/oneshot"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
)

const shareTestValue = "example-test-value\n\x00\xff"

type shareCommandRun struct {
	cancel context.CancelFunc
	done   chan struct{}
	stderr bytes.Buffer
	err    error
}

func (r *shareCommandRun) wait(t *testing.T) error {
	t.Helper()
	select {
	case <-r.done:
		return r.err
	case <-time.After(10 * time.Second):
		t.Fatal("share command did not finish")
		return nil
	}
}

type shareOutput chan string

func (o shareOutput) Write(p []byte) (int, error) {
	o <- string(p)
	return len(p), nil
}

func (h *harness) startShare(flags ...string) (string, *shareCommandRun) {
	h.t.Helper()
	return h.startShareArgs(append([]string{"TOKEN"}, flags...)...)
}

func (h *harness) startShareArgs(args ...string) (string, *shareCommandRun) {
	h.t.Helper()
	out := make(shareOutput, 1)
	ctx, cancel := context.WithCancel(context.Background())
	run := &shareCommandRun{cancel: cancel, done: make(chan struct{})}
	app := &App{
		Stdout:    out,
		Stderr:    &run.stderr,
		Getenv:    func(key string) string { return h.env[key] },
		Auth:      h.auth,
		Keys:      h.keys,
		NewTunnel: func(string) (oneshot.Tunnel, error) { return oneshot.Local{}, nil },
		KeepAwake: func() func() { return func() {} },
	}
	h.t.Cleanup(func() {
		cancel()
		run.wait(h.t)
	})
	root := NewRootCmd(app)
	root.SetArgs(append([]string{"share"}, args...))
	go func() {
		defer close(run.done)
		defer app.Close()
		run.err = root.ExecuteContext(ctx)
	}()
	select {
	case output := <-out:
		return output, run
	case <-run.done:
		// Expiry can close the share before this goroutine is scheduled.
		select {
		case output := <-out:
			return output, run
		default:
			h.t.Fatalf("share did not print a link: %v", run.err)
		}
	case <-time.After(10 * time.Second):
		h.t.Fatal("share did not print a link in time")
	}
	return "", run
}

func decodeShareLink(t *testing.T, data string) shareLink {
	t.Helper()
	var link shareLink
	if err := json.Unmarshal([]byte(data), &link); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(link.URL, "http://127.0.0.1:") || !strings.Contains(link.URL, "#") || link.ExpiresAt.IsZero() {
		t.Fatal("share output has an invalid URL or expiry")
	}
	return link
}

func TestShareAndReceive(t *testing.T) {
	h := newHarness(t)
	h.env["MAC_SECRETS_ALLOW_LOCAL_SHARE"] = "1"
	h.ok(shareTestValue, "add", "TOKEN")
	output, run := h.startShare("--tunnel", "none", "--note", "For the integration test")
	lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "Link:      ") ||
		!strings.HasPrefix(lines[1], "Password:  ") || !strings.Contains(lines[2], "(in 15m), or as soon as it is opened") {
		t.Fatal("unexpected share text output")
	}
	linkFields := strings.Fields(lines[0])
	passwordFields := strings.Fields(lines[1])
	if len(linkFields) != 2 || len(passwordFields) < 2 {
		t.Fatal("share did not print a link and password")
	}
	link := linkFields[1]
	password := passwordFields[1]

	var value, status bytes.Buffer
	receiver := &App{
		Stdin:     strings.NewReader(password + "\r\nignored"),
		Stdout:    &value,
		Stderr:    &status,
		StdoutTTY: true,
		Getenv: func(key string) string {
			t.Fatalf("receive without --save accessed configuration: %s", key)
			return ""
		},
	}
	root := NewRootCmd(receiver)
	root.SetArgs([]string{"receive", link, "--allow-local"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if value.String() != shareTestValue+"\n" || status.String() != "Received \"TOKEN\"\nFor the integration test\n" {
		t.Fatal("receive did not print the expected value and note")
	}
	if err := run.wait(t); err != nil {
		t.Fatal(err)
	}
	for _, message := range []string{"Link opened from 127.0.0.1", "Secret sent to 127.0.0.1", "Share closed (delivered)"} {
		if !strings.Contains(run.stderr.String(), message) {
			t.Errorf("missing share status %q", message)
		}
	}
	if !slices.Equal(h.auth.Reasons, []string{"share secret \"TOKEN\" from default/default"}) {
		t.Errorf("authentication prompts = %q", h.auth.Reasons)
	}

	db, err := store.Open(h.db)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	actions := []string{store.ActionShareCreate, store.ActionShareClaim, store.ActionShareClose}
	events, err := db.ListEvents(store.EventFilter{Actions: actions})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != len(actions) {
		t.Fatalf("got %d share audit events", len(events))
	}
	_, fragment, _ := strings.Cut(link, "#")
	want := map[string]string{
		store.ActionShareCreate: "expires in 15m, password, none",
		store.ActionShareClaim:  "from 127.0.0.1",
		store.ActionShareClose:  "delivered",
	}
	for _, event := range events {
		if strings.Contains(event.Detail, link) || strings.Contains(event.Detail, fragment) || strings.Contains(event.Detail, password) {
			t.Fatal("share credentials leaked into the audit log")
		}
		if detail, ok := want[event.Action]; !ok || detail != event.Detail || event.Secret != "TOKEN" {
			t.Errorf("unexpected audit event for %s", event.Action)
		}
		delete(want, event.Action)
	}
}

func TestShareWithoutPassword(t *testing.T) {
	h := newHarness(t)
	h.env["MAC_SECRETS_ALLOW_LOCAL_SHARE"] = "1"
	h.ok(shareTestValue, "add", "TOKEN")
	output, run := h.startShare("--tunnel", "none", "--no-password", "--json")
	link := decodeShareLink(t, output)
	if link.Password != "" {
		t.Fatal("share generated a password with --no-password")
	}
	if value := h.ok("", "receive", link.URL); value != shareTestValue {
		t.Fatal("receive did not preserve the raw value")
	}
	if err := run.wait(t); err != nil {
		t.Fatal(err)
	}
}

func TestShareExpiry(t *testing.T) {
	h := newHarness(t)
	h.env["MAC_SECRETS_ALLOW_LOCAL_SHARE"] = "1"
	h.ok("", "add", "TOKEN", "test-value")
	_, run := h.startShare("--tunnel", "none", "--expires", "1s")
	if err := run.wait(t); err == nil || err.Error() != "the link expired before anyone opened it" {
		t.Fatalf("expiry error = %v", err)
	}
}

func TestShareCancellation(t *testing.T) {
	h := newHarness(t)
	h.env["MAC_SECRETS_ALLOW_LOCAL_SHARE"] = "1"
	h.ok("", "add", "TOKEN", "test-value")
	output, run := h.startShare("--tunnel", "none", "--no-password")
	link, ok := strings.CutPrefix(strings.SplitN(output, "\n", 2)[0], "Link:      ")
	if !ok || !strings.Contains(link, "#") || strings.Contains(output, "Password:") {
		t.Fatal("unexpected passwordless share text output")
	}
	run.cancel()
	if err := run.wait(t); err == nil || err.Error() != "share cancelled" {
		t.Fatalf("cancellation error = %v", err)
	}
	if !strings.Contains(run.stderr.String(), "Share closed (revoked)") {
		t.Fatal("share did not report revocation before returning")
	}
}

func TestReceiveSave(t *testing.T) {
	h := newHarness(t)
	h.env["MAC_SECRETS_ALLOW_LOCAL_SHARE"] = "1"
	recipient := newHarness(t)
	recipient.env["MAC_SECRETS_ALLOW_LOCAL_SHARE"] = "1"
	h.ok(shareTestValue, "add", "TOKEN")

	for _, args := range [][]string{{}, {"--as", "OTHER"}} {
		output, run := h.startShare("--tunnel", "none", "--no-password", "--json")
		link := decodeShareLink(t, output)
		value, status, err := recipient.run("", append([]string{"receive", link.URL, "--save"}, args...)...)
		if err != nil || value != "" || status != "Received \"TOKEN\"\n" {
			t.Fatalf("receive --save status = %q, error = %v", status, err)
		}
		if err := run.wait(t); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"TOKEN", "OTHER"} {
		if got := recipient.ok("", "show", name); got != shareTestValue {
			t.Errorf("received secret was not saved as %s", name)
		}
	}

	recipient.ok("", "update", "TOKEN", "keep this value")
	output, run := h.startShare("--tunnel", "none", "--no-password", "--json")
	link := decodeShareLink(t, output)
	stdout, _, err := recipient.run("", "receive", link.URL, "--save")
	if stdout != "" {
		t.Fatal("save failure leaked plaintext")
	}
	if !errors.Is(err, store.ErrExists) {
		t.Fatalf("receiving under an existing name returned %v", err)
	}
	if got := recipient.ok("", "receive", link.URL, "--save", "--as", "NEW_TOKEN"); got != "" {
		t.Fatal("save printed a value")
	}
	if err := run.wait(t); err != nil {
		t.Fatal(err)
	}
	if got := recipient.ok("", "show", "TOKEN"); got != "keep this value" {
		t.Fatal("receive overwrote an existing secret")
	}
}

func TestReceiveWrongPasswordFromStdin(t *testing.T) {
	h := newHarness(t)
	h.env["MAC_SECRETS_ALLOW_LOCAL_SHARE"] = "1"
	h.ok(shareTestValue, "add", "TOKEN")
	output, run := h.startShare("--tunnel", "none", "--attempts", "2", "--json")
	link := decodeShareLink(t, output)
	if link.Password == "" {
		t.Fatal("password-protected JSON share omitted its password")
	}
	value, _, err := h.run("wrong\n"+link.Password+"\n", "receive", link.URL)
	if value != "" || !errors.Is(err, oneshot.ErrWrongKey) || !strings.Contains(err.Error(), "1 attempt left") {
		t.Fatalf("wrong password error = %v", err)
	}
	if got := h.ok(link.Password, "receive", link.URL); got != shareTestValue {
		t.Fatal("receive failed to use the remaining attempt")
	}
	if err := run.wait(t); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(run.stderr.String(), "Wrong password from 127.0.0.1 (1 attempts left)") {
		t.Fatal("missing wrong-password status")
	}
}

func TestReceiveRetriesTTYPassword(t *testing.T) {
	h := newHarness(t)
	h.env["MAC_SECRETS_ALLOW_LOCAL_SHARE"] = "1"
	h.ok(shareTestValue, "add", "TOKEN")
	output, run := h.startShare("--tunnel", "none", "--attempts", "2", "--json")
	link := decodeShareLink(t, output)
	passwords := []string{"wrong", link.Password}
	var stdout bytes.Buffer
	app := &App{
		StdinTTY: true,
		Stdout:   &stdout,
		Stderr:   io.Discard,
		ReadPassword: func(prompt string) ([]byte, error) {
			if prompt != "Password: " || len(passwords) == 0 {
				t.Fatal("unexpected password prompt")
			}
			password := passwords[0]
			passwords = passwords[1:]
			return []byte(password), nil
		},
	}
	root := NewRootCmd(app)
	root.SetArgs([]string{"receive", link.URL, "--allow-local"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if len(passwords) != 0 || stdout.String() != shareTestValue {
		t.Fatal("receive did not retry the password prompt")
	}
	if err := run.wait(t); err != nil {
		t.Fatal(err)
	}
}

func TestShareFlagValidation(t *testing.T) {
	h := newHarness(t)
	h.env["MAC_SECRETS_ALLOW_LOCAL_SHARE"] = "1"
	h.fail("--expires must be at least 1s", "share", "TOKEN", "--expires", "0s")
	h.fail("--expires must be at least 1s", "share", "TOKEN", "--expires=-1s")
	h.fail("at least 1s", "share", "TOKEN", "--expires", "500ms")
	h.fail("--note must be at most 500 characters", "share", "TOKEN", "--note", strings.Repeat("界", 501))
	h.fail("at most 24h", "share", "TOKEN", "--expires", "24h1s")
	h.fail("--attempts must be between 1 and 20", "share", "TOKEN", "--attempts", "0")
	h.fail("--attempts must be between 1 and 20", "share", "TOKEN", "--attempts", "21")
	h.fail("unknown --tunnel", "share", "TOKEN", "--tunnel", "bad")
	h.fail("--as requires --save", "receive", "invalid-link", "--as", "TOKEN")
	if len(h.auth.Reasons) != 0 {
		t.Fatal("invalid flags triggered authentication")
	}
}

func TestShareForcesAuthenticationWhileUnlocked(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "TOKEN", "private")
	h.ok("", "env", "policy", "--unlock", "1h")
	h.ok("", "unlock")
	h.auth.Reasons = nil
	output, run := h.startShare("--tunnel", "none", "--no-password", "--json", "--note", strings.Repeat("界", 500))
	link := decodeShareLink(t, output)
	if got := h.ok(link.URL+"\n", "receive", "-", "--allow-local"); got != "private" {
		t.Fatalf("stdin receive: %q", got)
	}
	if err := run.wait(t); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(h.auth.Reasons, []string{`share secret "TOKEN" from default/default`}) {
		t.Fatalf("fresh auth: %v", h.auth.Reasons)
	}
}

type failedShareWriter struct{}

func (failedShareWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestReceiveWriteFailureReleasesAndLoopbackRequiresOptIn(t *testing.T) {
	h := newHarness(t)
	h.env["MAC_SECRETS_ALLOW_LOCAL_SHARE"] = "1"
	h.ok("", "add", "TOKEN", "private")
	output, run := h.startShare("--tunnel", "none", "--no-password", "--json")
	link := decodeShareLink(t, output)
	app := &App{Stdin: strings.NewReader(""), Stdout: failedShareWriter{}, Stderr: io.Discard, Getenv: func(string) string { return "" }}
	root := NewRootCmd(app)
	root.SetArgs([]string{"receive", link.URL})
	if err := root.Execute(); !errors.Is(err, oneshot.ErrBadLink) {
		t.Fatalf("default loopback: %v", err)
	}
	root = NewRootCmd(app)
	root.SetArgs([]string{"receive", link.URL, "--allow-local"})
	if err := root.Execute(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write error: %v", err)
	}
	if got := h.ok("", "receive", link.URL); got != "private" {
		t.Fatalf("released receive: %q", got)
	}
	if err := run.wait(t); err != nil {
		t.Fatal(err)
	}
}

func TestReceiveProtectedLinkFromStdin(t *testing.T) {
	h := newHarness(t)
	h.env["MAC_SECRETS_ALLOW_LOCAL_SHARE"] = "1"
	h.ok("", "add", "TOKEN", "private")
	output, run := h.startShare("--tunnel", "none", "--json")
	link := decodeShareLink(t, output)
	if got := h.ok(link.URL+"\n"+link.Password+"\n", "receive"); got != "private" {
		t.Fatalf("stdin link/password: %q", got)
	}
	if err := run.wait(t); err != nil {
		t.Fatal(err)
	}
}

func TestUIShareAuditSanitizationAndSerialization(t *testing.T) {
	h := newHarness(t)
	h.ok("", "add", "TOKEN", "private")
	st, err := store.Open(h.db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	v := &vault.Vault{Store: st, Auth: h.auth, Keys: h.keys}
	var stderr bytes.Buffer
	a := &App{Stderr: &stderr}
	mu := &sync.Mutex{}
	m, closeShares, err := a.uiShares(v, "none", mu)
	if err != nil {
		t.Fatal(err)
	}
	defer closeShares()
	label := oneshot.Label{Name: "TOKEN", Project: "default", Env: "default"}
	mu.Lock()
	done := make(chan struct{})
	go func() {
		m.OnEvent(label, oneshot.Event{Kind: oneshot.EventClaimed, IP: "https://bad.example/token#key?password=private"})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		mu.Unlock()
		t.Fatal("OnEvent blocked behind shared vault mutex")
	}
	events, err := st.ListEvents(store.EventFilter{Actions: []string{store.ActionShareClaim}})
	if err != nil || len(events) != 0 {
		mu.Unlock()
		t.Fatalf("audit write bypassed shared mutex: %v, %v", events, err)
	}
	mu.Unlock()
	m.OnEvent(label, oneshot.Event{Kind: oneshot.EventClosed, Reason: oneshot.ReasonFailed, Err: errors.New("https://bad.example/token#key?password=private")})
	closeShares()
	events, err = st.ListEvents(store.EventFilter{Actions: []string{store.ActionShareClaim, store.ActionShareClose}})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("audit events: %d", len(events))
	}
	// ListEvents is chronological; queued claim must precede queued close.
	if events[0].Action != store.ActionShareClaim || events[1].Action != store.ActionShareClose {
		t.Fatalf("audit writes lost FIFO order: %+v", events)
	}
	for _, e := range events {
		if strings.Contains(e.Detail, "private") || strings.Contains(e.Detail, "https") || strings.Contains(e.Detail, "token") || strings.Contains(e.Detail, "#key") {
			t.Fatalf("unsanitized audit detail: %q", e.Detail)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	m2, closeSecond, err := a.uiShares(v, "none", mu)
	if err != nil {
		t.Fatal(err)
	}
	m2.OnEvent(label, oneshot.Event{Kind: oneshot.EventReady})
	closeSecond()
	if !strings.Contains(stderr.String(), "Could not write share.create to the audit log") {
		t.Fatalf("missing safe audit failure report: %q", stderr.String())
	}
}

func TestShareBundlesAndWholeEnvironment(t *testing.T) {
	for _, mode := range []string{"keys", "all", "all-one"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t)
			h.ok("", "add", "Z", "last")
			if mode != "all-one" {
				h.ok("", "add", "A", "first")
			}
			h.ok("", "env", "policy", "--unlock", "1h")
			h.ok("", "unlock")
			h.auth.Reasons = nil
			args, want := []string{"Z", "A"}, []string{"Z", "A"}
			if mode == "all" {
				args, want = []string{"--all"}, []string{"A", "Z"}
			}
			if mode == "all-one" {
				args, want = []string{"--all"}, []string{"Z"}
			}
			output, run := h.startShareArgs(append(args, "--tunnel", "none", "--no-password", "--json")...)
			link := decodeShareLink(t, output)
			if link.Count != len(want) || !slices.Equal(link.Names, want) {
				t.Fatalf("metadata: %+v", link)
			}
			p, err := (oneshot.Receiver{AllowLoopback: true}).Receive(context.Background(), link.URL, "")
			if err != nil {
				t.Fatal(err)
			}
			defer p.Clear()
			if p.V != 2 || !p.IsBundle() || len(p.Items()) != len(want) {
				t.Fatalf("bundle: %+v", p)
			}
			for i, item := range p.Items() {
				if item.Name != want[i] || len(item.Value) == 0 {
					t.Fatalf("item: %+v", item)
				}
			}
			if mode != "keys" && p.Title != "default/default" {
				t.Fatalf("title: %q", p.Title)
			}
			if err := run.wait(t); err != nil {
				t.Fatal(err)
			}
			if len(h.auth.Reasons) != 1 {
				t.Fatalf("fresh auth: %v", h.auth.Reasons)
			}
			st, err := store.Open(h.db)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			events, err := st.ListEvents(store.EventFilter{Actions: []string{store.ActionShareCreate, store.ActionShareClaim, store.ActionShareClose}})
			if err != nil || len(events) != 3 {
				t.Fatalf("audit: %+v %v", events, err)
			}
			for _, e := range events {
				if e.Secret != "" || !strings.Contains(e.Detail, "secrets (") || strings.Contains(e.Detail, "first") || strings.Contains(e.Detail, "last") {
					t.Fatalf("audit: %+v", e)
				}
			}
		})
	}
}

func TestShareSelectorValidationBeforeAuth(t *testing.T) {
	h := newHarness(t)
	h.ok("", "init")
	h.fail("provide one or more keys", "share")
	h.fail("provide one or more keys", "share", "TOKEN", "--all")
	h.fail("duplicate key", "share", "TOKEN", "TOKEN")
	h.fail("no secrets in default/default", "share", "--all", "--tunnel", "none")
	h.fail("--overwrite requires --save", "receive", "bad-link", "--overwrite")
	if len(h.auth.Reasons) != 0 {
		t.Fatalf("invalid selectors prompted: %v", h.auth.Reasons)
	}
}

func TestReceiveBundleStdoutAndSave(t *testing.T) {
	h, recipient := newHarness(t), newHarness(t)
	recipient.env["MAC_SECRETS_ALLOW_LOCAL_SHARE"] = "1"
	h.ok("", "add", "A", "first\nline")
	h.ok("", "add", "B", "second's $value")
	start := func() (shareLink, *shareCommandRun) {
		output, run := h.startShareArgs("A", "B", "--tunnel", "none", "--no-password", "--json")
		return decodeShareLink(t, output), run
	}
	link, run := start()
	raw := recipient.ok("", "receive", link.URL)
	entries, err := dotenv.Parse(strings.NewReader(raw))
	if err != nil || len(entries) != 2 || entries[0].Key != "A" || entries[0].Value != "first\nline" || entries[1].Key != "B" || entries[1].Value != "second's $value" {
		t.Fatalf("dotenv: %q %+v %v", raw, entries, err)
	}
	if err := run.wait(t); err != nil {
		t.Fatal(err)
	}

	recipient.ok("", "add", "B", "existing")
	link, run = start()
	stdout, _, err := recipient.run("", "receive", link.URL, "--save", "--as", "RENAMED")
	if err == nil || !strings.Contains(err.Error(), "--as can only be used with a single-secret share") || stdout != "" {
		t.Fatalf("rename: %q %v", stdout, err)
	}
	stdout, _, err = recipient.run("", "receive", link.URL, "--save")
	if !errors.Is(err, store.ErrExists) || !strings.Contains(err.Error(), "B") || !strings.Contains(err.Error(), "--overwrite") || stdout != "" {
		t.Fatalf("conflict: %q %v", stdout, err)
	}
	recipient.fail("not found", "show", "A")
	if got := recipient.ok("", "show", "B"); got != "existing" {
		t.Fatalf("conflict overwrote B: %q", got)
	}
	stdout, stderr, err := recipient.run("", "receive", link.URL, "--save", "--overwrite")
	if err != nil || stdout != "" || !strings.Contains(stderr, "Saved 2 secrets to default/default: A, B") {
		t.Fatalf("overwrite: %q %q %v", stdout, stderr, err)
	}
	if got := recipient.ok("", "show", "A"); got != "first\nline" {
		t.Fatalf("A: %q", got)
	}
	if got := recipient.ok("", "show", "B"); got != "second's $value" {
		t.Fatalf("B: %q", got)
	}
	if err := run.wait(t); err != nil {
		t.Fatal(err)
	}
}

func TestReceiveBundleBinaryAndWriteErrorsRelease(t *testing.T) {
	for _, binary := range []bool{false, true} {
		t.Run(map[bool]string{false: "write", true: "binary"}[binary], func(t *testing.T) {
			h := newHarness(t)
			h.ok("", "add", "A", "text")
			value := "text"
			if binary {
				value = shareTestValue
			}
			h.ok(value, "add", "B")
			output, run := h.startShareArgs("--all", "--tunnel", "none", "--no-password", "--json")
			link := decodeShareLink(t, output)
			app := &App{Stdin: strings.NewReader(""), Stdout: failedShareWriter{}, Stderr: io.Discard}
			root := NewRootCmd(app)
			root.SetArgs([]string{"receive", link.URL, "--allow-local"})
			err := root.Execute()
			if binary {
				if err == nil || !strings.Contains(err.Error(), "cannot print binary secret") {
					t.Fatalf("binary: %v", err)
				}
			} else if !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("write: %v", err)
			}
			p, err := (oneshot.Receiver{AllowLoopback: true}).Receive(context.Background(), link.URL, "")
			if err != nil || len(p.Items()) != 2 || string(p.Items()[1].Value) != value {
				t.Fatalf("released: %+v %v", p, err)
			}
			p.Clear()
			if err := run.wait(t); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestReceiveBundleOverwriteAuthenticationFailureIsAtomic(t *testing.T) {
	for _, authErr := range []error{auth.ErrCanceled, auth.ErrFailed} {
		t.Run(authErr.Error(), func(t *testing.T) {
			h := newHarness(t)
			h.env["MAC_SECRETS_ALLOW_LOCAL_SHARE"] = "1"
			h.ok("", "add", "A", "old-a")
			h.ok("", "add", "B", "old-b")
			sealed, err := oneshot.Seal(oneshot.Payload{Secrets: []oneshot.SecretItem{{Name: "A", Value: []byte("new-a")}, {Name: "B", Value: []byte("new-b")}}}, false)
			if err != nil {
				t.Fatal(err)
			}
			sh, err := oneshot.Start(context.Background(), sealed, oneshot.Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { sh.Revoke(); <-sh.Done() }()
			h.auth.Err = authErr
			h.auth.Reasons = nil
			out, _, err := h.run("", "receive", sh.URL, "--save", "--overwrite")
			if !errors.Is(err, authErr) || out != "" || len(h.auth.Reasons) != 1 || !strings.Contains(h.auth.Reasons[0], "overwrite 2 secrets") {
				t.Fatalf("failed import: %v, output=%q, prompts=%v", err, out, h.auth.Reasons)
			}
			h.auth.Err = nil
			if h.ok("", "show", "A") != "old-a" || h.ok("", "show", "B") != "old-b" {
				t.Fatal("authentication failure partially overwrote vault")
			}
		})
	}
}

func TestReceiveLostAckStillSucceeds(t *testing.T) {
	for _, save := range []bool{false, true} {
		t.Run(fmt.Sprint(save), func(t *testing.T) {
			h := newHarness(t)
			h.env["MAC_SECRETS_ALLOW_LOCAL_SHARE"] = "1"
			sealed, err := oneshot.Seal(oneshot.Payload{Name: "KEY", Value: []byte("received")}, false)
			if err != nil {
				t.Fatal(err)
			}
			sh, err := oneshot.Start(context.Background(), sealed, oneshot.Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { sh.Revoke(); <-sh.Done() }()
			upstream, _ := url.Parse(sh.URL)
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				outgoing := r.Clone(r.Context())
				outgoing.URL.Scheme, outgoing.URL.Host = upstream.Scheme, upstream.Host
				outgoing.Host, outgoing.RequestURI = upstream.Host, ""
				resp, err := http.DefaultTransport.RoundTrip(outgoing)
				if err != nil {
					http.Error(w, err.Error(), 502)
					return
				}
				defer resp.Body.Close()
				if strings.HasSuffix(r.URL.Path, "/ack") {
					// Close after the sender committed the ack, losing the response.
					conn, _, err := w.(http.Hijacker).Hijack()
					if err == nil {
						conn.Close()
					}
					return
				}
				for k, vals := range resp.Header {
					w.Header()[k] = vals
				}
				w.WriteHeader(resp.StatusCode)
				io.Copy(w, resp.Body)
			}))
			defer proxy.Close()
			link := proxy.URL + "/" + sealed.ID + "#" + sealed.Key
			args := []string{"receive", link}
			if save {
				args = append(args, "--save")
			}
			stdout, stderr, err := h.run("", args...)
			if err != nil || !strings.Contains(stderr, "closure confirmation could not be verified") || !strings.Contains(stderr, "close automatically shortly") || !strings.Contains(stderr, `Received "KEY"`) {
				t.Fatalf("lost ack did not succeed: output=%q, stderr=%q, error=%v", stdout, stderr, err)
			}
			if save {
				if stdout != "" || h.ok("", "show", "KEY") != "received" {
					t.Fatal("committed save hidden or lost")
				}
			} else if stdout != "received" {
				t.Fatal("plaintext lost")
			}
		})
	}
}
