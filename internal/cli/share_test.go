package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brianineza/mac-secrets/internal/oneshot"
	"github.com/brianineza/mac-secrets/internal/store"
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
	root.SetArgs(append([]string{"share", "TOKEN"}, flags...))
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
	root.SetArgs([]string{"receive", link})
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
	h.ok("", "add", "TOKEN", "test-value")
	_, run := h.startShare("--tunnel", "none", "--expires", "30ms")
	if err := run.wait(t); err == nil || err.Error() != "the link expired before anyone opened it" {
		t.Fatalf("expiry error = %v", err)
	}
}

func TestShareCancellation(t *testing.T) {
	h := newHarness(t)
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
	recipient := newHarness(t)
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
	_, _, err := recipient.run("", "receive", link.URL, "--save")
	if !errors.Is(err, store.ErrExists) {
		t.Fatalf("receiving under an existing name returned %v", err)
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
	h.ok(shareTestValue, "add", "TOKEN")
	output, run := h.startShare("--tunnel", "none", "--attempts", "2", "--json")
	link := decodeShareLink(t, output)
	if link.Password == "" {
		t.Fatal("password-protected JSON share omitted its password")
	}
	value, _, err := h.run("wrong\n"+link.Password+"\n", "receive", link.URL)
	if value != "" || !errors.Is(err, oneshot.ErrWrongKey) || !strings.Contains(err.Error(), "1 attempts left") {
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
	root.SetArgs([]string{"receive", link.URL})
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
	h.fail("--expires must be greater than zero", "share", "TOKEN", "--expires", "0s")
	h.fail("--expires must be greater than zero", "share", "TOKEN", "--expires=-1s")
	h.fail("at most 24h", "share", "TOKEN", "--expires", "24h1s")
	h.fail("--attempts must be between 1 and 20", "share", "TOKEN", "--attempts", "0")
	h.fail("--attempts must be between 1 and 20", "share", "TOKEN", "--attempts", "21")
	h.fail("unknown --tunnel", "share", "TOKEN", "--tunnel", "bad")
	h.fail("--as requires --save", "receive", "invalid-link", "--as", "TOKEN")
	if len(h.auth.Reasons) != 0 {
		t.Fatal("invalid flags triggered authentication")
	}
}
