package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/keychain"
	"github.com/brianineza/mac-secrets/internal/vault"
)

func TestUICommandWiringAndOpener(t *testing.T) {
	db := filepath.Join(t.TempDir(), "ui.db")
	var stderr bytes.Buffer
	opened := make(chan string, 1)
	app := &App{Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: &stderr, Getenv: func(k string) string {
		if k == EnvDB {
			return db
		}
		if k == EnvClipTime {
			return "7s"
		}
		return ""
	}, Keys: keychain.NewMemory(), Auth: &auth.Fake{}, OpenBrowser: func(url string) error { opened <- url; return nil }}
	defer app.Close()
	v, err := app.Vault()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Store.CreateProject("app", []string{"dev", "prod"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	root := NewRootCmd(app)
	root.SetArgs([]string{"-p", "app/prod", "ui", "--port", "0", "--idle-timeout", "0"})
	done := make(chan error, 1)
	go func() { done <- root.ExecuteContext(ctx) }()
	var link string
	select {
	case link = <-opened:
	case <-time.After(time.Second):
		t.Fatal("opener not called")
	}
	parsed, err := url.Parse(link)
	if err != nil || parsed.Hostname() != "127.0.0.1" || parsed.Port() == "0" || len(parsed.Query().Get("token")) != 64 {
		t.Fatalf("link %q %v", link, err)
	}
	client := &http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Get(link)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if res.StatusCode != 303 {
		t.Fatal(res.StatusCode)
	}
	cookie := res.Cookies()[0]
	get := func(path string) map[string]any {
		t.Helper()
		req, _ := http.NewRequest("GET", "http://"+parsed.Host+path, nil)
		req.AddCookie(cookie)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatal(res.StatusCode)
		}
		var out map[string]any
		if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	status := get("/api/status")
	selected := status["selection"].(map[string]any)
	if status["db_path"] != db || selected["project"] != "app" || selected["env"] != "prod" {
		t.Fatal(status)
	}
	if get("/api/session")["clear_after"] != "7s" {
		t.Fatal("clipboard duration not passed")
	}
	client.CloseIdleConnections()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("command ignored cancellation")
	}
	if strings.TrimSpace(stderr.String()) != link {
		t.Fatalf("stderr %q", stderr.String())
	}
	current, err := v.Current()
	if err != nil || current != (vault.Context{Project: "default", Env: "default"}) {
		t.Fatal("initial selection changed saved context")
	}
	if reasons := app.Auth.(*auth.Fake).Reasons; len(reasons) != 0 {
		t.Fatal("status prompted")
	}
}

func TestUINoOpenAndValidation(t *testing.T) {
	for _, args := range [][]string{
		{"ui", "--no-open", "--idle-timeout", "20ms"},
		{"ui", "--port", "-1"},
		{"ui", "--port", "65536"},
		{"ui", "--idle-timeout", "-1s"},
		{"ui", "--tab-timeout", "-1s"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var stderr bytes.Buffer
			db := filepath.Join(t.TempDir(), "ui.db")
			app := &App{Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: &stderr, Getenv: func(k string) string {
				if k == EnvDB {
					return db
				}
				return ""
			}, Keys: keychain.NewMemory(), Auth: &auth.Fake{}, OpenBrowser: func(string) error { t.Error("no-open called opener"); return errors.New("should not open") }}
			defer app.Close()
			root := NewRootCmd(app)
			root.SetArgs(args)
			err := root.Execute()
			if args[1] == "--no-open" {
				if err != nil || !strings.HasPrefix(stderr.String(), "http://127.0.0.1:") {
					t.Fatalf("no-open: %v %s", err, &stderr)
				}
			} else if err == nil {
				t.Fatal("invalid flags accepted")
			}
		})
	}
}
