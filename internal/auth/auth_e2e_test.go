//go:build e2e_auth

package auth

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestE2EAuthenticator(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.log")
	t.Setenv("MAC_SECRETS_E2E_AUTH_LOG", path)
	for _, tc := range []struct {
		mode   string
		want   error
		result string
	}{{"approve", nil, "approve"}, {"deny", ErrCanceled, "deny"}, {"", ErrUnavailable, "unavailable"}, {"other", ErrUnavailable, "unavailable"}} {
		t.Setenv("MAC_SECRETS_E2E_AUTH", tc.mode)
		if err := New().Authenticate("test reason"); !errors.Is(err, tc.want) {
			t.Errorf("mode %q: %v", tc.mode, err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 4 {
		t.Fatalf("got %d entries", len(lines))
	}
	for i, line := range lines {
		var e struct {
			Time   string `json:"time"`
			Reason string `json:"reason"`
			Result string `json:"result"`
		}
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		if e.Time == "" || e.Reason != "test reason" || e.Result != []string{"approve", "deny", "unavailable", "unavailable"}[i] {
			t.Errorf("entry %d: %+v", i, e)
		}
	}
	st, err := New().Status()
	if err != nil || !st.Available || st.Biometry != "E2E fake auth" {
		t.Fatalf("status %+v: %v", st, err)
	}
	t.Setenv("MAC_SECRETS_E2E_AUTH_LOG", "")
	if err := New().Authenticate("test"); err == nil {
		t.Fatal("missing log accepted")
	}
}
