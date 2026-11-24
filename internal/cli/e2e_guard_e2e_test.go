//go:build e2e_auth

package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestE2EGuard(t *testing.T) {
	path := filepath.Join(t.TempDir(), "isolated.db")
	defaultPath, err := DefaultDBPath()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		db, service string
		args        []string
		ok          bool
	}{{"", "isolated", nil, false}, {path, "", nil, false}, {path, "mac-secrets", nil, false}, {defaultPath, "isolated", nil, false}, {path, "isolated", nil, true}, {path, "isolated", []string{"--db", path}, true}, {path, "isolated", []string{"--db=" + defaultPath}, false}, {path, "isolated", []string{"--db", defaultPath}, false}} {
		t.Setenv(EnvDB, tc.db)
		t.Setenv(EnvService, tc.service)
		if err := E2EGuard(tc.args); (err == nil) != tc.ok {
			t.Errorf("db=%q service=%q args=%v: %v", tc.db, tc.service, tc.args, err)
		}
	}
	if !strings.HasSuffix(Version, "+e2e-auth") {
		t.Errorf("missing test version suffix: %q", Version)
	}
}
