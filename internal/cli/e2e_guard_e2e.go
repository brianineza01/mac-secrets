//go:build e2e_auth

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func init() { Version += "+e2e-auth" }

func E2EGuard(args []string) error {
	fail := func() error {
		return fmt.Errorf("e2e-auth requires an isolated MAC_SECRETS_DB and MAC_SECRETS_KEYCHAIN_SERVICE (not mac-secrets); --db must match MAC_SECRETS_DB")
	}
	db, service := os.Getenv(EnvDB), os.Getenv(EnvService)
	if db == "" || service == "" || service == "mac-secrets" {
		return fail()
	}
	abs := func(p string) string {
		a, err := filepath.Abs(p)
		if err != nil {
			return ""
		}
		if resolved, err := filepath.EvalSymlinks(a); err == nil {
			return resolved
		}
		parent, err := filepath.EvalSymlinks(filepath.Dir(a))
		if err == nil {
			return filepath.Join(parent, filepath.Base(a))
		}
		return a
	}
	def, err := DefaultDBPath()
	if err != nil || abs(db) == "" || abs(db) == abs(def) {
		return fail()
	}
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			break
		}
		value := ""
		if args[i] == "--db" {
			if i+1 >= len(args) {
				return fail()
			}
			i++
			value = args[i]
		} else if strings.HasPrefix(args[i], "--db=") {
			value = strings.TrimPrefix(args[i], "--db=")
		} else {
			continue
		}
		if value == "" || abs(value) != abs(db) {
			return fail()
		}
	}
	return disableKeychainInteraction()
}
