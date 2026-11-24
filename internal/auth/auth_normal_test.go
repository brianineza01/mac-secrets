//go:build !e2e_auth

package auth

import (
	"fmt"
	"strings"
	"testing"
)

func TestNewIsNotE2EAuthenticator(t *testing.T) {
	if got := fmt.Sprintf("%T", New()); strings.Contains(strings.ToLower(got), "e2e") {
		t.Fatalf("normal build selected test authenticator: %s", got)
	}
}
