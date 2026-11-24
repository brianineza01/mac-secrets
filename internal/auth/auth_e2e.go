//go:build e2e_auth

package auth

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

type e2eAuthenticator struct{}

func New() Authenticator { return e2eAuthenticator{} }

func (e2eAuthenticator) Authenticate(reason string) error {
	path := os.Getenv("MAC_SECRETS_E2E_AUTH_LOG")
	if path == "" {
		return fmt.Errorf("MAC_SECRETS_E2E_AUTH_LOG is required")
	}
	mode := os.Getenv("MAC_SECRETS_E2E_AUTH")
	result := "unavailable"
	var authErr error = ErrUnavailable
	switch mode {
	case "approve":
		result, authErr = "approve", nil
	case "deny":
		result, authErr = "deny", ErrCanceled
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		return fmt.Errorf("e2e auth log: %w", err)
	}
	entry, err := json.Marshal(struct {
		Time   time.Time `json:"time"`
		Reason string    `json:"reason"`
		Result string    `json:"result"`
	}{time.Now().UTC(), reason, result})
	if err == nil {
		_, err = f.Write(append(entry, '\n'))
	}
	closeErr := f.Close()
	if err != nil {
		return fmt.Errorf("e2e auth log: %w", err)
	}
	if closeErr != nil {
		return fmt.Errorf("e2e auth log: %w", closeErr)
	}
	return authErr
}
func (e2eAuthenticator) Status() (Status, error) {
	return Status{Available: true, Biometry: "E2E fake auth"}, nil
}
