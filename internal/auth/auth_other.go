//go:build !darwin && !e2e_auth

package auth

type unsupported struct{}

// New returns an Authenticator that always fails: owner authentication is
// only implemented on macOS.
func New() Authenticator { return unsupported{} }

func (unsupported) Authenticate(string) error { return ErrUnavailable }

func (unsupported) Status() (Status, error) {
	return Status{Detail: "only supported on macOS"}, nil
}
