// Package auth asks the device owner to prove presence (Touch ID, or the
// account password as fallback) before secret values are revealed.
package auth

import "errors"

var (
	// ErrCanceled means the user dismissed the prompt.
	ErrCanceled = errors.New("authentication canceled")
	// ErrFailed means the user could not be verified.
	ErrFailed = errors.New("authentication failed")
	// ErrUnavailable means no owner authentication is possible on this
	// machine (e.g. not macOS, or no password/biometrics configured).
	ErrUnavailable = errors.New("device owner authentication is unavailable")
)

// Authenticator verifies the device owner.
type Authenticator interface {
	// Authenticate blocks until the owner is verified or refuses. reason
	// completes the system prompt "mac-secrets is trying to <reason>."
	Authenticate(reason string) error
	// Status describes the available methods without prompting.
	Status() (Status, error)
}

// Status reports what LocalAuthentication can do on this machine.
type Status struct {
	Available bool   // owner authentication (biometrics or password) possible
	Biometry  string // "Touch ID", "Face ID", "Optic ID" or "" when none
	Detail    string // reason when unavailable
}

// Fake is a test Authenticator that records reasons and returns Err.
type Fake struct {
	Err     error
	Reasons []string
}

func (f *Fake) Authenticate(reason string) error {
	f.Reasons = append(f.Reasons, reason)
	return f.Err
}

func (f *Fake) Status() (Status, error) {
	return Status{Available: f.Err == nil, Biometry: "Fake ID"}, nil
}

// Proven approves exactly one Authenticate call. It stands in for the
// Touch ID sheet when owner presence was already proven another way (a
// passkey assertion with user verification, checked by the public listener),
// so remote requests never open a sheet on the Mac.
type Proven struct {
	Method string // e.g. "passkey iphone", for messages
	used   bool
	Reason string // the reason of the call it approved
}

func (p *Proven) Authenticate(reason string) error {
	if p.used {
		return ErrFailed
	}
	p.used, p.Reason = true, reason
	return nil
}

func (p *Proven) Status() (Status, error) { return Status{Available: true, Biometry: p.Method}, nil }

// Refuse never shows a sheet: every Authenticate fails with Err. Device reads
// use it, so they succeed only while an environment is already unlocked.
type Refuse struct{ Err error }

func (r Refuse) Authenticate(string) error { return r.Err }

func (r Refuse) Status() (Status, error) { return Status{Detail: r.Err.Error()}, nil }
