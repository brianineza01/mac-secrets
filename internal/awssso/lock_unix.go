//go:build !windows

package awssso

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

var (
	inProcLocksMu sync.Mutex
	inProcLocks   = map[string]*sync.Mutex{}
)

func inProcLockFor(path string) *sync.Mutex {
	inProcLocksMu.Lock()
	defer inProcLocksMu.Unlock()
	mu, ok := inProcLocks[path]
	if !ok {
		mu = &sync.Mutex{}
		inProcLocks[path] = mu
	}
	return mu
}

// lockSession acquires an exclusive per-session lock that serializes both
// concurrent goroutines in this process and concurrent mac-secrets processes
// on the same Mac so rotating refresh tokens are never double-spent.
func lockSession(lockDir, sessionName string) (func(), error) {
	if lockDir == "" {
		lockDir = filepath.Join(os.TempDir(), "mac-secrets-aws-sso-locks")
	}
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		return nil, fmt.Errorf("create AWS SSO lock directory: %w", err)
	}
	sum := sha256.Sum256([]byte(sessionName))
	lockPath := filepath.Join(lockDir, hex.EncodeToString(sum[:16])+".lock")

	mu := inProcLockFor(lockPath)
	mu.Lock()

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		mu.Unlock()
		return nil, fmt.Errorf("open AWS SSO session lock: %w", err)
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		f.Close()
		mu.Unlock()
		return nil, fmt.Errorf("acquire AWS SSO session lock: %w", err)
	}

	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
		mu.Unlock()
	}, nil
}
