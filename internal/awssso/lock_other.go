//go:build windows

package awssso

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"sync"
)

var (
	inProcLocksMu sync.Mutex
	inProcLocks   = map[string]*sync.Mutex{}
)

func lockSession(lockDir, sessionName string) (func(), error) {
	sum := sha256.Sum256([]byte(sessionName))
	key := filepath.Join(lockDir, hex.EncodeToString(sum[:16])+".lock")
	inProcLocksMu.Lock()
	mu, ok := inProcLocks[key]
	if !ok {
		mu = &sync.Mutex{}
		inProcLocks[key] = mu
	}
	inProcLocksMu.Unlock()
	mu.Lock()
	return mu.Unlock, nil
}
