// Package keychain stores small binary blobs (the master key) as generic
// password items in the user's login Keychain.
package keychain

import (
	"errors"
	"sync"
)

var (
	ErrNotFound = errors.New("keychain item not found")
	ErrExists   = errors.New("keychain item already exists")
)

// Store is the subset of Keychain operations mac-secrets needs.
type Store interface {
	Get(service, account string) ([]byte, error)
	// Add creates an item and never overwrites one (ErrExists), so a master
	// key can't be clobbered by accident.
	Add(service, account, label string, data []byte) error
	Delete(service, account string) error
}

// Memory is an in-process Store for tests.
type Memory struct {
	mu    sync.Mutex
	items map[string][]byte
}

func NewMemory() *Memory { return &Memory{items: map[string][]byte{}} }

func (m *Memory) Get(service, account string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.items[service+"\x00"+account]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]byte(nil), v...), nil
}

func (m *Memory) Add(service, account, _ string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := service + "\x00" + account
	if _, ok := m.items[k]; ok {
		return ErrExists
	}
	m.items[k] = append([]byte(nil), data...)
	return nil
}

// Len reports how many items are stored.
func (m *Memory) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.items)
}

func (m *Memory) Delete(service, account string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := service + "\x00" + account
	if _, ok := m.items[k]; !ok {
		return ErrNotFound
	}
	delete(m.items, k)
	return nil
}
