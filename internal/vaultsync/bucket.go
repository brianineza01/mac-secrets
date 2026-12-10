package vaultsync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"sync"
)

var (
	// ErrNotFound means the object does not exist.
	ErrNotFound = errors.New("object not found")
	// ErrNotModified means the object still has the ETag the caller passed.
	ErrNotModified = errors.New("object not modified")
)

// Bucket is the little object storage sync needs. Every object it stores is
// already encrypted; the bucket only moves bytes.
type Bucket interface {
	// Get returns an object and its ETag. When etag is non-empty and still
	// current, it returns ErrNotModified instead.
	Get(ctx context.Context, key, etag string) ([]byte, string, error)
	Put(ctx context.Context, key string, data []byte) error
	// Dirs lists the names directly under prefix that have objects below
	// them ("a" for "prefix/a/x").
	Dirs(ctx context.Context, prefix string) ([]string, error)
	// Keys lists every key under prefix.
	Keys(ctx context.Context, prefix string) ([]string, error)
	Delete(ctx context.Context, key string) error
}

// Memory is an in-process Bucket for tests. Several vaults can share one to
// stand in for a real bucket.
type Memory struct {
	mu      sync.Mutex
	objects map[string][]byte
	Gets    int // successful reads, for tests
	Puts    int
	// Offline makes every call fail, like a Mac without a network.
	Offline bool
}

var errOffline = errors.New("network is unreachable")

func NewMemory() *Memory { return &Memory{objects: map[string][]byte{}} }

func etagOf(b []byte) string {
	sum := sha256.Sum256(b)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

func (m *Memory) Get(_ context.Context, key, etag string) ([]byte, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Offline {
		return nil, "", errOffline
	}
	b, ok := m.objects[key]
	if !ok {
		return nil, "", ErrNotFound
	}
	tag := etagOf(b)
	if etag != "" && etag == tag {
		return nil, tag, ErrNotModified
	}
	m.Gets++
	return slices.Clone(b), tag, nil
}

func (m *Memory) Put(_ context.Context, key string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Offline {
		return errOffline
	}
	m.Puts++
	m.objects[key] = slices.Clone(data)
	return nil
}

func (m *Memory) Dirs(_ context.Context, prefix string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Offline {
		return nil, errOffline
	}
	var out []string
	for k := range m.objects {
		rest, ok := strings.CutPrefix(k, prefix)
		if !ok {
			continue
		}
		if dir, _, ok := strings.Cut(rest, "/"); ok && !slices.Contains(out, dir) {
			out = append(out, dir)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (m *Memory) Keys(_ context.Context, prefix string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Offline {
		return nil, errOffline
	}
	var out []string
	for k := range m.objects {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (m *Memory) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Offline {
		return errOffline
	}
	delete(m.objects, key)
	return nil
}

// PutCount is how many writes succeeded.
func (m *Memory) PutCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.Puts
}

// Tamper replaces an object's bytes, for tests.
func (m *Memory) Tamper(key string, fn func([]byte) []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if b, ok := m.objects[key]; ok {
		m.objects[key] = fn(slices.Clone(b))
	}
}
