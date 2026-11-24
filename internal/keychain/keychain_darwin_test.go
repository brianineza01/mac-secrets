//go:build darwin

package keychain

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"
)

// TestSystemKeychain writes to the real login Keychain, so it only runs when
// MAC_SECRETS_KEYCHAIN_TEST=1.
func TestSystemKeychain(t *testing.T) {
	if os.Getenv("MAC_SECRETS_KEYCHAIN_TEST") != "1" {
		t.Skip("set MAC_SECRETS_KEYCHAIN_TEST=1 to exercise the real Keychain")
	}
	testStore(t, New(), fmt.Sprintf("mac-secrets-test-%d", time.Now().UnixNano()))
}

func TestMemory(t *testing.T) { testStore(t, NewMemory(), "svc") }

func testStore(t *testing.T, ks Store, service string) {
	const account = "unit-test"
	t.Cleanup(func() { ks.Delete(service, account) })

	if _, err := ks.Get(service, account); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get before add: %v", err)
	}
	data := []byte{0, 1, 2, 'x', 255}
	if err := ks.Add(service, account, "mac-secrets test item", data); err != nil {
		t.Fatal(err)
	}
	if err := ks.Add(service, account, "", []byte("other")); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate add: %v", err)
	}
	got, err := ks.Get(service, account)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("get = %v, %v", got, err)
	}
	if err := ks.Delete(service, account); err != nil {
		t.Fatal(err)
	}
	if err := ks.Delete(service, account); !errors.Is(err, ErrNotFound) {
		t.Errorf("double delete: %v", err)
	}
}
