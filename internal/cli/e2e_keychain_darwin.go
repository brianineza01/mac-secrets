//go:build darwin && e2e_auth

package cli

/*
#cgo CFLAGS: -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Security
#include <Security/Security.h>
static int disable_keychain_interaction(void) {
    return (int)SecKeychainSetUserInteractionAllowed(false);
}
*/
import "C"
import "fmt"

// Keep the real login Keychain, but fail instead of opening a Keychain dialog.
func disableKeychainInteraction() error {
	if status := C.disable_keychain_interaction(); status != 0 {
		return fmt.Errorf("e2e-auth: cannot disable Keychain interaction (OSStatus %d)", int(status))
	}
	return nil
}
