//go:build darwin

package keychain

/*
#cgo CFLAGS: -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Security
#include <Security/Security.h>
static int ms_disable_interaction(void) {
	return (int)SecKeychainSetUserInteractionAllowed(false);
}
*/
import "C"

import "fmt"

// DisableInteraction makes Keychain reads in this process fail instead of
// showing an "allow access" dialog. A background process can't answer one,
// and must not pop one up every minute after the binary is rebuilt.
func DisableInteraction() error {
	if st := C.ms_disable_interaction(); st != 0 {
		return fmt.Errorf("disable Keychain interaction (OSStatus %d)", int(st))
	}
	return nil
}
