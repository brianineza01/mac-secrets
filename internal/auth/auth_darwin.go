//go:build darwin && !e2e_auth

package auth

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework Foundation -framework LocalAuthentication
#include <stdlib.h>
#include <string.h>
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>

static char *ms_copy_error(NSError *err) {
	if (err == nil) return NULL;
	return strdup(err.localizedDescription.UTF8String ?: "unknown error");
}

// ms_can_evaluate checks LAPolicyDeviceOwnerAuthentication without prompting.
// Returns 0 when available, else the LAError code; biometry receives the
// LABiometryType value.
static long ms_can_evaluate(long *biometry, char **errOut) {
	@autoreleasepool {
		LAContext *ctx = [[LAContext alloc] init];
		NSError *err = nil;
		BOOL ok = [ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&err];
		// biometryType is only meaningful after canEvaluatePolicy; query the
		// biometrics-only policy too so it is set even when password is the
		// only usable factor.
		NSError *bioErr = nil;
		[ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&bioErr];
		*biometry = (long)ctx.biometryType;
		if (ok) return 0;
		*errOut = ms_copy_error(err);
		return err ? (long)err.code : -1;
	}
}

// ms_authenticate shows the system Touch ID / password sheet and blocks until
// it is answered. Returns 0 on success, else the LAError code.
static long ms_authenticate(const char *reason, char **errOut) {
	@autoreleasepool {
		LAContext *ctx = [[LAContext alloc] init];
		NSError *err = nil;
		if (![ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&err]) {
			*errOut = ms_copy_error(err);
			return err ? (long)err.code : -1;
		}
		dispatch_semaphore_t done = dispatch_semaphore_create(0);
		__block BOOL success = NO;
		__block long code = 0;
		__block char *msg = NULL;
		[ctx evaluatePolicy:LAPolicyDeviceOwnerAuthentication
		    localizedReason:[NSString stringWithUTF8String:reason]
		              reply:^(BOOL ok, NSError *e) {
			success = ok;
			if (!ok) {
				code = e ? (long)e.code : -1;
				msg = ms_copy_error(e);
			}
			dispatch_semaphore_signal(done);
		}];
		dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
		[ctx invalidate];
		if (success) return 0;
		*errOut = msg;
		return code ? code : -1;
	}
}
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// LAError codes (LocalAuthentication/LAError.h).
const (
	laErrorAuthenticationFailed = -1
	laErrorUserCancel           = -2
	laErrorUserFallback         = -3
	laErrorSystemCancel         = -4
	laErrorPasscodeNotSet       = -5
	laErrorAppCancel            = -9
	laErrorNotInteractive       = -1004
)

// LocalAuth authenticates with macOS LocalAuthentication using
// LAPolicyDeviceOwnerAuthentication: Touch ID when available, with the
// account password as fallback.
type LocalAuth struct{}

// New returns the platform Authenticator.
func New() Authenticator { return LocalAuth{} }

func goErr(cmsg *C.char) string {
	if cmsg == nil {
		return ""
	}
	defer C.free(unsafe.Pointer(cmsg))
	return C.GoString(cmsg)
}

func mapError(code C.long, msg string) error {
	switch code {
	case laErrorUserCancel, laErrorAppCancel, laErrorSystemCancel, laErrorUserFallback:
		return fmt.Errorf("%w: %s", ErrCanceled, msg)
	case laErrorAuthenticationFailed:
		return fmt.Errorf("%w: %s", ErrFailed, msg)
	case laErrorPasscodeNotSet, laErrorNotInteractive:
		return fmt.Errorf("%w: %s", ErrUnavailable, msg)
	}
	return fmt.Errorf("%w: %s (LAError %d)", ErrFailed, msg, int(code))
}

func (LocalAuth) Authenticate(reason string) error {
	creason := C.CString(reason)
	defer C.free(unsafe.Pointer(creason))
	var cmsg *C.char
	code := C.ms_authenticate(creason, &cmsg)
	msg := goErr(cmsg)
	if code == 0 {
		return nil
	}
	return mapError(code, msg)
}

func (LocalAuth) Status() (Status, error) {
	var biometry C.long
	var cmsg *C.char
	code := C.ms_can_evaluate(&biometry, &cmsg)
	st := Status{Available: code == 0, Detail: goErr(cmsg)}
	switch biometry {
	case 1:
		st.Biometry = "Touch ID"
	case 2:
		st.Biometry = "Face ID"
	case 4:
		st.Biometry = "Optic ID"
	}
	return st, nil
}
