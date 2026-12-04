//go:build darwin

package keychain

/*
#cgo LDFLAGS: -framework CoreFoundation -framework Security
#include <stdlib.h>
#include <string.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

static CFStringRef ms_str(const char *s) {
	return CFStringCreateWithCString(NULL, s, kCFStringEncodingUTF8);
}

static CFMutableDictionaryRef ms_query(const char *service, const char *account) {
	CFMutableDictionaryRef q = CFDictionaryCreateMutable(NULL, 0,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFStringRef svc = ms_str(service), acct = ms_str(account);
	CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
	CFDictionarySetValue(q, kSecAttrService, svc);
	CFDictionarySetValue(q, kSecAttrAccount, acct);
	CFRelease(svc);
	CFRelease(acct);
	return q;
}

static OSStatus ms_get(const char *service, const char *account, void **out, long *outLen) {
	CFMutableDictionaryRef q = ms_query(service, account);
	CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
	CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne);
	CFTypeRef result = NULL;
	OSStatus st = SecItemCopyMatching(q, &result);
	CFRelease(q);
	if (st == errSecSuccess && result != NULL) {
		CFDataRef data = (CFDataRef)result;
		*outLen = CFDataGetLength(data);
		*out = malloc(*outLen > 0 ? *outLen : 1);
		memcpy(*out, CFDataGetBytePtr(data), *outLen);
		CFRelease(result);
	}
	return st;
}

static OSStatus ms_add(const char *service, const char *account, const char *label, const void *data, long len) {
	CFMutableDictionaryRef q = ms_query(service, account);
	CFDataRef value = CFDataCreate(NULL, data, len);
	CFStringRef lbl = ms_str(label);
	CFDictionarySetValue(q, kSecValueData, value);
	CFDictionarySetValue(q, kSecAttrLabel, lbl);
	OSStatus st = SecItemAdd(q, NULL);
	CFRelease(value);
	CFRelease(lbl);
	CFRelease(q);
	return st;
}

static OSStatus ms_delete(const char *service, const char *account) {
	CFMutableDictionaryRef q = ms_query(service, account);
	OSStatus st = SecItemDelete(q);
	CFRelease(q);
	return st;
}

static char *ms_message(OSStatus st) {
	CFStringRef s = SecCopyErrorMessageString(st, NULL);
	if (s == NULL) return NULL;
	CFIndex max = CFStringGetMaximumSizeForEncoding(CFStringGetLength(s), kCFStringEncodingUTF8) + 1;
	char *buf = malloc(max);
	if (!CFStringGetCString(s, buf, max, kCFStringEncodingUTF8)) buf[0] = 0;
	CFRelease(s);
	return buf;
}
*/
import "C"

import (
	"fmt"
	"unsafe"
)

const (
	errSecItemNotFound  = -25300
	errSecDuplicateItem = -25299
)

// System uses the default (login) Keychain through the Security framework.
//
// Items are created with the Keychain's default access control list, which
// trusts the creating binary: other programs (including the `security` CLI)
// trigger a macOS "allow access" prompt when they try to read them.
type System struct{}

func New() Store { return System{} }

func statusErr(op string, st C.OSStatus) error {
	switch st {
	case errSecItemNotFound:
		return ErrNotFound
	case errSecDuplicateItem:
		return ErrExists
	}
	msg := "unknown error"
	if cmsg := C.ms_message(st); cmsg != nil {
		msg = C.GoString(cmsg)
		C.free(unsafe.Pointer(cmsg))
	}
	return fmt.Errorf("keychain %s: %s (OSStatus %d)", op, msg, int(st))
}

func (System) Get(service, account string) ([]byte, error) {
	cs, ca := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))
	var out unsafe.Pointer
	var n C.long
	if st := C.ms_get(cs, ca, &out, &n); st != 0 {
		return nil, statusErr("read", st)
	}
	// Wipe the malloc'd copy of the secret before returning it to the heap,
	// matching what Add does with its buffer.
	defer func() {
		C.memset(out, 0, C.size_t(n))
		C.free(out)
	}()
	return C.GoBytes(out, C.int(n)), nil
}

func (System) Add(service, account, label string, data []byte) error {
	cs, ca, cl := C.CString(service), C.CString(account), C.CString(label)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))
	defer C.free(unsafe.Pointer(cl))
	cdata := C.CBytes(data)
	defer func() {
		C.memset(cdata, 0, C.size_t(len(data)))
		C.free(cdata)
	}()
	if st := C.ms_add(cs, ca, cl, cdata, C.long(len(data))); st != 0 {
		return statusErr("add", st)
	}
	return nil
}

func (System) Delete(service, account string) error {
	cs, ca := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))
	if st := C.ms_delete(cs, ca); st != 0 {
		return statusErr("delete", st)
	}
	return nil
}
