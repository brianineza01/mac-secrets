//go:build darwin && cgo

// Package clipboard writes concealed, transient strings to the macOS pasteboard.
package clipboard

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework AppKit
#include <stdint.h>
#include <stdlib.h>
int clipboard_write(const void *bytes, long length, int64_t *count);
int clipboard_clear_if_unchanged(int64_t count, int *cleared);
*/
import "C"

import (
	"errors"
	"unsafe"
)

func Write(data []byte) (int64, error) {
	var count C.int64_t
	var ptr unsafe.Pointer
	if len(data) > 0 {
		ptr = unsafe.Pointer(&data[0])
	}
	if C.clipboard_write(ptr, C.long(len(data)), &count) == 0 {
		return 0, errors.New("could not write UTF-8 string to pasteboard")
	}
	return int64(count), nil
}

func ClearIfUnchanged(count int64) (bool, error) {
	var cleared C.int
	if C.clipboard_clear_if_unchanged(C.int64_t(count), &cleared) == 0 {
		return false, errors.New("could not clear pasteboard")
	}
	return cleared != 0, nil
}
