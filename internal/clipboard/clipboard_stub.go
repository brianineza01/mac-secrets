//go:build !darwin || !cgo

package clipboard

import "errors"

func Write([]byte) (int64, error) { return 0, errors.New("clipboard requires macOS with cgo") }
func ClearIfUnchanged(int64) (bool, error) {
	return false, errors.New("clipboard requires macOS with cgo")
}
