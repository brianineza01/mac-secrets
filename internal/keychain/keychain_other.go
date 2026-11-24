//go:build !darwin

package keychain

import "errors"

var errUnsupported = errors.New("the macOS Keychain is only available on macOS")

type unsupported struct{}

func New() Store { return unsupported{} }

func (unsupported) Get(string, string) ([]byte, error)       { return nil, errUnsupported }
func (unsupported) Add(string, string, string, []byte) error { return errUnsupported }
func (unsupported) Delete(string, string) error              { return errUnsupported }
