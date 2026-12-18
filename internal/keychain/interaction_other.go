//go:build !darwin

package keychain

// DisableInteraction is a no-op where there is no Keychain UI.
func DisableInteraction() error { return nil }
