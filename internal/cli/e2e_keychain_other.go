//go:build !darwin && e2e_auth

package cli

func disableKeychainInteraction() error { return nil }
