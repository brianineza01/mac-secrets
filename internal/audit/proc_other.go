//go:build !darwin

package audit

func procInfo(int) (string, int, bool) { return "", 0, false }

func fdPath(int) string { return "" }
