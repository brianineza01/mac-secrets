//go:build !darwin

package cli

import (
	"errors"
	"os"
	"syscall"
)

const ptySupported = false

func openPTY() (*os.File, *os.File, error) {
	return nil, nil, errors.New("pty unsupported on this platform")
}

func isForegroundTTY(_ *os.File) bool { return false }

func syncWinsize(_, _ int) {}

func ptySysProcAttr() *syscall.SysProcAttr { return nil }

func killProcess(pid int, sig syscall.Signal) {
	if pid <= 0 {
		return
	}
	_ = syscall.Kill(pid, sig)
}

func killProcessGroup(pid int, sig syscall.Signal) {
	if pid <= 0 {
		return
	}
	_ = syscall.Kill(-pid, sig)
}

func forwardSignalsList(sharedTTY bool) []os.Signal {
	if sharedTTY {
		return []os.Signal{syscall.SIGTERM, syscall.SIGHUP}
	}
	return []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}
}

func sigwinchSignal() os.Signal {
	return nil
}
