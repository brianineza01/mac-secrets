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

func syncWinsize(_, _ int) {}

func ptySysProcAttr() *syscall.SysProcAttr { return nil }

func killProcessGroup(pid int, sig syscall.Signal) {
	if pid <= 0 {
		return
	}
	_ = syscall.Kill(-pid, sig)
}

func forwardSignalsList() []os.Signal {
	return []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}
}

func sigwinchSignal() os.Signal {
	return nil
}
