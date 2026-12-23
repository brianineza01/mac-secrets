//go:build darwin

package cli

import (
	"bytes"
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const ptySupported = true

// openPTY allocates a macOS pseudo-terminal pair (master, slave).
func openPTY() (master, slave *os.File, err error) {
	mfd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open /dev/ptmx: %w", err)
	}
	cleanupMaster := func() { _ = unix.Close(mfd) }

	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(mfd), unix.TIOCPTYGRANT, 0); errno != 0 {
		cleanupMaster()
		return nil, nil, fmt.Errorf("TIOCPTYGRANT: %w", errno)
	}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(mfd), unix.TIOCPTYUNLK, 0); errno != 0 {
		cleanupMaster()
		return nil, nil, fmt.Errorf("TIOCPTYUNLK: %w", errno)
	}
	var nameBuf [128]byte
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(mfd), unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&nameBuf[0]))); errno != 0 {
		cleanupMaster()
		return nil, nil, fmt.Errorf("TIOCPTYGNAME: %w", errno)
	}
	nul := bytes.IndexByte(nameBuf[:], 0)
	if nul < 0 {
		nul = len(nameBuf)
	}
	slaveName := string(nameBuf[:nul])

	sfd, err := unix.Open(slaveName, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		cleanupMaster()
		return nil, nil, fmt.Errorf("open %s: %w", slaveName, err)
	}
	// Put master in non-blocking mode so os.File uses Go's netpoller and Close()
	// reliably interrupts blocked reads if a background child holds slave open.
	_ = unix.SetNonblock(mfd, true)
	return os.NewFile(uintptr(mfd), "/dev/ptmx"), os.NewFile(uintptr(sfd), slaveName), nil
}

// isForegroundTTY reports whether this process group currently owns the
// controlling terminal attached to f, preventing SIGTTOU when backgrounded.
func isForegroundTTY(f *os.File) bool {
	if f == nil {
		return false
	}
	pgrp, err := unix.IoctlGetInt(int(f.Fd()), unix.TIOCGPGRP)
	return err == nil && pgrp == syscall.Getpgrp()
}

func syncWinsize(srcFD, dstFD int) {
	ws, err := unix.IoctlGetWinsize(srcFD, unix.TIOCGWINSZ)
	if err != nil {
		return
	}
	_ = unix.IoctlSetWinsize(dstFD, unix.TIOCSWINSZ, ws)
}

func ptySysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
		Ctty:    0,
	}
}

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
		// Terminal driver already delivers SIGINT/SIGQUIT to the foreground group.
		return []os.Signal{syscall.SIGTERM, syscall.SIGHUP}
	}
	return []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}
}

func sigwinchSignal() os.Signal {
	return syscall.SIGWINCH
}
