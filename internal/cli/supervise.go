package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"

	"golang.org/x/term"

	"github.com/brianineza/mac-secrets/internal/guard"
)

// ExitError carries an exact process exit code (including 128+signal) for main.
// When Err is nil, main exits with Code silently (matching exec semantics).
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

func (e *ExitError) Unwrap() error { return e.Err }

// RunOptions configures supervised child execution for `mac-secrets run`.
type RunOptions struct {
	Secrets    []guard.Secret
	NoRedact   bool
	RedactMode guard.RedactMode
	Agent      guard.AgentContext
}

// superviseChild runs a child process under supervision, streaming stdout and
// stderr through the deterministic secret scrubber and preserving exact exit
// status and 128+signal semantics.
func (a *App) superviseChild(ctx context.Context, path string, args, env []string, opt RunOptions) error {
	if opt.NoRedact {
		return a.supervisePassthrough(ctx, path, args, env)
	}
	if ptySupported && a.StdinTTY && a.StdoutTTY && !opt.Agent.IsAgent {
		if inF, ok1 := a.Stdin.(*os.File); ok1 {
			if outF, ok2 := a.Stdout.(*os.File); ok2 {
				err := a.supervisePTY(ctx, path, args, env, inF, outF, opt)
				if !errors.Is(err, errPTYFallback) {
					return err
				}
			}
		}
	}
	return a.supervisePipes(ctx, path, args, env, opt)
}

var errPTYFallback = errors.New("pty unavailable; falling back to pipes")

func (a *App) supervisePassthrough(ctx context.Context, path string, args, env []string) error {
	cmd := exec.CommandContext(ctx, path)
	cmd.Args = args
	cmd.Env = env
	cmd.Stdin = a.Stdin
	cmd.Stdout = a.Stdout
	cmd.Stderr = a.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	stopSig := forwardSignals(cmd.Process.Pid)
	err := cmd.Wait()
	stopSig()
	return exitErrorFromWait(err)
}

func (a *App) supervisePipes(ctx context.Context, path string, args, env []string, opt RunOptions) error {
	scrubber := guard.NewScrubber(opt.Secrets)
	mode := opt.RedactMode
	if mode == "" {
		mode = guard.RedactModeRedact
	}

	cmd := exec.CommandContext(ctx, path)
	cmd.Args = args
	cmd.Env = env
	cmd.Stdin = a.Stdin
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}

	stopSig := forwardSignals(cmd.Process.Pid)
	defer stopSig()

	var leakMu sync.Mutex
	var leakedKey string
	onLeak := func(key string) {
		if mode != guard.RedactModeFail {
			return
		}
		leakMu.Lock()
		first := leakedKey == ""
		if first {
			leakedKey = key
		}
		leakMu.Unlock()
		if first {
			killProcessGroup(cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Process.Kill()
		}
	}

	outStream := scrubber.NewStream(a.Stdout, mode, onLeak)
	errStream := scrubber.NewStream(a.Stderr, mode, onLeak)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, copyErr := io.Copy(outStream, stdoutPipe)
		if !errors.Is(copyErr, guard.ErrSecretLeak) {
			_ = outStream.Flush()
		}
	}()
	go func() {
		defer wg.Done()
		_, copyErr := io.Copy(errStream, stderrPipe)
		if !errors.Is(copyErr, guard.ErrSecretLeak) {
			_ = errStream.Flush()
		}
	}()

	wg.Wait()
	waitErr := cmd.Wait()

	leakMu.Lock()
	key := leakedKey
	leakMu.Unlock()
	if key != "" {
		return &ExitError{
			Code: 1,
			Err:  fmt.Errorf("blocked secret leak (%s) in command output; terminated child process", key),
		}
	}
	return exitErrorFromWait(waitErr)
}

func (a *App) supervisePTY(ctx context.Context, path string, args, env []string, inFile, outFile *os.File, opt RunOptions) error {
	master, slave, err := openPTY()
	if err != nil {
		return fmt.Errorf("%w: %v", errPTYFallback, err)
	}
	defer master.Close()

	syncWinsize(int(inFile.Fd()), int(master.Fd()))

	scrubber := guard.NewScrubber(opt.Secrets)
	mode := opt.RedactMode
	if mode == "" {
		mode = guard.RedactModeRedact
	}

	cmd := exec.CommandContext(ctx, path)
	cmd.Args = args
	cmd.Env = env
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.SysProcAttr = ptySysProcAttr()

	if err := cmd.Start(); err != nil {
		_ = slave.Close()
		return err
	}
	// Parent must close slave fd so reading master sees EOF/EIO when child exits.
	_ = slave.Close()

	oldState, rawErr := term.MakeRaw(int(inFile.Fd()))
	if rawErr == nil {
		defer func() { _ = term.Restore(int(inFile.Fd()), oldState) }()
	}

	// Forward terminal window resizes.
	var winchCh chan os.Signal
	if sig := sigwinchSignal(); sig != nil {
		winchCh = make(chan os.Signal, 1)
		signal.Notify(winchCh, sig)
		defer signal.Stop(winchCh)
		go func() {
			for range winchCh {
				syncWinsize(int(inFile.Fd()), int(master.Fd()))
			}
		}()
	}

	stopSig := forwardSignals(cmd.Process.Pid)
	defer stopSig()

	var leakMu sync.Mutex
	var leakedKey string
	onLeak := func(key string) {
		if mode != guard.RedactModeFail {
			return
		}
		leakMu.Lock()
		first := leakedKey == ""
		if first {
			leakedKey = key
		}
		leakMu.Unlock()
		if first {
			killProcessGroup(cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Process.Kill()
		}
	}

	// Forward host stdin to PTY master without blocking exit when child terminates.
	go func() {
		_, _ = io.Copy(master, inFile)
	}()

	ptyStream := scrubber.NewStream(outFile, mode, onLeak)
	_, copyErr := io.Copy(ptyStream, master)
	if !errors.Is(copyErr, guard.ErrSecretLeak) {
		_ = ptyStream.Flush()
	}

	waitErr := cmd.Wait()
	if winchCh != nil {
		signal.Stop(winchCh)
		close(winchCh)
	}

	leakMu.Lock()
	key := leakedKey
	leakMu.Unlock()
	if key != "" {
		return &ExitError{
			Code: 1,
			Err:  fmt.Errorf("blocked secret leak (%s) in command output; terminated child process", key),
		}
	}
	return exitErrorFromWait(waitErr)
}

func forwardSignals(pid int) func() {
	sigs := forwardSignalsList()
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, sigs...)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case sig := <-ch:
				if s, ok := sig.(syscall.Signal); ok {
					killProcessGroup(pid, s)
				}
			case <-done:
				return
			}
		}
	}()
	return func() {
		signal.Stop(ch)
		close(done)
	}
}

func exitErrorFromWait(err error) error {
	if err == nil {
		return nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok {
			if ws.Signaled() {
				return &ExitError{Code: 128 + int(ws.Signal())}
			}
			return &ExitError{Code: ws.ExitStatus()}
		}
	}
	return err
}
