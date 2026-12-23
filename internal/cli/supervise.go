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
	"time"

	"golang.org/x/term"

	"github.com/brianineza/mac-secrets/internal/guard"
)

// childDrainGrace bounds how long we wait for inherited output pipes to reach
// EOF after the direct child exits (e.g. if a background grandchild kept fds open).
const childDrainGrace = 100 * time.Millisecond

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

// dstWriter tracks destination write errors separately from pipe/PTY read errors.
type dstWriter struct {
	w   io.Writer
	mu  sync.Mutex
	err error
}

func (d *dstWriter) Write(p []byte) (int, error) {
	n, err := d.w.Write(p)
	if err != nil {
		d.mu.Lock()
		if d.err == nil {
			d.err = err
		}
		d.mu.Unlock()
	}
	return n, err
}

func (d *dstWriter) Err() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.err
}

// superviseChild runs a child process under supervision, streaming stdout and
// stderr through the deterministic secret scrubber and preserving exact exit
// status and 128+signal semantics.
func (a *App) superviseChild(ctx context.Context, path string, args, env []string, opt RunOptions) error {
	if opt.NoRedact {
		return a.supervisePassthrough(ctx, path, args, env)
	}
	if ptySupported && a.StdinTTY && a.StdoutTTY && !opt.Agent.IsAgent {
		if inF, ok1 := a.Stdin.(*os.File); ok1 && isForegroundTTY(inF) {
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
	if err := cmd.Start(); err != nil {
		return err
	}
	stopSig := forwardSignals(cmd.Process.Pid, false, a.StdinTTY)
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

	outR, outW, err := os.Pipe()
	if err != nil {
		return err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		_ = outR.Close()
		_ = outW.Close()
		return err
	}

	cmd := exec.CommandContext(ctx, path)
	cmd.Args = args
	cmd.Env = env
	cmd.Stdin = a.Stdin
	cmd.Stdout = outW
	cmd.Stderr = errW
	if err := cmd.Start(); err != nil {
		_ = outR.Close()
		_ = outW.Close()
		_ = errR.Close()
		_ = errW.Close()
		return err
	}
	// Close parent copies of write ends so readers observe EOF when child exits.
	_ = outW.Close()
	_ = errW.Close()

	stopSig := forwardSignals(cmd.Process.Pid, false, a.StdinTTY)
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
			killProcess(cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Process.Kill()
		}
	}

	outDst := &dstWriter{w: a.Stdout}
	errDst := &dstWriter{w: a.Stderr}
	outStream := scrubber.NewStream(outDst, mode, onLeak)
	errStream := scrubber.NewStream(errDst, mode, onLeak)

	var wg sync.WaitGroup
	wg.Add(2)
	drainPipe := func(r *os.File, stream *guard.StreamScrubber) {
		defer wg.Done()
		_, copyErr := io.Copy(stream, r)
		if errors.Is(copyErr, guard.ErrSecretLeak) {
			_ = r.Close()
			return
		}
		if copyErr != nil {
			// Destination failed; drain remaining pipe bytes so the child cannot
			// deadlock on a full pipe buffer.
			_, _ = io.Copy(io.Discard, r)
			return
		}
		_ = stream.Flush()
	}
	go drainPipe(outR, outStream)
	go drainPipe(errR, errStream)

	waitErr := cmd.Wait()

	// Wait briefly for any remaining buffered output, then close parent read ends
	// so background descendants inheriting stdout/stderr cannot hang us forever.
	drainDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(drainDone)
	}()
	select {
	case <-drainDone:
	case <-time.After(childDrainGrace):
		_ = outR.Close()
		_ = errR.Close()
		<-drainDone
	}
	_ = outR.Close()
	_ = errR.Close()

	leakMu.Lock()
	key := leakedKey
	leakMu.Unlock()
	if key != "" {
		return &ExitError{
			Code: 1,
			Err:  fmt.Errorf("blocked secret leak (%s) in command output; terminated child process", key),
		}
	}
	if err := exitErrorFromWait(waitErr); err != nil {
		return err
	}
	if err := outDst.Err(); err != nil {
		return err
	}
	return errDst.Err()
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

	// Preserve separately redirected stderr (e.g. `2>err.log` or `2>/dev/null`)
	// through its own scrubbed pipe instead of merging it into the PTY.
	stderrIsTTY := false
	if errF, ok := a.Stderr.(*os.File); ok {
		stderrIsTTY = term.IsTerminal(int(errF.Fd()))
	}
	var errR, errW *os.File
	if !stderrIsTTY {
		errR, errW, err = os.Pipe()
		if err != nil {
			_ = slave.Close()
			return err
		}
	}

	cmd := exec.CommandContext(ctx, path)
	cmd.Args = args
	cmd.Env = env
	cmd.Stdin = slave
	cmd.Stdout = slave
	if errW != nil {
		cmd.Stderr = errW
	} else {
		cmd.Stderr = slave
	}
	cmd.SysProcAttr = ptySysProcAttr()

	if err := cmd.Start(); err != nil {
		_ = slave.Close()
		if errR != nil {
			_ = errR.Close()
			_ = errW.Close()
		}
		return err
	}
	_ = slave.Close()
	if errW != nil {
		_ = errW.Close()
	}

	oldState, rawErr := term.MakeRaw(int(inFile.Fd()))
	if rawErr == nil {
		defer func() { _ = term.Restore(int(inFile.Fd()), oldState) }()
	}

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

	stopSig := forwardSignals(cmd.Process.Pid, true, false)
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

	go func() {
		_, _ = io.Copy(master, inFile)
	}()

	outDst := &dstWriter{w: outFile}
	ptyStream := scrubber.NewStream(outDst, mode, onLeak)

	var errDst *dstWriter
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, copyErr := io.Copy(ptyStream, master)
		if errors.Is(copyErr, guard.ErrSecretLeak) {
			return
		}
		if outDst.Err() != nil {
			_, _ = io.Copy(io.Discard, master)
			return
		}
		_ = ptyStream.Flush()
	}()
	if errR != nil {
		errDst = &dstWriter{w: a.Stderr}
		errStream := scrubber.NewStream(errDst, mode, onLeak)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, copyErr := io.Copy(errStream, errR)
			if errors.Is(copyErr, guard.ErrSecretLeak) {
				_ = errR.Close()
				return
			}
			if copyErr != nil {
				_, _ = io.Copy(io.Discard, errR)
				return
			}
			_ = errStream.Flush()
		}()
	}

	waitErr := cmd.Wait()

	drainDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(drainDone)
	}()
	select {
	case <-drainDone:
	case <-time.After(childDrainGrace):
		_ = master.Close()
		if errR != nil {
			_ = errR.Close()
		}
		<-drainDone
	}
	if errR != nil {
		_ = errR.Close()
	}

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
	if err := exitErrorFromWait(waitErr); err != nil {
		return err
	}
	if err := outDst.Err(); err != nil {
		return err
	}
	if errDst != nil {
		return errDst.Err()
	}
	return nil
}

func forwardSignals(pid int, useGroup, sharedTTY bool) func() {
	sigs := forwardSignalsList(sharedTTY)
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, sigs...)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case sig := <-ch:
				if s, ok := sig.(syscall.Signal); ok {
					if useGroup {
						killProcessGroup(pid, s)
					} else {
						killProcess(pid, s)
					}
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
