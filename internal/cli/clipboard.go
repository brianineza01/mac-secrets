package cli

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"github.com/spf13/cobra"
)

func launchClipboardClear(count int64, after time.Duration) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer null.Close()
	cmd := exec.Command(executable, clipboardClearArgs(count, after)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = null, null, null
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

func clipboardClearArgs(count int64, after time.Duration) []string {
	return []string{"__clipboard-clear", "--change-count", strconv.FormatInt(count, 10), "--after", after.String()}
}

func (a *App) clipboardClearCmd() *cobra.Command {
	var count int64
	var after time.Duration
	cmd := &cobra.Command{Use: "__clipboard-clear", Hidden: true, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !cmd.Flags().Changed("change-count") || !cmd.Flags().Changed("after") || after <= 0 {
				return fmt.Errorf("change-count and positive after are required")
			}
			a.Sleep(after)
			_, err := a.ClearClipboard(count)
			return err
		},
	}
	cmd.Flags().Int64Var(&count, "change-count", 0, "pasteboard change count")
	cmd.Flags().DurationVar(&after, "after", 0, "delay before clearing")
	return cmd
}
