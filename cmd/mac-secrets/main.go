// Command mac-secrets is a Touch ID–gated secrets manager for macOS.
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/brianineza/mac-secrets/internal/cli"
)

func main() {
	if err := cli.E2EGuard(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	app := cli.NewApp()
	err := cli.NewRootCmd(app).Execute()
	app.Close()
	if err != nil {
		var exitErr *cli.ExitError
		if errors.As(err, &exitErr) {
			if exitErr.Err != nil {
				fmt.Fprintln(os.Stderr, cli.FormatError(exitErr.Err))
			}
			os.Exit(exitErr.Code)
		}
		fmt.Fprintln(os.Stderr, cli.FormatError(err))
		os.Exit(1)
	}
}
