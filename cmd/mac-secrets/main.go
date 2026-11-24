// Command mac-secrets is a Touch ID–gated secrets manager for macOS.
package main

import (
	"fmt"
	"os"

	"github.com/brianineza/mac-secrets/internal/cli"
)

func main() {
	app := cli.NewApp()
	err := cli.NewRootCmd(app).Execute()
	app.Close()
	if err != nil {
		fmt.Fprintln(os.Stderr, cli.FormatError(err))
		os.Exit(1)
	}
}
