package cli

import (
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/brianineza/mac-secrets/internal/audit"
	"github.com/brianineza/mac-secrets/internal/store"
)

// auditedFlags are the string flags whose values are recorded with activity.
// None of them carries a secret value. Boolean, integer and duration flags
// are always recorded. Any other string flag is recorded as --name=***;
// TestEveryStringFlagIsClassified makes each new one a deliberate choice.
var auditedFlags = map[string]bool{
	"project": true, "env": true, "db": true, "format": true, "prefix": true, "strip-prefix": true,
	"key": true, "charset": true, "action": true, "unlock": true, "for": true, "environment": true,
	"as": true, "tunnel": true, "share-tunnel": true,
	"name": true, "keep": true, "account": true, "bucket": true, "endpoint": true,
	"start-url": true, "region": true, "session": true, "role": true, "sso-region": true,
	"redact-mode": true,
}

// redactedFlags are string flags deliberately recorded without their value.
var redactedFlags = map[string]bool{"note": true, "access-key-id": true}

func flagValue(f *pflag.Flag) string {
	if s, ok := f.Value.(pflag.SliceValue); ok {
		return strings.Join(s.GetSlice(), ",")
	}
	return f.Value.String()
}

// plainFlagType reports whether a flag type holds only a switch, number or
// duration, which is always recorded.
func plainFlagType(t string) bool {
	switch t {
	case "bool", "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64",
		"float32", "float64", "duration", "count":
		return true
	}
	return false
}

// auditFlags renders the flags the user set, e.g. "--env=dev --format=json".
func auditFlags(cmd *cobra.Command) string {
	var parts []string
	cmd.Flags().Visit(func(f *pflag.Flag) {
		value := "***"
		if plainFlagType(f.Value.Type()) || auditedFlags[f.Name] {
			value = flagValue(f)
		}
		parts = append(parts, "--"+f.Name+"="+value)
	})
	return audit.Clean(strings.Join(parts, " "))
}

// beginAudit records who is running which command. It runs before every
// command; nothing is written unless the command logs an event.
func (a *App) beginAudit(cmd *cobra.Command) {
	var base store.Audit
	if a.ProcessAudit != nil {
		base = a.ProcessAudit()
	} else {
		base = audit.Process(Version)
	}
	base.Channel = "cli"
	base.Command = strings.TrimPrefix(cmd.CommandPath(), cmd.Root().Name()+" ")
	base.Flags = auditFlags(cmd)
	a.audit = &base
	if a.vault != nil {
		a.vault.Store.SetAudit(a.audit)
	}
}

// updateAudit adds per-command context (what receives the plaintext) before
// the command's first event.
func (a *App) updateAudit(fn func(*store.Audit)) {
	if a.audit == nil {
		return
	}
	fn(a.audit)
	if a.vault != nil {
		a.vault.Store.SetAudit(a.audit)
	}
}

// stdoutTarget describes where a command's standard output goes.
func (a *App) stdoutTarget() string {
	if d := audit.Output(a.Stdout); d != "" {
		return "stdout: " + d
	}
	return "stdout"
}

func absPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}
