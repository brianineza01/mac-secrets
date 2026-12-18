package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// AgentSpec describes the background sync agent for one database.
type AgentSpec struct {
	Label      string
	Executable string
	Args       []string
	Env        map[string]string
	LogPath    string
}

// AgentManager installs and removes the background sync agent.
type AgentManager interface {
	Install(AgentSpec) error
	Uninstall(label string) error
	// Status reports whether the agent is installed and loaded.
	Status(label string) (installed, loaded bool, err error)
}

// agentLabel names the agent after the database, so a test or second vault
// (MAC_SECRETS_DB) gets its own.
func agentLabel(dbPath string) string {
	def, _ := DefaultDBPath()
	if dbPath == def {
		return "mac-secrets.sync"
	}
	sum := sha256.Sum256([]byte(dbPath))
	return "mac-secrets.sync." + hex.EncodeToString(sum[:4])
}

// launchd manages ~/Library/LaunchAgents/<label>.plist in the user's GUI
// session, where the Keychain is available.
type launchd struct{}

func plistPath(label string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", label+".plist"), nil
}

func domain() string { return fmt.Sprintf("gui/%d", os.Getuid()) }

func xmlText(s string) string {
	var b bytes.Buffer
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

func renderPlist(s AgentSpec) []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>` + xmlText(s.Label) + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + xmlText(s.Executable) + `</string>
`)
	for _, a := range s.Args {
		b.WriteString("\t\t<string>" + xmlText(a) + "</string>\n")
	}
	b.WriteString("\t</array>\n")
	if len(s.Env) > 0 {
		b.WriteString("\t<key>EnvironmentVariables</key>\n\t<dict>\n")
		for k, v := range s.Env {
			b.WriteString("\t\t<key>" + xmlText(k) + "</key><string>" + xmlText(v) + "</string>\n")
		}
		b.WriteString("\t</dict>\n")
	}
	b.WriteString(`	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key>
	<dict><key>SuccessfulExit</key><false/></dict>
	<key>ThrottleInterval</key><integer>30</integer>
	<key>ProcessType</key><string>Background</string>
	<key>StandardOutPath</key><string>` + xmlText(s.LogPath) + `</string>
	<key>StandardErrorPath</key><string>` + xmlText(s.LogPath) + `</string>
</dict>
</plist>
`)
	return []byte(b.String())
}

func (launchd) Install(s AgentSpec) error {
	path, err := plistPath(s.Label)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.LogPath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, renderPlist(s), 0o644); err != nil {
		return err
	}
	exec.Command("launchctl", "bootout", domain()+"/"+s.Label).Run() // replace a running copy
	if out, err := exec.Command("launchctl", "bootstrap", domain(), path).CombinedOutput(); err != nil {
		return fmt.Errorf("launchctl bootstrap: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (launchd) Uninstall(label string) error {
	path, err := plistPath(label)
	if err != nil {
		return err
	}
	exec.Command("launchctl", "bootout", domain()+"/"+label).Run()
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (launchd) Status(label string) (bool, bool, error) {
	path, err := plistPath(label)
	if err != nil {
		return false, false, err
	}
	if _, err := os.Stat(path); err != nil {
		return false, false, nil
	}
	loaded := exec.Command("launchctl", "print", domain()+"/"+label).Run() == nil
	return true, loaded, nil
}

// computerName is the Mac's name from System Settings, used to label it in
// the other Macs' views.
func computerName() string {
	if out, err := exec.Command("scutil", "--get", "ComputerName").Output(); err == nil {
		if n := strings.TrimSpace(string(out)); n != "" {
			return n
		}
	}
	h, _ := os.Hostname()
	return strings.TrimSuffix(h, ".local")
}
