package guard

import (
	"path/filepath"
	"strings"
)

// AgentContext describes whether mac-secrets is running inside an AI agent
// session, and which signal triggered detection.
type AgentContext struct {
	IsAgent bool   `json:"is_agent"`
	Signal  string `json:"signal,omitempty"`
}

// agentEnvVars are environment variables set by common AI coding agents.
var agentEnvVars = []string{
	"AI_AGENT",
	"CLAUDECODE",
	"CLAUDE_CODE",
	"CODEX",
	"CODEX_CI",
	"CODEX_SANDBOX",
	"CODEX_THREAD_ID",
	"CURSOR_AGENT",
	"AIDER",
	"AIDER_SESSION",
	"OPENCODE",
	"GEMINI_CLI",
	"ANTIGRAVITY_AGENT",
	"CLINE",
	"GOOSE_SESSION",
	"MAC_SECRETS_AGENT_MODE",
}

// agentParentNames are executable basenames of known AI agent runtimes,
// checked only when running without a TTY.
var agentParentNames = map[string]bool{
	"claude":          true,
	"claude-code":     true,
	"codex":           true,
	"cursor-agent":    true,
	"aider":           true,
	"opencode":        true,
	"gemini":          true,
	"antigravity-acp": true,
	"cline":           true,
	"goose":           true,
	"amp":             true,
}

func envTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "false", "no", "off":
		return false
	default:
		return true
	}
}

// DetectAgentSession detects whether the current invocation comes from an AI
// agent via known environment variables or (when non-TTY) ancestor process
// names.
func DetectAgentSession(getenv func(string) string, stdinTTY, stdoutTTY bool, parentPaths []string) AgentContext {
	if getenv != nil {
		for _, k := range agentEnvVars {
			if envTruthy(getenv(k)) {
				return AgentContext{IsAgent: true, Signal: "env:" + k}
			}
		}
	}
	if !stdinTTY && !stdoutTTY {
		for _, p := range parentPaths {
			base := strings.ToLower(filepath.Base(strings.TrimSpace(p)))
			if agentParentNames[base] {
				return AgentContext{IsAgent: true, Signal: "parent:" + base}
			}
		}
	}
	return AgentContext{}
}
