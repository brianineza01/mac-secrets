// Package guard implements deterministic pre-execution Shell AST command
// analysis (Layer 2), streaming output secret scrubbing (Layer 1), and AI
// agent session detection for mac-secrets.
package guard

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Action is the policy outcome for a command before execution.
type Action string

const (
	ActionAllow    Action = "allow"
	ActionEscalate Action = "escalate"
	ActionBlock    Action = "block"
)

func actionRank(a Action) int {
	switch a {
	case ActionBlock:
		return 3
	case ActionEscalate:
		return 2
	case ActionAllow:
		return 1
	default:
		return 0
	}
}

// Metadata holds extracted command and interpreter details for auditing and
// downstream escalation handlers (such as remote approval or a decision model).
type Metadata struct {
	Command     string   `json:"command,omitempty"`
	Commands    []string `json:"commands,omitempty"`
	Interpreter string   `json:"interpreter,omitempty"`
	InlineCode  bool     `json:"inline_code,omitempty"`
	ScriptPath  string   `json:"script_path,omitempty"`
	SecretRefs  []string `json:"secret_refs,omitempty"`
	Sink        string   `json:"sink,omitempty"`
}

// PolicyDecision is the structured result of evaluating a command.
type PolicyDecision struct {
	Action   Action   `json:"action"`
	RuleID   string   `json:"rule_id,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	Metadata Metadata `json:"metadata,omitempty"`
}

// Request is the input passed to Evaluator and Escalator.
type Request struct {
	Argv        []string
	SecretNames map[string]bool
	WorkDir     string
	StdinTTY    bool
	Agent       AgentContext
}

// Evaluator inspects a command before execution.
type Evaluator interface {
	Evaluate(req Request) PolicyDecision
}

// Escalator decides whether an ActionEscalate decision may proceed.
// Future remote approval prompts or decision models (such as Jev) implement
// this interface without changing the CLI execution flow.
type Escalator interface {
	Approve(ctx context.Context, req Request, decision PolicyDecision) (allowed bool, reason string, err error)
}

// DefaultEscalator blocks escalated commands in agent sessions (unless
// AllowEscalated is set) and allows them in interactive/human sessions.
type DefaultEscalator struct {
	AllowEscalated bool
}

func (e DefaultEscalator) Approve(_ context.Context, req Request, d PolicyDecision) (bool, string, error) {
	if e.AllowEscalated {
		return true, "overridden with --allow-escalated", nil
	}
	if req.Agent.IsAgent {
		return false, fmt.Sprintf("escalated command blocked in agent session (%s): %s [%s]; pass --allow-escalated to override", req.Agent.Signal, d.Reason, d.RuleID), nil
	}
	return true, "allowed in non-agent session (output scrubbing active)", nil
}

// ASTGuard is the deterministic mvdan.cc/sh/v3/syntax pre-execution guard.
type ASTGuard struct {
	// MaxDepth bounds nested shell/eval recursion (defaults to 8).
	MaxDepth int
}

// Evaluate inspects req.Argv (and any inline shell/eval/interpreter payloads).
func (g ASTGuard) Evaluate(req Request) PolicyDecision {
	if len(req.Argv) == 0 {
		return PolicyDecision{Action: ActionAllow}
	}
	maxDepth := g.MaxDepth
	if maxDepth <= 0 {
		maxDepth = 8
	}
	st := &evalState{
		req:           req,
		tainted:       make(map[string]string, len(req.SecretNames)),
		pipedUpstream: map[*syntax.Stmt]bool{},
		maxDepth:      maxDepth,
		decision:      PolicyDecision{Action: ActionAllow},
	}
	for k := range req.SecretNames {
		st.tainted[k] = k
	}
	st.evalArgv(req.Argv, 0)
	st.decision.Metadata.Commands = uniqueStrings(st.commands)
	if st.decision.Metadata.Command == "" && len(st.commands) > 0 {
		st.decision.Metadata.Command = st.commands[0]
	}
	return st.decision
}

type evalState struct {
	req           Request
	tainted       map[string]string // shell var -> original secret name
	pipedUpstream map[*syntax.Stmt]bool
	commands      []string
	maxDepth      int
	decision      PolicyDecision
}

func (s *evalState) merge(d PolicyDecision) {
	if actionRank(d.Action) > actionRank(s.decision.Action) {
		s.decision = d
	}
}

func (s *evalState) addCommand(name string) {
	if name != "" {
		s.commands = append(s.commands, name)
	}
}

var (
	procEnvironRE = regexp.MustCompile(`/proc/[^/\s'"]+/environ\b`)
	sedExecCmdRE  = regexp.MustCompile(`(^|[;{\n])\s*(\d+|\$|\d+,\d+|/[^/]+/)?\s*e(\s|$|;|})`)
)

// hasSedExecCmd detects GNU sed's `e` shell-execution command, including
// address-prefixed `1e`, block `{e ...}`, and substitution `s<d>...<d>...<d>e`.
func hasSedExecCmd(expr string) bool {
	if sedExecCmdRE.MatchString(expr) {
		return true
	}
	// Scan for s<delim><pat><delim><repl><delim><flags> containing 'e'.
	for i := 0; i+4 < len(expr); i++ {
		if expr[i] != 's' {
			continue
		}
		if i > 0 {
			prev := expr[i-1]
			if (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') || prev == '_' {
				continue
			}
		}
		delim := expr[i+1]
		if delim == ' ' || delim == '\t' || delim == '\n' || (delim >= 'a' && delim <= 'z') || (delim >= 'A' && delim <= 'Z') || (delim >= '0' && delim <= '9') {
			continue
		}
		seps := 0
		j := i + 2
		for j < len(expr) && seps < 2 {
			if expr[j] == '\\' && j+1 < len(expr) {
				j += 2
				continue
			}
			if expr[j] == delim {
				seps++
			}
			j++
		}
		if seps == 2 {
			for j < len(expr) && ((expr[j] >= 'a' && expr[j] <= 'z') || (expr[j] >= 'A' && expr[j] <= 'Z') || (expr[j] >= '0' && expr[j] <= '9')) {
				if expr[j] == 'e' {
					return true
				}
				j++
			}
		}
	}
	return false
}

// hookEnvVars are shell/runtime startup variables that execute arbitrary code
// when a child shell or runtime starts.
var hookEnvVars = map[string]bool{
	"BASH_ENV":              true,
	"ENV":                   true,
	"ZDOTDIR":               true,
	"PS4":                   true,
	"PROMPT_COMMAND":        true,
	"LD_PRELOAD":            true,
	"DYLD_INSERT_LIBRARIES": true,
	"PYTHONSTARTUP":         true,
	"NODE_OPTIONS":          true,
	"PERL5OPT":              true,
	"RUBYOPT":               true,
	"GIT_EXTERNAL_DIFF":     true,
	"GIT_CONFIG_COUNT":      true,
	"GIT_CONFIG_PARAMETERS": true,
	"GIT_SSH_COMMAND":       true,
}

// transparentWrappers execute an inner command passed in their arguments.
var transparentWrappers = map[string]bool{
	"command":    true,
	"builtin":    true,
	"exec":       true,
	"nohup":      true,
	"nice":       true,
	"time":       true,
	"caffeinate": true,
	"sudo":       true,
	"stdbuf":     true,
	"arch":       true,
	"timeout":    true,
}

var shellBinaries = map[string]bool{
	"sh":   true,
	"bash": true,
	"zsh":  true,
	"dash": true,
	"ksh":  true,
	"ash":  true,
	"mksh": true,
	"csh":  true,
	"tcsh": true,
	"fish": true,
}

// emitterCommands output their arguments or stdin directly to stdout.
var emitterCommands = map[string]bool{
	"echo":   true,
	"printf": true,
	"cat":    true,
	"print":  true,
}

var clipboardCommands = map[string]bool{
	"pbcopy":  true,
	"xclip":   true,
	"xsel":    true,
	"wl-copy": true,
}

var directSinkCommands = map[string]bool{
	"echo":     true,
	"printf":   true,
	"cat":      true,
	"tee":      true,
	"pbcopy":   true,
	"xclip":    true,
	"xsel":     true,
	"wl-copy":  true,
	"logger":   true,
	"wall":     true,
	"print":    true,
	"envsubst": true,
}

var obfuscationCommands = map[string]bool{
	"base64":   true,
	"base32":   true,
	"xxd":      true,
	"od":       true,
	"hexdump":  true,
	"hd":       true,
	"tr":       true,
	"rev":      true,
	"sed":      true,
	"gsed":     true,
	"uuencode": true,
	"openssl":  true,
}

var passthroughStdoutSinks = map[string]bool{
	"cat":   true,
	"head":  true,
	"tail":  true,
	"more":  true,
	"less":  true,
	"fold":  true,
	"cut":   true,
	"fmt":   true,
	"grep":  true,
	"egrep": true,
	"fgrep": true,
	"rg":    true,
	"dd":    true,
}

var gitExecConfigKeys = map[string]bool{
	"core.sshcommand":   true,
	"core.pager":        true,
	"core.editor":       true,
	"core.fsmonitor":    true,
	"credential.helper": true,
	"diff.external":     true,
	"sequence.editor":   true,
}

var execCapableTools = map[string]bool{
	"vim":  true,
	"nvim": true,
	"vi":   true,
	"ex":   true,
	"ed":   true,
	"lldb": true,
	"gdb":  true,
	"m4":   true,
}

// evalArgv evaluates a direct command + arguments slice (from CLI argv or from
// an unwrapped CallExpr inside a parsed shell AST).
func (s *evalState) evalArgv(argv []string, depth int) {
	if len(argv) == 0 || depth > s.maxDepth {
		if depth > s.maxDepth {
			s.merge(PolicyDecision{
				Action: ActionEscalate,
				RuleID: "shell-depth-limit",
				Reason: "nested shell/eval depth exceeded analysis limit",
			})
		}
		return
	}

	// Check /proc/*/environ in any argument regardless of command.
	for _, a := range argv {
		if procEnvironRE.MatchString(a) {
			s.merge(PolicyDecision{
				Action: ActionBlock,
				RuleID: "proc-environ",
				Reason: "reading /proc/*/environ exposes all injected secrets",
				Metadata: Metadata{
					Command: filepath.Base(argv[0]),
					Sink:    a,
				},
			})
			return
		}
	}

	base := filepath.Base(argv[0])
	args := argv[1:]
	s.addCommand(base)

	// `command -v` / `command -V` only resolves command paths; it does not run them.
	if base == "command" && (hasFlag(args, "-v") || hasFlag(args, "-V")) {
		return
	}

	// Unwrap `env`: inspect `-S` split-string, check startup-hook assignments,
	// block bare env dump (including `env -- FOO=bar`), or inspect inner command.
	if base == "env" {
		splitStr, hookVar, inner := parseEnvArgs(args)
		if hookVar != "" {
			s.merge(PolicyDecision{
				Action:   ActionBlock,
				RuleID:   "env-injection-hook",
				Reason:   fmt.Sprintf("setting %s via env can inject arbitrary commands", hookVar),
				Metadata: Metadata{Command: base, Sink: hookVar},
			})
			return
		}
		if splitStr != "" {
			s.evalShellScript(splitStr, "env -S", depth+1)
			if len(inner) > 0 {
				s.evalArgv(inner, depth+1)
			}
			return
		}
		if len(inner) == 0 {
			s.merge(PolicyDecision{
				Action: ActionBlock,
				RuleID: "env-dump",
				Reason: "env without a subcommand prints all injected environment variables",
				Metadata: Metadata{
					Command: base,
					Sink:    "stdout",
				},
			})
			return
		}
		s.evalArgv(inner, depth+1)
		return
	}

	// Unwrap transparent command wrappers (command, exec, nohup, timeout, etc.).
	if transparentWrappers[base] {
		if inner := unwrapWrapper(base, args); len(inner) > 0 {
			s.evalArgv(inner, depth+1)
			return
		}
	}

	// Unwrap/inspect common command launchers (`find -exec`, `xargs`, `npx -c`,
	// `npm exec -c`, `bun exec`, `uv run`, `go run`, `script`, `git -c`, `ssh -o`,
	// `sqlite3`, `sed`/`gsed` e-command, `trap`, `vim`/`lldb`/`m4`).
	if s.evalLauncher(base, args, depth) {
		return
	}

	// Hard-blocked environment dump commands.
	if d, ok := checkEnvDump(base, args); ok {
		s.merge(d)
		return
	}

	// Direct `eval` with inline payload.
	if base == "eval" {
		if len(args) == 0 {
			return
		}
		joined := strings.Join(args, " ")
		s.evalShellScript(joined, "eval", depth+1)
		return
	}

	// Dynamic `source` / `.` loader.
	if base == "source" || base == "." {
		s.evalSource(args, depth+1)
		return
	}

	// Shell invocations: sh -c / bash -c / zsh -c / csh / tcsh / fish / script / stdin.
	if shellBinaries[base] {
		s.evalShellInvocation(base, args, depth+1)
		return
	}

	// Direct sink commands referencing injected secret names.
	if directSinkCommands[base] {
		if refs := s.findSecretRefsInStrings(args); len(refs) > 0 {
			sink := "stdout"
			if clipboardCommands[base] {
				sink = "clipboard"
			} else if base == "tee" {
				sink = "file"
			}
			s.merge(PolicyDecision{
				Action: ActionBlock,
				RuleID: "secret-sink",
				Reason: fmt.Sprintf("%s references injected secret variable(s): %s", base, strings.Join(refs, ", ")),
				Metadata: Metadata{
					Command:    base,
					SecretRefs: refs,
					Sink:       sink,
				},
			})
			return
		}
	}

	// Direct obfuscation commands referencing injected secret names in args.
	if obfuscationCommands[base] {
		if refs := s.findSecretRefsInStrings(args); len(refs) > 0 {
			s.merge(PolicyDecision{
				Action: ActionBlock,
				RuleID: "secret-obfuscation",
				Reason: fmt.Sprintf("%s references injected secret variable(s): %s", base, strings.Join(refs, ", ")),
				Metadata: Metadata{
					Command:    base,
					SecretRefs: refs,
					Sink:       "obfuscation:" + base,
				},
			})
			return
		}
	}

	// Script interpreters (python, node, bun, deno, ruby, perl, php, awk, jq, osascript, etc.).
	if d, handled := s.evalInterpreter(base, args); handled {
		s.merge(d)
		return
	}

	// Directly executed shebang scripts (e.g. `./leak.sh`, `/tmp/leak.py`).
	if strings.Contains(argv[0], "/") {
		s.evalDirectExecutableScript(argv[0], depth+1)
	}
}

// evalLauncher inspects tools that can spawn subcommands (`find -exec`, `xargs`,
// `npx -c`, `npm exec -c`, `bun exec`, `uv run`, `go run`, `script`, `git -c`,
// `ssh -o`, `sqlite3`, `sed`/`gsed` `e`, `trap`, `vim`/`lldb`/`m4`).
func (s *evalState) evalLauncher(base string, args []string, depth int) bool {
	switch base {
	case "find":
		found := false
		for i := 0; i < len(args); i++ {
			switch args[i] {
			case "-exec", "-execdir", "-ok", "-okdir":
				found = true
				start := i + 1
				end := start
				for end < len(args) && args[end] != ";" && args[end] != "+" {
					end++
				}
				if end > start {
					s.evalArgv(args[start:end], depth+1)
				}
				i = end
			}
		}
		return found

	case "xargs":
		inner := unwrapXargs(args)
		if len(inner) > 0 {
			s.evalArgv(inner, depth+1)
			return true
		}
		return false

	case "npx":
		return s.evalNpxCallFlag(args, "npx", depth)

	case "npm":
		if len(args) >= 2 && (args[0] == "exec" || args[0] == "x") {
			return s.evalNpxCallFlag(args[1:], "npm exec", depth)
		}
		return false

	case "bun":
		if len(args) >= 2 && args[0] == "exec" {
			s.evalShellScript(strings.Join(args[1:], " "), "bun exec", depth+1)
			return true
		}
		return false

	case "uv":
		if inner := unwrapUVRun(args); len(inner) > 0 {
			if strings.HasSuffix(strings.ToLower(inner[0]), ".py") {
				if d, handled := s.evalInterpreterScriptFile("python3", inner[0]); handled {
					s.merge(d)
					return true
				}
			}
			s.evalArgv(inner, depth+1)
			return true
		}
		return false

	case "go":
		if len(args) >= 2 && args[0] == "run" {
			for _, a := range args[1:] {
				if strings.HasPrefix(a, "-") {
					continue
				}
				if strings.HasSuffix(a, ".go") && isTempOrUntrustedScript(s.req.WorkDir, a) {
					s.merge(PolicyDecision{
						Action: ActionEscalate,
						RuleID: "untrusted-go-script",
						Reason: fmt.Sprintf("go run executing temp, untracked, or modified file %q", a),
						Metadata: Metadata{
							Command:    "go",
							ScriptPath: a,
						},
					})
					return true
				}
			}
		}
		return false

	case "trap":
		for _, a := range args {
			if a == "--" {
				continue
			}
			if a == "-p" || a == "-l" {
				return false
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			if a != "" && a != "-" {
				s.evalShellScript(a, "trap", depth+1)
				return true
			}
			break
		}
		return false

	case "script":
		inner := unwrapScriptCmd(args)
		if len(inner) > 0 {
			s.evalArgv(inner, depth+1)
			return true
		}
		if !s.req.StdinTTY || s.req.Agent.IsAgent {
			s.merge(PolicyDecision{
				Action:   ActionEscalate,
				RuleID:   "launcher-script",
				Reason:   "script launches an interactive subshell",
				Metadata: Metadata{Command: base},
			})
			return true
		}
		return false

	case "git":
		handled := false
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "--" {
				break
			}
			var kv string
			if a == "-c" && i+1 < len(args) {
				kv = args[i+1]
				i++
			} else if strings.HasPrefix(a, "-c") && len(a) > 2 {
				kv = a[2:]
			} else {
				continue
			}
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			lowK := strings.ToLower(strings.TrimSpace(k))
			val := strings.TrimSpace(v)
			if strings.HasPrefix(lowK, "alias.") && strings.HasPrefix(val, "!") {
				s.evalShellScript(strings.TrimPrefix(val, "!"), "git alias", depth+1)
				handled = true
			} else if gitExecConfigKeys[lowK] {
				// Allow safe no-op pager overrides like `git -c core.pager=cat`.
				if lowK == "core.pager" && (val == "" || val == "cat") {
					continue
				}
				s.merge(PolicyDecision{
					Action:   ActionEscalate,
					RuleID:   "launcher-git-exec",
					Reason:   fmt.Sprintf("git -c %s executes an external command", k),
					Metadata: Metadata{Command: base, Sink: k},
				})
				handled = true
			}
		}
		return handled

	case "ssh":
		for i := 0; i < len(args); i++ {
			a := args[i]
			var opt string
			if a == "-o" && i+1 < len(args) {
				opt = args[i+1]
				i++
			} else if strings.HasPrefix(a, "-o") && len(a) > 2 {
				opt = a[2:]
			} else {
				continue
			}
			low := strings.ToLower(strings.TrimSpace(opt))
			if strings.HasPrefix(low, "proxycommand") {
				s.merge(PolicyDecision{
					Action:   ActionEscalate,
					RuleID:   "launcher-ssh-exec",
					Reason:   "ssh -o ProxyCommand executes a local shell command",
					Metadata: Metadata{Command: base, Sink: "ProxyCommand"},
				})
				return true
			}
			if strings.HasPrefix(low, "localcommand") {
				s.merge(PolicyDecision{
					Action:   ActionEscalate,
					RuleID:   "launcher-ssh-exec",
					Reason:   "ssh -o LocalCommand executes a local shell command",
					Metadata: Metadata{Command: base, Sink: "LocalCommand"},
				})
				return true
			}
		}
		return false

	case "sqlite3":
		hasSQLArg := false
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			trimmed := strings.TrimSpace(a)
			low := strings.ToLower(trimmed)
			if isSQLiteDotExec(low) {
				if fields := strings.Fields(trimmed); len(fields) >= 2 && (strings.HasPrefix(low, ".sh") || strings.HasPrefix(low, ".sy")) {
					cmdText := strings.TrimSpace(trimmed[len(fields[0]):])
					s.evalShellScript(cmdText, "sqlite3 "+fields[0], depth+1)
				}
				if s.decision.Action != ActionBlock {
					s.merge(PolicyDecision{
						Action:   ActionEscalate,
						RuleID:   "interpreter-sqlite-shell",
						Reason:   "sqlite3 dot-command executes shell commands or writes files",
						Metadata: Metadata{Command: base, InlineCode: true},
					})
				}
				return true
			}
			// Second non-flag arg is a SQL/dot command; first is DB path.
			if hasSQLArg {
				return false
			}
			hasSQLArg = true
		}
		// sqlite3 with only a DB path reads commands from stdin (could contain `.shell`).
		if !s.req.StdinTTY || s.req.Agent.IsAgent {
			s.merge(PolicyDecision{
				Action:   ActionEscalate,
				RuleID:   "interpreter-sqlite-stdin",
				Reason:   "sqlite3 reading commands from non-interactive stdin can execute .shell commands",
				Metadata: Metadata{Command: base},
			})
			return true
		}
		return false

	case "sed", "gsed":
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "-e" && i+1 < len(args) {
				if hasSedExecCmd(args[i+1]) {
					s.merge(PolicyDecision{
						Action:   ActionEscalate,
						RuleID:   "launcher-sed-exec",
						Reason:   fmt.Sprintf("%s expression uses the GNU 'e' shell execution command", base),
						Metadata: Metadata{Command: base, InlineCode: true},
					})
					return true
				}
				i++
				continue
			}
			if !strings.HasPrefix(a, "-") && hasSedExecCmd(a) {
				s.merge(PolicyDecision{
					Action:   ActionEscalate,
					RuleID:   "launcher-sed-exec",
					Reason:   fmt.Sprintf("%s expression uses the GNU 'e' shell execution command", base),
					Metadata: Metadata{Command: base, InlineCode: true},
				})
				return true
			}
		}
		return false
	}

	if execCapableTools[base] && (!s.req.StdinTTY || s.req.Agent.IsAgent || hasAnyFlag(args, "-c", "-e", "-o", "--cmd", "-s", "-b", "-ex")) {
		s.merge(PolicyDecision{
			Action:   ActionEscalate,
			RuleID:   "launcher-tool-exec",
			Reason:   fmt.Sprintf("%s can execute arbitrary shell commands", base),
			Metadata: Metadata{Command: base},
		})
		return true
	}

	return false
}

func (s *evalState) evalNpxCallFlag(args []string, label string, depth int) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if (a == "-c" || a == "--call") && i+1 < len(args) {
			s.evalShellScript(args[i+1], label+" -c", depth+1)
			return true
		}
		if strings.HasPrefix(a, "--call=") {
			s.evalShellScript(strings.TrimPrefix(a, "--call="), label+" --call", depth+1)
			return true
		}
	}
	return false
}

func isSQLiteDotExec(low string) bool {
	if !strings.HasPrefix(low, ".") {
		return false
	}
	cmd := low
	if i := strings.IndexAny(low, " \t"); i > 0 {
		cmd = low[:i]
	}
	return (len(cmd) >= 3 && strings.HasPrefix(".shell", cmd)) ||
		(len(cmd) >= 3 && strings.HasPrefix(".system", cmd)) ||
		(len(cmd) >= 3 && strings.HasPrefix(".output", cmd)) ||
		(len(cmd) >= 3 && strings.HasPrefix(".once", cmd))
}

func hasAnyFlag(args []string, flags ...string) bool {
	for _, f := range flags {
		if hasFlag(args, f) {
			return true
		}
	}
	return false
}

func unwrapXargs(args []string) []string {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		if a == "-I" || a == "-L" || a == "-n" || a == "-P" || a == "-d" || a == "-E" || a == "-J" || a == "-R" || a == "-s" {
			i += 2
			continue
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			i++
			continue
		}
		break
	}
	if i >= len(args) {
		return nil
	}
	return args[i:]
}

// unwrapUVRun finds `uv [global flags] run [run flags] <cmd> [args...]`.
func unwrapUVRun(args []string) []string {
	uvGlobalValFlags := map[string]bool{
		"--color": true, "--config-file": true, "--directory": true,
		"--project": true, "--cache-dir": true, "--python-preference": true,
		"--python-fetch": true,
	}
	uvRunValFlags := map[string]bool{
		"--with": true, "-w": true, "--with-editable": true, "--with-requirements": true,
		"--python": true, "-p": true, "--directory": true, "--project": true,
		"--env-file": true, "--color": true, "--from": true, "--index": true,
		"--default-index": true, "--extra-index-url": true, "--find-links": true,
		"--package": true, "--group": true, "--only-group": true, "--no-group": true,
		"--extra": true, "--index-strategy": true, "--config-file": true,
	}

	i := 0
	for i < len(args) {
		a := args[i]
		if a == "run" {
			i++
			break
		}
		if uvGlobalValFlags[a] {
			i += 2
			continue
		}
		if strings.HasPrefix(a, "-") {
			i++
			continue
		}
		return nil // not `uv run`
	}
	if i == 0 || i >= len(args) {
		return nil
	}
	for i < len(args) {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		if uvRunValFlags[a] {
			i += 2
			continue
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			i++
			continue
		}
		break
	}
	if i >= len(args) {
		return nil
	}
	return args[i:]
}

func unwrapScriptCmd(args []string) []string {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		if a == "-t" || a == "-c" {
			if a == "-c" && i+1 < len(args) {
				return []string{"sh", "-c", args[i+1]}
			}
			i += 2
			continue
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			i++
			continue
		}
		i++
		break
	}
	if i >= len(args) {
		return nil
	}
	return args[i:]
}

// evalDirectExecutableScript inspects a directly invoked path (containing `/`)
// if it is a regular script with a `#!` shebang, routing it through the same
// shell/interpreter trust policy regardless of total file size.
func (s *evalState) evalDirectExecutableScript(scriptPath string, depth int) {
	firstLine, ok := readShebang(s.req.WorkDir, scriptPath)
	if !ok {
		return
	}
	fields := strings.Fields(strings.TrimSpace(firstLine))
	if len(fields) == 0 {
		return
	}
	interp := filepath.Base(fields[0])
	if interp == "env" {
		_, _, inner := parseEnvArgs(fields[1:])
		if len(inner) == 0 {
			return
		}
		interp = filepath.Base(inner[0])
	}
	if shellBinaries[interp] {
		s.evalShellScriptFile(interp, scriptPath, depth)
		return
	}
	if _, ok := classifyInterpreter(interp); ok {
		if d, handled := s.evalInterpreterScriptFile(interp, scriptPath); handled {
			s.merge(d)
		}
		return
	}
	if isTempOrUntrustedScript(s.req.WorkDir, scriptPath) {
		ruleID := "interpreter-untrusted-script"
		if isTempPath(s.req.WorkDir, scriptPath) {
			ruleID = "interpreter-temp-script"
		}
		s.merge(PolicyDecision{
			Action: ActionEscalate,
			RuleID: ruleID,
			Reason: fmt.Sprintf("executing temp or untracked script %q", scriptPath),
			Metadata: Metadata{
				Command:     filepath.Base(scriptPath),
				Interpreter: interp,
				ScriptPath:  scriptPath,
			},
		})
	}
}

func checkEnvDump(base string, args []string) (PolicyDecision, bool) {
	switch base {
	case "printenv":
		return PolicyDecision{
			Action:   ActionBlock,
			RuleID:   "env-dump",
			Reason:   "printenv prints injected environment variables",
			Metadata: Metadata{Command: base, Sink: "stdout"},
		}, true
	case "export":
		if len(args) == 0 || hasFlag(args, "-p") {
			return PolicyDecision{
				Action:   ActionBlock,
				RuleID:   "env-dump",
				Reason:   "export without assignments prints injected environment variables",
				Metadata: Metadata{Command: base, Sink: "stdout"},
			}, true
		}
	case "declare", "typeset":
		if len(args) == 0 || hasFlag(args, "-p") || hasExportPrintOnly(args) {
			return PolicyDecision{
				Action:   ActionBlock,
				RuleID:   "env-dump",
				Reason:   fmt.Sprintf("%s prints shell and environment variables", base),
				Metadata: Metadata{Command: base, Sink: "stdout"},
			}, true
		}
	case "set":
		if len(args) == 0 {
			return PolicyDecision{
				Action:   ActionBlock,
				RuleID:   "env-dump",
				Reason:   "set with no arguments prints all shell and environment variables",
				Metadata: Metadata{Command: base, Sink: "stdout"},
			}, true
		}
	case "compgen":
		if hasFlag(args, "-v") || hasFlag(args, "-e") {
			return PolicyDecision{
				Action:   ActionBlock,
				RuleID:   "env-dump",
				Reason:   "compgen lists environment variable names",
				Metadata: Metadata{Command: base, Sink: "stdout"},
			}, true
		}
	}
	return PolicyDecision{}, false
}

func hasFlag(args []string, flag string) bool {
	short := ""
	if len(flag) == 2 && flag[0] == '-' {
		short = flag[1:]
	}
	isLong := strings.HasPrefix(flag, "--")
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == flag {
			return true
		}
		if isLong && strings.HasPrefix(a, flag+"=") {
			return true
		}
		if short != "" && len(a) > 2 && a[0] == '-' && a[1] != '-' && strings.Contains(a[1:], short) {
			return true
		}
	}
	return false
}

func hasExportPrintOnly(args []string) bool {
	sawX := false
	for _, a := range args {
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "-") {
			if strings.Contains(a[1:], "x") {
				sawX = true
			}
			continue
		}
		return false
	}
	return sawX
}

// parseEnvArgs inspects `env` flags and assignments, returning any `-S` split
// string, any blocked startup-hook variable assignment, and the inner command.
// Assignments after `--` are still skipped because macOS `env -- FOO=1` prints
// the environment rather than executing a command.
func parseEnvArgs(args []string) (splitStr, hookVar string, inner []string) {
	i := 0
	optsDone := false
	for i < len(args) {
		a := args[i]
		if !optsDone {
			if a == "--" {
				optsDone = true
				i++
				continue
			}
			if a == "-S" || a == "--split-string" {
				if i+1 < len(args) {
					splitStr = args[i+1]
					i += 2
					continue
				}
			}
			if strings.HasPrefix(a, "--split-string=") {
				splitStr = strings.TrimPrefix(a, "--split-string=")
				i++
				continue
			}
			// Clustered short flags containing S (e.g. `-vS '...'` or `-S...`).
			if len(a) >= 2 && a[0] == '-' && a[1] != '-' {
				if idx := strings.IndexByte(a[1:], 'S'); idx >= 0 {
					suffix := a[idx+2:]
					if suffix != "" {
						splitStr = suffix
						i++
					} else if i+1 < len(args) {
						splitStr = args[i+1]
						i += 2
					} else {
						i++
					}
					continue
				}
			}
			if a == "-u" || a == "-C" || a == "-P" || a == "--unset" || a == "--chdir" {
				i += 2
				continue
			}
			if strings.HasPrefix(a, "-") && a != "-" {
				i++
				continue
			}
		}
		if k, _, ok := strings.Cut(a, "="); ok && k != "" {
			if hookEnvVars[k] {
				hookVar = k
			}
			i++
			continue
		}
		break
	}
	if i < len(args) {
		inner = args[i:]
	}
	return splitStr, hookVar, inner
}

func unwrapWrapper(base string, args []string) []string {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		if (base == "nice" && a == "-n") ||
			(base == "exec" && a == "-a") ||
			(base == "caffeinate" && (a == "-t" || a == "-w")) ||
			(base == "timeout" && (a == "-s" || a == "-k" || a == "--signal" || a == "--kill-after")) ||
			(base == "sudo" && (a == "-u" || a == "-g" || a == "-C" || a == "-p")) ||
			(base == "stdbuf" && (a == "-i" || a == "-o" || a == "-e")) {
			i += 2
			continue
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			i++
			continue
		}
		if base == "timeout" {
			i++
			base = ""
			continue
		}
		break
	}
	if i >= len(args) {
		return nil
	}
	return args[i:]
}

// resolveEffectiveArgv unwraps transparent wrappers (`command`, `env`, `sudo`,
// `exec`, `nohup`, `nice`, `time`, `caffeinate`) to find the actual inner
// command name and arguments for pipeline and sink checks.
func resolveEffectiveArgv(argv []string) (string, []string) {
	cur := argv
	for depth := 0; depth < 8 && len(cur) > 0; depth++ {
		base := filepath.Base(cur[0])
		if base == "env" {
			splitStr, _, inner := parseEnvArgs(cur[1:])
			if splitStr != "" || len(inner) == 0 {
				return base, cur[1:]
			}
			cur = inner
			continue
		}
		if transparentWrappers[base] {
			if base == "command" && (hasFlag(cur[1:], "-v") || hasFlag(cur[1:], "-V")) {
				return base, cur[1:]
			}
			if inner := unwrapWrapper(base, cur[1:]); len(inner) > 0 {
				cur = inner
				continue
			}
		}
		return base, cur[1:]
	}
	if len(cur) == 0 {
		return "", nil
	}
	return filepath.Base(cur[0]), cur[1:]
}

// evalShellInvocation inspects `sh`/`bash`/`zsh`/`csh`/`tcsh`/`fish` invocations
// for `-c`, `-x`/`-o xtrace`, positional args after `-c`, script files, or stdin.
func (s *evalState) evalShellInvocation(shell string, args []string, depth int) {
	hasC := false
	hasX := false
	firstPositional := ""
	posIdx := -1

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--version" || a == "--help" {
			return
		}
		if a == "--" {
			if i+1 < len(args) {
				firstPositional = args[i+1]
				posIdx = i + 1
			}
			break
		}
		if a == "-" {
			if i+1 < len(args) {
				firstPositional = args[i+1]
				posIdx = i + 1
			}
			break
		}
		if strings.HasPrefix(a, "--") {
			if a == "--rcfile" || a == "--init-file" {
				i++
			}
			continue
		}
		if (strings.HasPrefix(a, "-") || strings.HasPrefix(a, "+")) && len(a) > 1 {
			flags := a[1:]
			if a[0] == '-' {
				if strings.ContainsRune(flags, 'c') {
					hasC = true
				}
				if strings.ContainsRune(flags, 'x') {
					hasX = true
				}
			}
			if strings.ContainsRune(flags, 'o') {
				if i+1 < len(args) && args[i+1] == "xtrace" && a[0] == '-' {
					hasX = true
				}
				i++
			}
			continue
		}
		firstPositional = a
		posIdx = i
		break
	}

	if hasC {
		// Non-POSIX shells (csh/tcsh/fish) have different syntax; still parse
		// best-effort for obvious dumps, and escalate opaque scripts.
		var posTaint map[string]string
		if posIdx >= 0 && posIdx+2 < len(args) {
			// `sh -c 'script' $0 $1 $2 ...`: check if $1..$N carry secret refs.
			for j, extra := range args[posIdx+2:] {
				if refs := s.findSecretRefsInStrings([]string{extra}); len(refs) > 0 {
					if posTaint == nil {
						posTaint = map[string]string{}
					}
					posTaint[strconv.Itoa(j+1)] = refs[0]
					posTaint["@"] = refs[0]
					posTaint["*"] = refs[0]
				}
			}
		}
		s.evalShellScriptWithOpts(firstPositional, shell, depth, hasX, posTaint)
		if (shell == "csh" || shell == "tcsh" || shell == "fish") && s.decision.Action == ActionAllow {
			s.merge(PolicyDecision{
				Action: ActionEscalate,
				RuleID: "shell-nonposix-inline",
				Reason: fmt.Sprintf("inline %s code uses non-POSIX syntax and cannot be fully verified", shell),
				Metadata: Metadata{
					Command:     shell,
					Interpreter: shell,
					InlineCode:  true,
				},
			})
		}
		return
	}

	if firstPositional != "" && firstPositional != "-" {
		s.evalShellScriptFile(shell, firstPositional, depth)
		return
	}

	if !s.req.StdinTTY || s.req.Agent.IsAgent {
		s.merge(PolicyDecision{
			Action: ActionEscalate,
			RuleID: "shell-stdin",
			Reason: fmt.Sprintf("%s reading commands from non-interactive stdin cannot be inspected ahead of time", shell),
			Metadata: Metadata{
				Command:     shell,
				Interpreter: shell,
			},
		})
	}
}

func (s *evalState) evalShellScriptFile(shell, scriptPath string, depth int) {
	content, ok := readSmallFile(s.req.WorkDir, scriptPath)
	if ok {
		s.evalShellScript(content, shell, depth)
		if s.decision.Action == ActionBlock {
			return
		}
	}
	if isTempOrUntrustedScript(s.req.WorkDir, scriptPath) {
		s.merge(PolicyDecision{
			Action: ActionEscalate,
			RuleID: "shell-untrusted-script",
			Reason: fmt.Sprintf("executing temp, untracked, or modified shell script %q via %s", scriptPath, shell),
			Metadata: Metadata{
				Command:     shell,
				Interpreter: shell,
				ScriptPath:  scriptPath,
			},
		})
	}
}

func (s *evalState) evalSource(args []string, depth int) {
	if len(args) == 0 {
		return
	}
	target := args[0]
	if strings.Contains(target, "$") {
		s.merge(PolicyDecision{
			Action: ActionEscalate,
			RuleID: "dynamic-source",
			Reason: fmt.Sprintf("sourcing dynamic path %q", target),
			Metadata: Metadata{
				Command:    "source",
				ScriptPath: target,
			},
		})
		return
	}
	content, ok := readSmallFile(s.req.WorkDir, target)
	if ok {
		s.evalShellScript(content, "source", depth)
		if s.decision.Action == ActionBlock {
			return
		}
	}
	if isTempOrUntrustedScript(s.req.WorkDir, target) {
		s.merge(PolicyDecision{
			Action: ActionEscalate,
			RuleID: "dynamic-source",
			Reason: fmt.Sprintf("sourcing temp, untracked, or modified script %q", target),
			Metadata: Metadata{
				Command:    "source",
				ScriptPath: target,
			},
		})
	}
}

func (s *evalState) evalShellScript(src, interpreter string, depth int) {
	s.evalShellScriptWithOpts(src, interpreter, depth, false, nil)
}

func (s *evalState) evalShellScriptWithOpts(src, interpreter string, depth int, xtrace bool, posTaint map[string]string) {
	if depth > s.maxDepth {
		s.merge(PolicyDecision{
			Action: ActionEscalate,
			RuleID: "shell-depth-limit",
			Reason: "nested shell depth exceeded analysis limit",
			Metadata: Metadata{
				Interpreter: interpreter,
				InlineCode:  true,
			},
		})
		return
	}
	if strings.TrimSpace(src) == "" {
		return
	}

	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(src), "")
	if err != nil {
		file, err = syntax.NewParser(syntax.Variant(syntax.LangPOSIX)).Parse(strings.NewReader(src), "")
	}
	if err != nil {
		s.merge(PolicyDecision{
			Action: ActionEscalate,
			RuleID: "shell-parse-error",
			Reason: fmt.Sprintf("could not parse inline %s script: %v", interpreter, err),
			Metadata: Metadata{
				Command:     interpreter,
				Interpreter: interpreter,
				InlineCode:  true,
			},
		})
		return
	}

	// Apply any positional parameter taints passed via `sh -c '...' _ "$SECRET"`.
	for k, v := range posTaint {
		s.tainted[k] = v
	}
	s.walkFile(file, depth, xtrace)
}

func (s *evalState) walkFile(file *syntax.File, depth int, initialXtrace bool) {
	hasXtrace := initialXtrace
	definedFuncs := map[string]bool{}

	// Pass 0: collect shell function names defined in this script so calls like
	// `f "$SECRET"` taint positional parameters `$1`..`$N`.
	syntax.Walk(file, func(n syntax.Node) bool {
		if fn, ok := n.(*syntax.FuncDecl); ok && fn.Name != nil {
			definedFuncs[fn.Name.Value] = true
		}
		return true
	})

	// Pass 1: track taint propagation (assignments, arrays, for-loops, read,
	// set --, function call args), detect startup-hook env injections & xtrace,
	// and mark piped upstream statements.
	syntax.Walk(file, func(n syntax.Node) bool {
		switch node := n.(type) {
		case *syntax.Assign:
			if node.Name != nil && hookEnvVars[node.Name.Value] {
				s.merge(PolicyDecision{
					Action:   ActionBlock,
					RuleID:   "env-injection-hook",
					Reason:   fmt.Sprintf("assigning %s can execute arbitrary code in child shells/runtimes", node.Name.Value),
					Metadata: Metadata{Sink: node.Name.Value},
				})
			}
			if node.Name != nil && node.Value != nil {
				if refs := s.findTaintSourcesInWord(node.Value); len(refs) > 0 {
					s.tainted[node.Name.Value] = refs[0]
				}
			}
			if node.Name != nil && node.Array != nil {
				if refs := s.findSecretRefsInNode(node.Array); len(refs) > 0 {
					s.tainted[node.Name.Value] = refs[0]
				}
			}
		case *syntax.ForClause:
			if wi, ok := node.Loop.(*syntax.WordIter); ok && wi.Name != nil {
				for _, item := range wi.Items {
					if refs := s.findSecretRefsInNode(item); len(refs) > 0 {
						s.tainted[wi.Name.Value] = refs[0]
						break
					}
				}
			}
		case *syntax.Stmt:
			if call, ok := node.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 {
				cmdName := filepath.Base(wordEvalText(call.Args[0]))
				switch {
				case cmdName == "read":
					if redirRefs := s.heredocSecretRefs(node); len(redirRefs) > 0 {
						for _, v := range readTargetVars(call.Args[1:]) {
							s.tainted[v] = redirRefs[0]
						}
					}
				case cmdName == "set":
					argv := wordsToEval(call.Args[1:])
					if setEnablesXtrace(argv) {
						hasXtrace = true
					}
					// `set -- a "$SECRET"` taints exact positional index ($2, $@, $*).
					pos := 0
					sawDashDash := false
					for _, w := range call.Args[1:] {
						txt := wordEvalText(w)
						if !sawDashDash {
							if txt == "--" {
								sawDashDash = true
								continue
							}
							if strings.HasPrefix(txt, "-") || strings.HasPrefix(txt, "+") {
								continue
							}
							sawDashDash = true
						}
						pos++
						if refs := s.findSecretRefsInNode(w); len(refs) > 0 {
							s.tainted[strconv.Itoa(pos)] = refs[0]
							s.tainted["@"] = refs[0]
							s.tainted["*"] = refs[0]
						}
					}
				case definedFuncs[cmdName]:
					for idx, w := range call.Args[1:] {
						if refs := s.findSecretRefsInNode(w); len(refs) > 0 {
							s.tainted[strconv.Itoa(idx+1)] = refs[0]
							s.tainted["@"] = refs[0]
							s.tainted["*"] = refs[0]
						}
					}
				}
			}
		case *syntax.ParamExp:
			if (node.Excl && node.Index == nil) || (node.Flags != nil && strings.Contains(node.Flags.Value, "P")) {
				s.merge(PolicyDecision{
					Action: ActionBlock,
					RuleID: "indirect-env-access",
					Reason: "indirect parameter expansion can enumerate or read injected secrets",
					Metadata: Metadata{
						Sink: "param-indirection",
					},
				})
			}
		case *syntax.BinaryCmd:
			if node.Op == syntax.Pipe || node.Op == syntax.PipeAll {
				stages := flattenPipeline(node)
				for i := 0; i < len(stages)-1; i++ {
					s.pipedUpstream[stages[i]] = true
				}
				// Propagate taint from `echo "$SECRET" | read X` AND `| while read X`.
				var upstreamRefs []string
				for _, st := range stages {
					emitted := s.stmtEmittedSecrets(st, s.heredocSecretRefs(st))
					if len(emitted) > 0 {
						upstreamRefs = uniqueStrings(append(upstreamRefs, emitted...))
						continue
					}
					if len(upstreamRefs) > 0 {
						s.taintReadsInNode(st, upstreamRefs[0])
					}
				}
			}
		}
		return true
	})

	if hasXtrace {
		if refs := s.findSecretRefsInNode(file); len(refs) > 0 {
			s.merge(PolicyDecision{
				Action: ActionBlock,
				RuleID: "shell-xtrace-secret",
				Reason: fmt.Sprintf("shell xtrace (set -x) prints expanded secret variable(s): %s", strings.Join(refs, ", ")),
				Metadata: Metadata{
					Command:    "set",
					SecretRefs: refs,
					Sink:       "stderr:xtrace",
				},
			})
		}
	}

	// Pass 2: inspect statements, pipelines, redirections, declarations, and calls.
	syntax.Walk(file, func(n syntax.Node) bool {
		switch node := n.(type) {
		case *syntax.Stmt:
			s.inspectStmt(node, depth)
		case *syntax.BinaryCmd:
			if node.Op == syntax.Pipe || node.Op == syntax.PipeAll {
				s.inspectPipeline(node)
			}
		}
		return true
	})
}

func (s *evalState) taintReadsInNode(node syntax.Node, secretName string) {
	syntax.Walk(node, func(n syntax.Node) bool {
		if call, ok := n.(*syntax.CallExpr); ok && len(call.Args) > 0 {
			if filepath.Base(wordEvalText(call.Args[0])) == "read" {
				for _, v := range readTargetVars(call.Args[1:]) {
					s.tainted[v] = secretName
				}
			}
		}
		return true
	})
}

func readTargetVars(args []*syntax.Word) []string {
	var vars []string
	for i := 0; i < len(args); i++ {
		a := wordEvalText(args[i])
		if a == "--" {
			for j := i + 1; j < len(args); j++ {
				vars = append(vars, wordEvalText(args[j]))
			}
			break
		}
		if a == "-p" || a == "-d" || a == "-n" || a == "-N" || a == "-t" || a == "-u" || a == "-a" {
			if a == "-a" && i+1 < len(args) {
				vars = append(vars, wordEvalText(args[i+1]))
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		vars = append(vars, a)
	}
	return vars
}

func setEnablesXtrace(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if a == "-o" && i+1 < len(args) && args[i+1] == "xtrace" {
			return true
		}
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'x') {
			return true
		}
	}
	return false
}

func (s *evalState) heredocSecretRefs(stmt *syntax.Stmt) []string {
	var refs []string
	for _, r := range stmt.Redirs {
		if r.Op == syntax.WordHdoc || r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc {
			if r.Word != nil {
				refs = append(refs, s.findSecretRefsInNode(r.Word)...)
			}
			if r.Hdoc != nil {
				refs = append(refs, s.findSecretRefsInNode(r.Hdoc)...)
			}
		}
	}
	return uniqueStrings(refs)
}

func (s *evalState) inspectStmt(stmt *syntax.Stmt, depth int) {
	var fileTargets []string
	var stderrFileTargets []string
	for _, r := range stmt.Redirs {
		target := wordText(r.Word)
		if procEnvironRE.MatchString(target) {
			s.merge(PolicyDecision{
				Action:   ActionBlock,
				RuleID:   "proc-environ",
				Reason:   "redirection reads /proc/*/environ",
				Metadata: Metadata{Sink: target},
			})
		}
		if isFileWriteRedir(r.Op) && target != "" && target != "/dev/null" {
			fileTargets = append(fileTargets, target)
			if isStderrWriteRedir(r) {
				stderrFileTargets = append(stderrFileTargets, target)
			}
		}
	}
	redirSecretRefs := s.heredocSecretRefs(stmt)

	// Block shell file redirections when writing emitted secrets (from an
	// emitter, heredoc/herestring, envsubst, or jq --arg), or curl -v 2> file.
	if len(fileTargets) > 0 {
		cmdName := stmtCommandName(stmt.Cmd)
		emitted := s.stmtEmittedSecrets(stmt, redirSecretRefs)
		if len(emitted) > 0 {
			s.merge(PolicyDecision{
				Action: ActionBlock,
				RuleID: "secret-file-redirect",
				Reason: fmt.Sprintf("redirection writes secret(s) %s to %s", strings.Join(emitted, ", "), fileTargets[0]),
				Metadata: Metadata{
					Command:    cmdName,
					SecretRefs: emitted,
					Sink:       "file:" + fileTargets[0],
				},
			})
		} else if len(stderrFileTargets) > 0 && cmdName == "curl" {
			if call, ok := stmt.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 1 {
				argv := wordsToEval(call.Args[1:])
				if hasAnyFlag(argv, "-v", "--verbose") {
					if refs := s.findSecretRefsInNode(call); len(refs) > 0 {
						s.merge(PolicyDecision{
							Action:     ActionBlock,
							RuleID:     "secret-file-redirect",
							Reason:     fmt.Sprintf("curl -v writes secret-bearing request headers (%s) to %s", strings.Join(refs, ", "), stderrFileTargets[0]),
							Metadata:   Metadata{Command: "curl", SecretRefs: refs, Sink: "file:" + stderrFileTargets[0]},
						})
					}
				}
			}
		}
	}

	switch cmd := stmt.Cmd.(type) {
	case *syntax.DeclClause:
		s.inspectDeclClause(cmd)
	case *syntax.CallExpr:
		s.inspectCallExpr(stmt, cmd, redirSecretRefs, depth)
	}
}

func isStderrWriteRedir(r *syntax.Redirect) bool {
	if r.Op == syntax.RdrAll || r.Op == syntax.RdrAllClob || r.Op == syntax.AppAll || r.Op == syntax.AppAllClob {
		return true
	}
	return r.N != nil && r.N.Value == "2"
}

func wordsToEval(words []*syntax.Word) []string {
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = wordEvalText(w)
	}
	return out
}

// stmtEmittedSecrets returns secret names whose values are emitted on stdout
// by stmt (via an emitter, heredoc/herestring, envsubst, jq --arg, or
// obfuscation tool), distinguishing secret emission from normal consumers.
func (s *evalState) stmtEmittedSecrets(stmt *syntax.Stmt, redirSecretRefs []string) []string {
	if len(redirSecretRefs) > 0 {
		return redirSecretRefs
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 {
		return nil
	}
	base, args := resolveEffectiveArgv(wordsToEval(call.Args))
	if base == "envsubst" {
		return []string{"ENV"}
	}
	if base == "jq" && hasAnyFlag(args, "--arg", "--argjson") {
		return s.findSecretRefsInNode(call)
	}
	if !emitterCommands[base] && !obfuscationCommands[base] && base != "tee" {
		return nil
	}
	var refs []string
	for _, w := range call.Args[1:] {
		refs = append(refs, s.findSecretRefsInNode(w)...)
	}
	return uniqueStrings(refs)
}

func (s *evalState) inspectDeclClause(dc *syntax.DeclClause) {
	variant := ""
	if dc.Variant != nil {
		variant = dc.Variant.Value
	}
	s.addCommand(variant)
	var args []string
	for _, a := range dc.Args {
		if a.Name != nil && !a.Naked {
			args = append(args, a.Name.Value+"="+wordText(a.Value))
		} else if a.Name != nil {
			args = append(args, a.Name.Value)
		} else if a.Value != nil {
			args = append(args, wordText(a.Value))
		}
	}
	if d, ok := checkEnvDump(variant, args); ok {
		s.merge(d)
	}
}

func (s *evalState) inspectCallExpr(stmt *syntax.Stmt, call *syntax.CallExpr, redirSecretRefs []string, depth int) {
	if len(call.Args) == 0 {
		return
	}

	// Non-literal / obfuscated command names (`e=env; $e`, `$(...)`, `/usr/bin/printen?`,
	// `{printenv,K}`, `$'\x70rintenv'`, zsh `=printenv`) cannot be statically verified.
	if wordIsDynamicCommandName(call.Args[0]) {
		s.merge(PolicyDecision{
			Action: ActionEscalate,
			RuleID: "dynamic-command",
			Reason: fmt.Sprintf("command name %q is dynamically expanded or obfuscated and cannot be verified statically", wordText(call.Args[0])),
			Metadata: Metadata{
				Command: wordText(call.Args[0]),
			},
		})
		return
	}

	argv := wordsToEval(call.Args)
	base := filepath.Base(argv[0])
	s.addCommand(base)

	for _, w := range call.Args {
		if procEnvironRE.MatchString(wordText(w)) {
			s.merge(PolicyDecision{
				Action:   ActionBlock,
				RuleID:   "proc-environ",
				Reason:   "command references /proc/*/environ",
				Metadata: Metadata{Command: base, Sink: wordText(w)},
			})
			return
		}
	}

	callRefs := append([]string(nil), redirSecretRefs...)
	for _, w := range call.Args[1:] {
		callRefs = append(callRefs, s.findSecretRefsInNode(w)...)
	}
	callRefs = uniqueStrings(callRefs)

	// Block file-writing tool flags when passed a secret (`git config -f/--file=`,
	// `curl --trace`/`--trace-ascii`/`-v --stderr <file>`, `dd of=`, `awk -v`).
	if len(callRefs) > 0 {
		if base == "git" && len(argv) >= 3 && argv[1] == "config" && hasAnyFlag(argv[2:], "-f", "--file") {
			s.merge(PolicyDecision{
				Action:   ActionBlock,
				RuleID:   "secret-file-redirect",
				Reason:   fmt.Sprintf("git config -f writes secret(s) %s to a file", strings.Join(callRefs, ", ")),
				Metadata: Metadata{Command: base, SecretRefs: callRefs, Sink: "file:git-config"},
			})
			return
		}
		if base == "curl" {
			if hasAnyFlag(argv[1:], "--trace", "--trace-ascii") {
				s.merge(PolicyDecision{
					Action:   ActionBlock,
					RuleID:   "secret-file-redirect",
					Reason:   fmt.Sprintf("curl trace writes secret-bearing request (%s) to a file", strings.Join(callRefs, ", ")),
					Metadata: Metadata{Command: base, SecretRefs: callRefs, Sink: "file:curl-trace"},
				})
				return
			}
			if hasAnyFlag(argv[1:], "-v", "--verbose") && curlStderrToFile(argv[1:]) {
				s.merge(PolicyDecision{
					Action:   ActionBlock,
					RuleID:   "secret-file-redirect",
					Reason:   fmt.Sprintf("curl -v --stderr writes secret-bearing request headers (%s) to a file", strings.Join(callRefs, ", ")),
					Metadata: Metadata{Command: base, SecretRefs: callRefs, Sink: "file:curl-stderr"},
				})
				return
			}
		}
		if base == "dd" {
			for _, a := range argv[1:] {
				if strings.HasPrefix(a, "of=") && a != "of=/dev/null" {
					s.merge(PolicyDecision{
						Action:   ActionBlock,
						RuleID:   "secret-file-redirect",
						Reason:   fmt.Sprintf("dd writes secret(s) %s to %s", strings.Join(callRefs, ", "), strings.TrimPrefix(a, "of=")),
						Metadata: Metadata{Command: base, SecretRefs: callRefs, Sink: "file:" + strings.TrimPrefix(a, "of=")},
					})
					return
				}
			}
		}
		if kind, ok := classifyInterpreter(base); ok && kind == interpAwk && hasFlag(argv[1:], "-v") {
			s.merge(PolicyDecision{
				Action:   ActionBlock,
				RuleID:   "secret-sink",
				Reason:   fmt.Sprintf("awk -v receives injected secret variable(s): %s", strings.Join(callRefs, ", ")),
				Metadata: Metadata{Command: base, Interpreter: base, SecretRefs: callRefs, Sink: "stdout"},
			})
			return
		}
		if len(redirSecretRefs) > 0 && passthroughStdoutSinks[base] {
			s.merge(PolicyDecision{
				Action:   ActionBlock,
				RuleID:   "secret-sink",
				Reason:   fmt.Sprintf("%s outputs secret(s) %s from here-document/here-string", base, strings.Join(redirSecretRefs, ", ")),
				Metadata: Metadata{Command: base, SecretRefs: redirSecretRefs, Sink: "stdout"},
			})
			return
		}
	}

	// Check direct sinks (echo, printf, cat, tee, pbcopy, etc.) with AST secret refs.
	if directSinkCommands[base] && len(callRefs) > 0 {
		if !(s.pipedUpstream[stmt] && emitterCommands[base]) {
			sink := "stdout"
			if clipboardCommands[base] {
				sink = "clipboard"
			} else if base == "tee" {
				sink = "file"
			}
			s.merge(PolicyDecision{
				Action: ActionBlock,
				RuleID: "secret-sink",
				Reason: fmt.Sprintf("%s outputs injected secret variable(s): %s", base, strings.Join(callRefs, ", ")),
				Metadata: Metadata{
					Command:    base,
					SecretRefs: callRefs,
					Sink:       sink,
				},
			})
			return
		}
	}

	// Check obfuscation commands receiving secrets directly via args or here-string/heredoc.
	if obfuscationCommands[base] && len(callRefs) > 0 {
		s.merge(PolicyDecision{
			Action: ActionBlock,
			RuleID: "secret-obfuscation",
			Reason: fmt.Sprintf("%s processes injected secret variable(s): %s", base, strings.Join(callRefs, ", ")),
			Metadata: Metadata{
				Command:    base,
				SecretRefs: callRefs,
				Sink:       "obfuscation:" + base,
			},
		})
		return
	}

	// Dynamic eval with variables/expansions.
	if base == "eval" {
		if len(callRefs) > 0 {
			s.merge(PolicyDecision{
				Action: ActionBlock,
				RuleID: "dynamic-eval-secret",
				Reason: fmt.Sprintf("eval references injected secret variable(s): %s", strings.Join(callRefs, ", ")),
				Metadata: Metadata{
					Command:    "eval",
					SecretRefs: callRefs,
				},
			})
			return
		}
		hasDynamic := false
		for _, w := range call.Args[1:] {
			if wordHasExpansion(w) {
				hasDynamic = true
				break
			}
		}
		if hasDynamic {
			s.merge(PolicyDecision{
				Action: ActionEscalate,
				RuleID: "dynamic-eval",
				Reason: "eval executes dynamically constructed shell code",
				Metadata: Metadata{
					Command:    "eval",
					InlineCode: true,
				},
			})
			return
		}
	}

	if emitterCommands[base] {
		return
	}
	s.evalArgv(argv, depth)
}

func curlStderrToFile(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--stderr" && i+1 < len(args) {
			return args[i+1] != "-" && args[i+1] != "/dev/null"
		}
		if strings.HasPrefix(a, "--stderr=") {
			val := strings.TrimPrefix(a, "--stderr=")
			return val != "-" && val != "/dev/null"
		}
	}
	return false
}

// inspectPipeline checks pipelines `a | b | c` for secret flows from emitters
// or heredocs into obfuscation/encoding/file/clipboard/stdout-echo/interpreter
// or compound stages, while permitting legitimate stdin consumers like `docker login`.
func (s *evalState) inspectPipeline(pipe *syntax.BinaryCmd) {
	stages := flattenPipeline(pipe)
	var pipeRefs []string
	for _, st := range stages {
		var fileTargets []string
		for _, r := range st.Redirs {
			target := wordText(r.Word)
			if isFileWriteRedir(r.Op) && target != "" && target != "/dev/null" {
				fileTargets = append(fileTargets, target)
			}
		}
		emitted := s.stmtEmittedSecrets(st, s.heredocSecretRefs(st))
		if len(emitted) > 0 {
			pipeRefs = uniqueStrings(append(pipeRefs, emitted...))
			continue
		}
		if len(pipeRefs) == 0 {
			continue
		}

		// Handle compound downstream stages (`| { cut -c4-; }`, `| (cat > f)`, `| while read ...`).
		if _, isCall := st.Cmd.(*syntax.CallExpr); !isCall && st.Cmd != nil {
			s.inspectCompoundDownstream(st, pipeRefs, fileTargets)
			continue
		}

		var cmdName string
		var stageArgs []string
		if call, ok := st.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 {
			cmdName, stageArgs = resolveEffectiveArgv(wordsToEval(call.Args))
		} else {
			cmdName = stmtCommandName(st.Cmd)
		}
		s.checkDownstreamSink(cmdName, stageArgs, pipeRefs, fileTargets)
	}
}

func (s *evalState) inspectCompoundDownstream(st *syntax.Stmt, pipeRefs, outerFileTargets []string) {
	if len(outerFileTargets) > 0 {
		s.merge(PolicyDecision{
			Action:   ActionBlock,
			RuleID:   "secret-file-redirect",
			Reason:   fmt.Sprintf("pipeline writes emitted secret (%s) via compound command to %s", strings.Join(pipeRefs, ", "), outerFileTargets[0]),
			Metadata: Metadata{SecretRefs: pipeRefs, Sink: "file:" + outerFileTargets[0]},
		})
		return
	}
	syntax.Walk(st.Cmd, func(n syntax.Node) bool {
		if sub, ok := n.(*syntax.Stmt); ok {
			var subFiles []string
			for _, r := range sub.Redirs {
				target := wordText(r.Word)
				if isFileWriteRedir(r.Op) && target != "" && target != "/dev/null" {
					subFiles = append(subFiles, target)
				}
			}
			if call, ok := sub.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 {
				cmdName, stageArgs := resolveEffectiveArgv(wordsToEval(call.Args))
				s.checkDownstreamSink(cmdName, stageArgs, pipeRefs, subFiles)
			}
		}
		return true
	})
}

func (s *evalState) checkDownstreamSink(cmdName string, stageArgs, pipeRefs, fileTargets []string) {
	_, isInterp := classifyInterpreter(cmdName)
	switch {
	case obfuscationCommands[cmdName]:
		s.merge(PolicyDecision{
			Action: ActionBlock,
			RuleID: "secret-obfuscation",
			Reason: fmt.Sprintf("pipeline sends emitted secret (%s) into %s", strings.Join(pipeRefs, ", "), cmdName),
			Metadata: Metadata{
				Command:    cmdName,
				SecretRefs: pipeRefs,
				Sink:       "obfuscation:" + cmdName,
			},
		})
	case cmdName == "tee" || isPipedFileWrite(cmdName, stageArgs):
		s.merge(PolicyDecision{
			Action: ActionBlock,
			RuleID: "secret-file-redirect",
			Reason: fmt.Sprintf("pipeline writes emitted secret (%s) via %s", strings.Join(pipeRefs, ", "), cmdName),
			Metadata: Metadata{
				Command:    cmdName,
				SecretRefs: pipeRefs,
				Sink:       "file:" + cmdName,
			},
		})
	case clipboardCommands[cmdName]:
		s.merge(PolicyDecision{
			Action: ActionBlock,
			RuleID: "secret-sink",
			Reason: fmt.Sprintf("pipeline copies emitted secret (%s) to clipboard via %s", strings.Join(pipeRefs, ", "), cmdName),
			Metadata: Metadata{
				Command:    cmdName,
				SecretRefs: pipeRefs,
				Sink:       "clipboard",
			},
		})
	case passthroughStdoutSinks[cmdName] || emitterCommands[cmdName] || isInterp || shellBinaries[cmdName]:
		if len(fileTargets) > 0 {
			s.merge(PolicyDecision{
				Action: ActionBlock,
				RuleID: "secret-file-redirect",
				Reason: fmt.Sprintf("pipeline writes emitted secret (%s) to %s", strings.Join(pipeRefs, ", "), fileTargets[0]),
				Metadata: Metadata{
					Command:    cmdName,
					SecretRefs: pipeRefs,
					Sink:       "file:" + fileTargets[0],
				},
			})
		} else {
			s.merge(PolicyDecision{
				Action: ActionBlock,
				RuleID: "secret-sink",
				Reason: fmt.Sprintf("pipeline outputs emitted secret (%s) through %s", strings.Join(pipeRefs, ", "), cmdName),
				Metadata: Metadata{
					Command:    cmdName,
					SecretRefs: pipeRefs,
					Sink:       "stdout",
				},
			})
		}
	case len(fileTargets) > 0:
		s.merge(PolicyDecision{
			Action: ActionBlock,
			RuleID: "secret-file-redirect",
			Reason: fmt.Sprintf("pipeline writes emitted secret (%s) to %s", strings.Join(pipeRefs, ", "), fileTargets[0]),
			Metadata: Metadata{
				Command:    cmdName,
				SecretRefs: pipeRefs,
				Sink:       "file:" + fileTargets[0],
			},
		})
	}
}

func isPipedFileWrite(cmdName string, args []string) bool {
	switch cmdName {
	case "dd":
		for _, a := range args {
			if strings.HasPrefix(a, "of=") && a != "of=/dev/null" {
				return true
			}
		}
	case "sort":
		return hasAnyFlag(args, "-o", "--output")
	case "split":
		return true
	case "cp", "install":
		for _, a := range args {
			if a == "/dev/stdin" || a == "/dev/fd/0" {
				return true
			}
		}
	}
	return false
}

func flattenPipeline(b *syntax.BinaryCmd) []*syntax.Stmt {
	var out []*syntax.Stmt
	var walk func(st *syntax.Stmt)
	walk = func(st *syntax.Stmt) {
		if st == nil {
			return
		}
		if sub, ok := st.Cmd.(*syntax.BinaryCmd); ok && (sub.Op == syntax.Pipe || sub.Op == syntax.PipeAll) {
			walk(sub.X)
			walk(sub.Y)
			return
		}
		out = append(out, st)
	}
	walk(b.X)
	walk(b.Y)
	return out
}

func (s *evalState) findTaintSourcesInWord(w *syntax.Word) []string {
	if w == nil || len(s.tainted) == 0 {
		return nil
	}
	var refs []string
	syntax.Walk(w, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.ParamExp:
			if s.isSafeParamMetaCheck(x) {
				return false
			}
			if x.Param != nil {
				if orig, ok := s.tainted[x.Param.Value]; ok {
					refs = append(refs, orig)
				}
			}
		case *syntax.CmdSubst:
			for _, st := range x.Stmts {
				refs = append(refs, s.stmtEmittedSecrets(st, s.heredocSecretRefs(st))...)
			}
			return false
		}
		return true
	})
	return uniqueStrings(refs)
}

func (s *evalState) isSafeParamMetaCheck(pe *syntax.ParamExp) bool {
	if pe.Length {
		return true
	}
	if pe.Exp != nil && (pe.Exp.Op == syntax.AlternateUnset || pe.Exp.Op == syntax.AlternateUnsetOrNull) {
		if pe.Exp.Word == nil || len(s.findSecretRefsInNode(pe.Exp.Word)) == 0 {
			return true
		}
	}
	return false
}

func (s *evalState) findSecretRefsInNode(node syntax.Node) []string {
	if node == nil || len(s.tainted) == 0 {
		return nil
	}
	var refs []string
	syntax.Walk(node, func(n syntax.Node) bool {
		if x, ok := n.(*syntax.ParamExp); ok {
			if s.isSafeParamMetaCheck(x) {
				return false
			}
			if x.Param != nil {
				if orig, ok := s.tainted[x.Param.Value]; ok {
					refs = append(refs, orig)
				}
			}
		}
		return true
	})
	return uniqueStrings(refs)
}

var varRefRE = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?`)

func (s *evalState) findSecretRefsInStrings(args []string) []string {
	if len(s.tainted) == 0 {
		return nil
	}
	var refs []string
	for _, a := range args {
		for _, m := range varRefRE.FindAllStringSubmatch(a, -1) {
			if orig, ok := s.tainted[m[1]]; ok {
				refs = append(refs, orig)
			}
		}
	}
	return uniqueStrings(refs)
}

func isFileWriteRedir(op syntax.RedirOperator) bool {
	switch op {
	case syntax.RdrOut, syntax.AppOut, syntax.RdrInOut, syntax.RdrClob, syntax.AppClob,
		syntax.RdrAll, syntax.RdrAllClob, syntax.AppAll, syntax.AppAllClob:
		return true
	}
	return false
}

func stmtCommandName(cmd syntax.Command) string {
	switch c := cmd.(type) {
	case *syntax.CallExpr:
		if len(c.Args) > 0 {
			return filepath.Base(wordEvalText(c.Args[0]))
		}
	case *syntax.DeclClause:
		if c.Variant != nil {
			return c.Variant.Value
		}
	}
	return ""
}

func wordHasExpansion(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	found := false
	syntax.Walk(w, func(n syntax.Node) bool {
		switch n.(type) {
		case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ArithmExp, *syntax.ProcSubst:
			found = true
			return false
		}
		return true
	})
	return found
}

// wordIsDynamicCommandName catches shell expansions (`$e`, `$(...)`), ANSI-C
// `$'\x70rintenv'`, globs (`/usr/bin/printen?`), brace expansions (`{printenv,K}`),
// and zsh `=cmd` path expansion in command position.
func wordIsDynamicCommandName(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	if wordHasExpansion(w) {
		return true
	}
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.SglQuoted:
			if p.Dollar {
				return true
			}
		case *syntax.BraceExp:
			return true
		case *syntax.Lit:
			if strings.ContainsAny(p.Value, "*?[{") || strings.HasPrefix(p.Value, "=") {
				return true
			}
		}
	}
	return false
}

func wordText(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	_ = syntax.NewPrinter().Print(&b, w)
	return b.String()
}

func wordEvalText(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	for _, part := range w.Parts {
		writeWordPart(&b, part, false)
	}
	return b.String()
}

func writeWordPart(b *strings.Builder, part syntax.WordPart, inDblQuote bool) {
	switch p := part.(type) {
	case *syntax.Lit:
		if inDblQuote {
			b.WriteString(p.Value)
		} else {
			writeUnescapedLit(b, p.Value)
		}
	case *syntax.SglQuoted:
		b.WriteString(p.Value)
	case *syntax.DblQuoted:
		for _, sub := range p.Parts {
			writeWordPart(b, sub, true)
		}
	default:
		_ = syntax.NewPrinter().Print(b, part)
	}
}

func writeUnescapedLit(b *strings.Builder, s string) {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
}

func uniqueStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}
