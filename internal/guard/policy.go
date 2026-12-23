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

var procEnvironRE = regexp.MustCompile(`/proc/[^/\s'"]+/environ\b`)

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
	"echo":    true,
	"printf":  true,
	"cat":     true,
	"tee":     true,
	"pbcopy":  true,
	"xclip":   true,
	"xsel":    true,
	"wl-copy": true,
	"logger":  true,
	"wall":    true,
	"print":   true,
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
	"uuencode": true,
	"openssl":  true,
}

var passthroughStdoutSinks = map[string]bool{
	"cat":  true,
	"head": true,
	"tail": true,
	"more": true,
	"less": true,
	"fold": true,
	"cut":  true,
	"fmt":  true,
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

	// Unwrap `env`: dump if no subcommand, else inspect the inner command.
	if base == "env" {
		inner := unwrapEnv(args)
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

	// Shell invocations: sh -c / bash -c / zsh -c / script file / stdin.
	if shellBinaries[base] {
		s.evalShellInvocation(base, args, depth+1)
		return
	}

	// Direct sink commands referencing injected secret names (e.g. direct argv
	// `echo $SECRET` or `cat` with secret-referencing args).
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

	// Script interpreters (python, node, bun, deno, ruby, perl, php, awk, jq, osascript).
	if d, handled := s.evalInterpreter(base, args); handled {
		s.merge(d)
		return
	}

	// Directly executed shebang scripts (e.g. `./leak.sh`, `/tmp/leak.py`).
	if strings.Contains(argv[0], "/") {
		s.evalDirectExecutableScript(argv[0], depth+1)
	}
}

// evalDirectExecutableScript inspects a directly invoked path (containing `/`)
// if it is a regular script with a `#!` shebang, routing it through the same
// shell/interpreter trust policy as explicit interpreter invocations.
func (s *evalState) evalDirectExecutableScript(scriptPath string, depth int) {
	content, ok := readSmallFile(s.req.WorkDir, scriptPath)
	if !ok || !strings.HasPrefix(content, "#!") {
		return
	}
	firstLine, _, _ := strings.Cut(content[2:], "\n")
	fields := strings.Fields(strings.TrimSpace(firstLine))
	if len(fields) == 0 {
		return
	}
	interp := filepath.Base(fields[0])
	if interp == "env" {
		inner := unwrapEnv(fields[1:])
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
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == flag {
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
		// Any positional arg / assignment means it's declaring, not printing all.
		return false
	}
	return sawX
}

// unwrapEnv strips env flags and NAME=VALUE assignments, returning the inner
// command argv (or nil if env is only printing the environment).
func unwrapEnv(args []string) []string {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		if a == "-u" || a == "-C" || a == "-S" || a == "--unset" || a == "--chdir" || a == "--split-string" {
			i += 2
			continue
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			i++
			continue
		}
		if strings.Contains(a, "=") && !strings.HasPrefix(a, "=") {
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

func unwrapWrapper(base string, args []string) []string {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		// Flags that take a following argument for common wrappers.
		if (base == "nice" && a == "-n") ||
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
		// timeout takes a positional duration before the command.
		if base == "timeout" {
			i++
			base = "" // only skip one duration
			continue
		}
		break
	}
	if i >= len(args) {
		return nil
	}
	return args[i:]
}

// evalShellInvocation inspects `sh`/`bash`/`zsh` invocations for `-c`, script
// file arguments, or stdin execution. It handles clustered flags (`-eo pipefail`,
// `-lc`), intervening flags after `-c` (`sh -c -e '...'`), and `--`.
func (s *evalState) evalShellInvocation(shell string, args []string, depth int) {
	hasC := false
	firstPositional := ""

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--version" || a == "--help" {
			return
		}
		if a == "--" {
			if i+1 < len(args) {
				firstPositional = args[i+1]
			}
			break
		}
		if a == "-" {
			if i+1 < len(args) {
				firstPositional = args[i+1]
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
			if strings.ContainsRune(flags, 'c') && a[0] == '-' {
				hasC = true
			}
			// `-o` / `+o` (standalone or clustered, e.g. `-euo pipefail`) consumes
			// the next argument as the shell option name.
			if strings.ContainsRune(flags, 'o') {
				i++
			}
			continue
		}
		firstPositional = a
		break
	}

	if hasC {
		s.evalShellScript(firstPositional, shell, depth)
		return
	}

	if firstPositional != "" && firstPositional != "-" {
		s.evalShellScriptFile(shell, firstPositional, depth)
		return
	}

	// Shell reading commands from stdin (e.g., `echo printenv | mac-secrets run -- sh`).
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
			Reason: fmt.Sprintf("executing temp or untracked shell script %q via %s", scriptPath, shell),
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
			Reason: fmt.Sprintf("sourcing temp or untracked script %q", target),
			Metadata: Metadata{
				Command:    "source",
				ScriptPath: target,
			},
		})
	}
}

// evalShellScript parses a shell string with mvdan.cc/sh/v3/syntax and walks
// the AST for environment dumps, secret sinks, file redirections, obfuscation
// pipelines, dynamic loaders, and nested interpreter bypasses.
func (s *evalState) evalShellScript(src, interpreter string, depth int) {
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

	s.walkFile(file, depth)
}

func (s *evalState) walkFile(file *syntax.File, depth int) {
	// Pass 1: track taint propagation through assignments and mark piped
	// upstream statements so pipelines like `echo "$TOKEN" | docker login`
	// are judged by their downstream consumer.
	syntax.Walk(file, func(n syntax.Node) bool {
		switch node := n.(type) {
		case *syntax.Assign:
			if node.Name != nil && node.Value != nil {
				if refs := s.findTaintSourcesInWord(node.Value); len(refs) > 0 {
					s.tainted[node.Name.Value] = refs[0]
				}
			}
		case *syntax.ParamExp:
			// Indirect parameter expansion: ${!var}, ${!PREFIX*}, zsh ${(P)var}.
			// Skip array key listing `${!arr[@]}` / `${!arr[*]}` which sets Index.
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
			}
		}
		return true
	})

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

func (s *evalState) inspectStmt(stmt *syntax.Stmt, depth int) {
	var fileTargets []string
	var redirSecretRefs []string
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
		}
		if r.Op == syntax.WordHdoc || r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc {
			if r.Word != nil {
				redirSecretRefs = append(redirSecretRefs, s.findSecretRefsInNode(r.Word)...)
			}
			if r.Hdoc != nil {
				redirSecretRefs = append(redirSecretRefs, s.findSecretRefsInNode(r.Hdoc)...)
			}
		}
	}
	redirSecretRefs = uniqueStrings(redirSecretRefs)

	// Block shell file redirections when writing emitted secrets (from an
	// emitter command, heredoc/herestring, or env-dump), without blocking
	// normal tools like `curl -H "Authorization: Bearer $TOKEN" ... > out.json`.
	if len(fileTargets) > 0 {
		if emitted := s.stmtEmittedSecrets(stmt, redirSecretRefs); len(emitted) > 0 {
			cmdName := stmtCommandName(stmt.Cmd)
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
		}
	}

	switch cmd := stmt.Cmd.(type) {
	case *syntax.DeclClause:
		s.inspectDeclClause(cmd)
	case *syntax.CallExpr:
		s.inspectCallExpr(stmt, cmd, redirSecretRefs, depth)
	}
}

// stmtEmittedSecrets returns secret names whose values are emitted on stdout
// by stmt (via an emitter command, heredoc/herestring, or obfuscation tool),
// distinguishing secret emission from normal consumers like curl or psql.
func (s *evalState) stmtEmittedSecrets(stmt *syntax.Stmt, redirSecretRefs []string) []string {
	if len(redirSecretRefs) > 0 {
		return redirSecretRefs
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 {
		return nil
	}
	base := filepath.Base(wordEvalText(call.Args[0]))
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

	argv := make([]string, len(call.Args))
	for i, w := range call.Args {
		argv[i] = wordEvalText(w)
	}
	base := filepath.Base(argv[0])
	s.addCommand(base)

	// Check /proc/*/environ in raw printed words too.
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

	// Find secret refs via AST (catches $SECRET, ${SECRET}, ${SECRET:0:4}, $(...)).
	callRefs := append([]string(nil), redirSecretRefs...)
	for _, w := range call.Args[1:] {
		callRefs = append(callRefs, s.findSecretRefsInNode(w)...)
	}
	callRefs = uniqueStrings(callRefs)

	// Check direct sinks (echo, printf, cat, tee, pbcopy, etc.) with AST secret refs.
	// Piped emitters (`printf %s "$TOKEN" | docker login --password-stdin`) are
	// evaluated by inspectPipeline based on their downstream consumer.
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

	// Dynamic eval with variables/expansions (cannot be statically extracted).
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

	// Delegate remaining checks (env/printenv/set, nested sh -c, eval literal,
	// source, python/node/ruby/perl/php/awk/jq, shebang scripts) to evalArgv.
	if s.pipedUpstream[stmt] && emitterCommands[base] {
		return
	}
	s.evalArgv(argv, depth)
}

// inspectPipeline checks pipelines `a | b | c` for secret flows from emitters
// or heredocs into obfuscation/encoding/file/clipboard/stdout-echo sinks, while
// permitting legitimate stdin consumers like `printf %s "$TOKEN" | docker login`.
func (s *evalState) inspectPipeline(pipe *syntax.BinaryCmd) {
	stages := flattenPipeline(pipe)
	var pipeRefs []string
	for _, st := range stages {
		var redirRefs []string
		var fileTargets []string
		for _, r := range st.Redirs {
			target := wordText(r.Word)
			if isFileWriteRedir(r.Op) && target != "" && target != "/dev/null" {
				fileTargets = append(fileTargets, target)
			}
			if r.Op == syntax.WordHdoc || r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc {
				if r.Word != nil {
					redirRefs = append(redirRefs, s.findSecretRefsInNode(r.Word)...)
				}
				if r.Hdoc != nil {
					redirRefs = append(redirRefs, s.findSecretRefsInNode(r.Hdoc)...)
				}
			}
		}
		emitted := s.stmtEmittedSecrets(st, uniqueStrings(redirRefs))
		if len(emitted) > 0 {
			pipeRefs = uniqueStrings(append(pipeRefs, emitted...))
			continue
		}
		if len(pipeRefs) == 0 {
			continue
		}

		cmdName := stmtCommandName(st.Cmd)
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
		case cmdName == "tee":
			s.merge(PolicyDecision{
				Action: ActionBlock,
				RuleID: "secret-file-redirect",
				Reason: fmt.Sprintf("pipeline writes emitted secret (%s) via tee", strings.Join(pipeRefs, ", ")),
				Metadata: Metadata{
					Command:    cmdName,
					SecretRefs: pipeRefs,
					Sink:       "file:tee",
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
		case passthroughStdoutSinks[cmdName] || emitterCommands[cmdName]:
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

// findTaintSourcesInWord collects secrets directly assigned to a variable
// (`X=$SECRET`, `X=$(echo $SECRET)`), without tainting the output of normal
// commands like `R=$(curl -H "Authorization: Bearer $TOKEN" https://...)`.
func (s *evalState) findTaintSourcesInWord(w *syntax.Word) []string {
	if w == nil || len(s.tainted) == 0 {
		return nil
	}
	var refs []string
	syntax.Walk(w, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.ParamExp:
			if x.Param != nil {
				if orig, ok := s.tainted[x.Param.Value]; ok {
					refs = append(refs, orig)
				}
			}
		case *syntax.CmdSubst:
			for _, st := range x.Stmts {
				var redirRefs []string
				for _, r := range st.Redirs {
					if r.Op == syntax.WordHdoc || r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc {
						redirRefs = append(redirRefs, s.findSecretRefsInNode(r.Word)...)
						redirRefs = append(redirRefs, s.findSecretRefsInNode(r.Hdoc)...)
					}
				}
				refs = append(refs, s.stmtEmittedSecrets(st, uniqueStrings(redirRefs))...)
			}
			return false // do not descend into arbitrary consumer commands
		}
		return true
	})
	return uniqueStrings(refs)
}

func (s *evalState) findSecretRefsInNode(node syntax.Node) []string {
	if node == nil || len(s.tainted) == 0 {
		return nil
	}
	var refs []string
	syntax.Walk(node, func(n syntax.Node) bool {
		if x, ok := n.(*syntax.ParamExp); ok && x.Param != nil {
			if orig, ok := s.tainted[x.Param.Value]; ok {
				refs = append(refs, orig)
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

// wordText prints a syntax.Word back to shell source form.
func wordText(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	_ = syntax.NewPrinter().Print(&b, w)
	return b.String()
}

// wordEvalText unwraps outer single/double quotes and unquoted backslash
// escapes from a syntax.Word so commands like `\env` and inline payloads
// passed to `sh -c '...'` or `python3 -c "..."` decode to what the child sees.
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
