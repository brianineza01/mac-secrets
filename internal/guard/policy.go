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
		req:      req,
		tainted:  make(map[string]string, len(req.SecretNames)),
		maxDepth: maxDepth,
		decision: PolicyDecision{Action: ActionAllow},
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
	req      Request
	tainted  map[string]string // shell var -> original secret name
	commands []string
	maxDepth int
	decision PolicyDecision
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
			if base == "pbcopy" || base == "xclip" || base == "xsel" || base == "wl-copy" {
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
		// arch -arm64 cmd
		if base == "arch" && i == 0 && strings.HasPrefix(a, "-") {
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

// evalShellInvocation inspects `sh`/`bash`/`zsh` invocations for `-c`, script
// file arguments, or stdin execution.
func (s *evalState) evalShellInvocation(shell string, args []string, depth int) {
	inlineCode := ""
	hasC := false
	scriptFile := ""

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				if hasC {
					inlineCode = args[i+1]
				} else {
					scriptFile = args[i+1]
				}
			}
			break
		}
		if a == "-o" || a == "+o" {
			i++ // skip option name (e.g. -o pipefail)
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 && !strings.HasPrefix(a, "--") {
			if strings.ContainsRune(a[1:], 'c') {
				hasC = true
				if i+1 < len(args) {
					inlineCode = args[i+1]
				}
				break
			}
			continue
		}
		if strings.HasPrefix(a, "--") {
			continue
		}
		if hasC {
			inlineCode = a
		} else {
			scriptFile = a
		}
		break
	}

	if hasC {
		s.evalShellScript(inlineCode, shell, depth)
		return
	}

	if scriptFile != "" && scriptFile != "-" {
		s.evalShellScriptFile(shell, scriptFile, depth)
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
	// Pass 1: track taint propagation through variable assignments in document order.
	syntax.Walk(file, func(n syntax.Node) bool {
		switch node := n.(type) {
		case *syntax.Assign:
			if node.Name != nil && node.Value != nil {
				if refs := s.findSecretRefsInNode(node.Value); len(refs) > 0 {
					s.tainted[node.Name.Value] = refs[0]
				}
			}
		case *syntax.ParamExp:
			// Indirect parameter expansion: ${!var}, ${!PREFIX*}, zsh ${(P)var}
			if node.Excl || (node.Flags != nil && strings.Contains(node.Flags.Value, "P")) {
				s.merge(PolicyDecision{
					Action: ActionBlock,
					RuleID: "indirect-env-access",
					Reason: "indirect parameter expansion can enumerate or read injected secrets",
					Metadata: Metadata{
						Sink: "param-indirection",
					},
				})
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
	// Check redirections on this statement.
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

	// Collect any secret references anywhere in this statement's command + redirs.
	stmtRefs := append([]string(nil), redirSecretRefs...)
	if stmt.Cmd != nil {
		stmtRefs = append(stmtRefs, s.findSecretRefsInNode(stmt.Cmd)...)
	}
	stmtRefs = uniqueStrings(stmtRefs)

	// Block shell redirections writing injected secret vars to files.
	if len(fileTargets) > 0 && len(stmtRefs) > 0 {
		cmdName := stmtCommandName(stmt.Cmd)
		s.merge(PolicyDecision{
			Action: ActionBlock,
			RuleID: "secret-file-redirect",
			Reason: fmt.Sprintf("redirection writes command referencing secret(s) %s to %s", strings.Join(stmtRefs, ", "), fileTargets[0]),
			Metadata: Metadata{
				Command:    cmdName,
				SecretRefs: stmtRefs,
				Sink:       "file:" + fileTargets[0],
			},
		})
	}

	switch cmd := stmt.Cmd.(type) {
	case *syntax.DeclClause:
		s.inspectDeclClause(cmd)
	case *syntax.CallExpr:
		s.inspectCallExpr(cmd, redirSecretRefs, depth)
	}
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

func (s *evalState) inspectCallExpr(call *syntax.CallExpr, redirSecretRefs []string, depth int) {
	if len(call.Args) == 0 {
		return
	}

	// Convert word arguments to strings, preserving unquoted/quoted values for
	// command & interpreter inspection while also keeping AST secret refs.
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
	if directSinkCommands[base] && len(callRefs) > 0 {
		sink := "stdout"
		switch base {
		case "pbcopy", "xclip", "xsel", "wl-copy":
			sink = "clipboard"
		case "tee":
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
	// source, python/node/ruby/perl/php/awk/jq) to evalArgv.
	s.evalArgv(argv, depth)
}

// inspectPipeline checks pipelines `a | b | c` for secret flows into
// obfuscation/encoding/file/clipboard sinks.
func (s *evalState) inspectPipeline(pipe *syntax.BinaryCmd) {
	stages := flattenPipeline(pipe)
	var pipeRefs []string
	for _, st := range stages {
		refs := s.findSecretRefsInNode(st)
		if len(refs) > 0 {
			pipeRefs = uniqueStrings(append(pipeRefs, refs...))
			continue
		}
		if len(pipeRefs) == 0 {
			continue
		}
		cmdName := stmtCommandName(st.Cmd)
		if obfuscationCommands[cmdName] {
			s.merge(PolicyDecision{
				Action: ActionBlock,
				RuleID: "secret-obfuscation",
				Reason: fmt.Sprintf("pipeline sends secret-referencing output (%s) into %s", strings.Join(pipeRefs, ", "), cmdName),
				Metadata: Metadata{
					Command:    cmdName,
					SecretRefs: pipeRefs,
					Sink:       "obfuscation:" + cmdName,
				},
			})
		} else if cmdName == "tee" {
			s.merge(PolicyDecision{
				Action: ActionBlock,
				RuleID: "secret-file-redirect",
				Reason: fmt.Sprintf("pipeline writes secret-referencing output (%s) via tee", strings.Join(pipeRefs, ", ")),
				Metadata: Metadata{
					Command:    cmdName,
					SecretRefs: pipeRefs,
					Sink:       "file:tee",
				},
			})
		} else if cmdName == "pbcopy" || cmdName == "xclip" || cmdName == "xsel" || cmdName == "wl-copy" {
			s.merge(PolicyDecision{
				Action: ActionBlock,
				RuleID: "secret-sink",
				Reason: fmt.Sprintf("pipeline copies secret-referencing output (%s) to clipboard via %s", strings.Join(pipeRefs, ", "), cmdName),
				Metadata: Metadata{
					Command:    cmdName,
					SecretRefs: pipeRefs,
					Sink:       "clipboard",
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

func (s *evalState) findSecretRefsInNode(node syntax.Node) []string {
	if node == nil || len(s.tainted) == 0 {
		return nil
	}
	var refs []string
	syntax.Walk(node, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.ParamExp:
			if x.Param != nil {
				if orig, ok := s.tainted[x.Param.Value]; ok {
					refs = append(refs, orig)
				}
			}
		case *syntax.Word:
			// Also catch unparsed single-quoted references only when passed to
			// nested shells (handled during recursion); ParamExp handles all
			// real shell expansions.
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

// wordEvalText unwraps outer single/double quotes from a syntax.Word so inline
// payloads passed to `sh -c '...'` or `python3 -c "..."` decode to the exact
// script text the child will receive.
func wordEvalText(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	for _, part := range w.Parts {
		writeWordPart(&b, part)
	}
	return b.String()
}

func writeWordPart(b *strings.Builder, part syntax.WordPart) {
	switch p := part.(type) {
	case *syntax.Lit:
		b.WriteString(p.Value)
	case *syntax.SglQuoted:
		b.WriteString(p.Value)
	case *syntax.DblQuoted:
		for _, sub := range p.Parts {
			writeWordPart(b, sub)
		}
	default:
		_ = syntax.NewPrinter().Print(b, part)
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
