package guard

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

const maxInspectScriptBytes = 256 * 1024

type interpreterKind string

const (
	interpPython    interpreterKind = "python"
	interpNode      interpreterKind = "node"
	interpBun       interpreterKind = "bun"
	interpDeno      interpreterKind = "deno"
	interpRuby      interpreterKind = "ruby"
	interpPerl      interpreterKind = "perl"
	interpPHP       interpreterKind = "php"
	interpAwk       interpreterKind = "awk"
	interpJQ        interpreterKind = "jq"
	interpOSAScript interpreterKind = "osascript"
	interpTcl       interpreterKind = "tcl"
	interpGeneric   interpreterKind = "generic"
)

func classifyInterpreter(base string) (interpreterKind, bool) {
	low := strings.ToLower(base)
	switch {
	case low == "python" || low == "python2" || low == "python3" ||
		strings.HasPrefix(low, "python3.") || strings.HasPrefix(low, "python2."):
		return interpPython, true
	case low == "node" || low == "nodejs":
		return interpNode, true
	case low == "bun":
		return interpBun, true
	case low == "deno":
		return interpDeno, true
	case low == "ruby" || strings.HasPrefix(low, "ruby3."):
		return interpRuby, true
	case low == "perl" || strings.HasPrefix(low, "perl5"):
		return interpPerl, true
	case low == "php" || strings.HasPrefix(low, "php8"):
		return interpPHP, true
	case low == "awk" || low == "gawk" || low == "mawk" || low == "nawk":
		return interpAwk, true
	case low == "jq":
		return interpJQ, true
	case low == "osascript":
		return interpOSAScript, true
	case low == "tclsh" || low == "expect" || low == "wish":
		return interpTcl, true
	case low == "lua" || low == "luajit" || low == "rscript" || low == "julia" || low == "elixir" || low == "pwsh":
		return interpGeneric, true
	}
	return "", false
}

// pythonExecModules are stdlib modules that execute inline code passed in argv.
var pythonExecModules = map[string]bool{
	"timeit":   true,
	"code":     true,
	"pdb":      true,
	"cProfile": true,
	"profile":  true,
	"trace":    true,
}

var (
	envAccessRE = regexp.MustCompile(`(?i)\b(os\.environ|os\.getenv|environ|process\.env|deno\.env|bun\.env|import\.meta\.env|sys\.getenv|system\s+attribute)\b|(?i)\bgetenv\s*\(|(?i)\benv\s*\[|\bENV\.|\$ENV\b|%ENV\b|\$_ENV\b|\$_SERVER\b|\$::env\b|\$env\(`)
	sinkOrObfRE = regexp.MustCompile(`(?i)\b(print|println|printf|puts|echo|var_dump|print_r|console\.(log|error|warn|info|dir|table|debug)|stdout|stderr|sys\.std(out|err)|process\.std(out|err)|os\.write|write|open|writefile|writefilesync|appendfile|createwritestream|file\.write|file\.open|write_text|write_bytes|file_put_contents|writetextfile|bun\.write|shutil|urllib|requests|httpx|http\.client|socket|fetch|http\.request|https\.request|net\.connect|base64|b64encode|hexlify|codecs|rot_?13|reverse|charcodeat|fromcharcode|buffer\.from|btoa|zlib|gzip|eval|exec|compile|getattr|__import__|importlib)\b|(?i)\bfs\.|\[::-1\]|(?i)\b(ord|chr|hex|join)\s*\(`)
	jqEnvRE     = regexp.MustCompile(`(^|[^A-Za-z0-9_.])(env|\$ENV)([^A-Za-z0-9_:]|$)`)
	awkEnvRE  = regexp.MustCompile(`\bENVIRON\b`)
	awkExecRE = regexp.MustCompile(`\bsystem\s*\(|\|\s*&?\s*getline\b|\|\s*["']`)
)

// jqUsesEnv reports whether a jq filter references the `env` function or `$ENV`
// object, including inside jq string interpolations `\(...)`, while ignoring
// plain string literals ("env"), field lookups (.env), and object keys ({env: ...}).
func jqUsesEnv(filter string) bool {
	var code strings.Builder
	inStr := false
	for i := 0; i < len(filter); i++ {
		ch := filter[i]
		if !inStr {
			if ch == '"' {
				inStr = true
				code.WriteByte('"')
				continue
			}
			code.WriteByte(ch)
			continue
		}
		// Inside a double-quoted jq string literal.
		if ch == '\\' && i+1 < len(filter) {
			next := filter[i+1]
			if next == '(' {
				// Extract balanced `\( ... )` interpolation expression into code.
				depth := 1
				j := i + 2
				code.WriteByte(' ')
				for j < len(filter) && depth > 0 {
					c := filter[j]
					if c == '(' {
						depth++
					} else if c == ')' {
						depth--
						if depth == 0 {
							break
						}
					}
					code.WriteByte(c)
					j++
				}
				code.WriteByte(' ')
				i = j
				continue
			}
			i++ // skip escaped character
			continue
		}
		if ch == '"' {
			inStr = false
			code.WriteByte('"')
		}
	}
	return jqEnvRE.MatchString(code.String())
}

// evalInterpreter inspects script-interpreter invocations for inline code
// exfiltration, opaque inline payloads, and temp/untracked/dirty script bypasses.
func (s *evalState) evalInterpreter(base string, args []string) (PolicyDecision, bool) {
	kind, ok := classifyInterpreter(base)
	if !ok {
		return PolicyDecision{}, false
	}

	switch kind {
	case interpJQ:
		return s.evalJQ(base, args), true
	case interpAwk:
		return s.evalAwk(base, args), true
	}

	inlinePayload, implicitPrint, scriptPath, pyModule, pyModuleArgs, isSafeTool, isStdin := parseInterpreterArgs(kind, s.req.WorkDir, args)

	// 1. Inline code payload (-c, -e, -p, -r, combined clusters like -le/-pe/-uc, `deno eval`, etc.).
	if inlinePayload != "" {
		return s.evalInlinePayload(base, inlinePayload, implicitPrint), true
	}

	// 2. Python `-m <module>` inspection: catch code-executing modules (`timeit`,
	// `pdb`, `code`) and local untracked/dirty `.py` modules in workDir.
	if pyModule != "" {
		return s.evalPythonModule(base, pyModule, pyModuleArgs), true
	}

	// 3. Safe tool/version invocations (`bun test`, `node --version`).
	if isSafeTool {
		return PolicyDecision{Action: ActionAllow}, true
	}

	// 4. Script file argument (`python3 /tmp/leak.py`, `node ./untracked.js`, etc.).
	if scriptPath != "" {
		return s.evalInterpreterScriptFile(base, scriptPath)
	}

	// 5. Stdin / REPL execution in non-TTY or agent mode is opaque.
	if isStdin && (!s.req.StdinTTY || s.req.Agent.IsAgent) {
		return PolicyDecision{
			Action: ActionEscalate,
			RuleID: "interpreter-stdin",
			Reason: fmt.Sprintf("%s reading code from stdin cannot be inspected ahead of time", base),
			Metadata: Metadata{
				Command:     base,
				Interpreter: base,
			},
		}, true
	}

	return PolicyDecision{Action: ActionAllow}, true
}

func (s *evalState) evalInlinePayload(base, inlinePayload string, implicitPrint bool) PolicyDecision {
	if procEnvironRE.MatchString(inlinePayload) {
		return PolicyDecision{
			Action: ActionBlock,
			RuleID: "proc-environ",
			Reason: fmt.Sprintf("inline %s code reads /proc/*/environ", base),
			Metadata: Metadata{
				Command:     base,
				Interpreter: base,
				InlineCode:  true,
				Sink:        "/proc/*/environ",
			},
		}
	}
	if s.payloadExfiltratesSecrets(inlinePayload, implicitPrint) {
		return PolicyDecision{
			Action: ActionBlock,
			RuleID: "interpreter-inline-exfil",
			Reason: fmt.Sprintf("inline %s code accesses environment variables with an output, file, network, or obfuscation sink", base),
			Metadata: Metadata{
				Command:     base,
				Interpreter: base,
				InlineCode:  true,
				Sink:        "interpreter-inline",
			},
		}
	}
	return PolicyDecision{
		Action: ActionEscalate,
		RuleID: "interpreter-inline-opaque",
		Reason: fmt.Sprintf("inline %s code cannot be verified statically", base),
		Metadata: Metadata{
			Command:     base,
			Interpreter: base,
			InlineCode:  true,
		},
	}
}

func (s *evalState) evalPythonModule(base, mod string, modArgs []string) PolicyDecision {
	if pythonExecModules[mod] {
		joined := strings.Join(modArgs, " ")
		if joined != "" {
			return s.evalInlinePayload(base+" -m "+mod, joined, false)
		}
		return PolicyDecision{
			Action: ActionEscalate,
			RuleID: "interpreter-inline-opaque",
			Reason: fmt.Sprintf("%s -m %s executes inline code", base, mod),
			Metadata: Metadata{
				Command:     base,
				Interpreter: base,
				InlineCode:  true,
			},
		}
	}
	// Check modules that load another named local module (e.g. `python3 -m runpy untrk`,
	// `python3 -m unittest untrk`) as well as direct `python3 -m <local>`.
	modsToCheck := []string{mod}
	if mod == "runpy" || mod == "unittest" {
		for _, a := range modArgs {
			if !strings.HasPrefix(a, "-") && a != "" {
				modsToCheck = append(modsToCheck, a)
				break
			}
		}
	}
	for _, m := range modsToCheck {
		relMod := strings.ReplaceAll(m, ".", string(filepath.Separator))
		for _, cand := range []string{relMod + ".py", filepath.Join(relMod, "__main__.py")} {
			full := resolvePath(s.req.WorkDir, cand)
			if info, err := os.Stat(full); err == nil && info.Mode().IsRegular() {
				d, _ := s.evalInterpreterScriptFile(base, cand)
				if d.Action != ActionAllow {
					return d
				}
			}
		}
	}
	return PolicyDecision{Action: ActionAllow}
}

func (s *evalState) evalInterpreterScriptFile(base, scriptPath string) (PolicyDecision, bool) {
	content, readable := readSmallFile(s.req.WorkDir, scriptPath)
	untrusted := isTempOrUntrustedScript(s.req.WorkDir, scriptPath)
	// Even in a non-git directory (where git tracking is unavailable), inspect
	// readable script content for obvious env+sink exfiltration.
	if readable && (untrusted || !hasGitAncestor(resolvePath(s.req.WorkDir, "."))) {
		if procEnvironRE.MatchString(content) || s.payloadExfiltratesSecrets(content, false) {
			return PolicyDecision{
				Action: ActionBlock,
				RuleID: "interpreter-script-exfil",
				Reason: fmt.Sprintf("script %q accesses environment variables with an output, file, network, or obfuscation sink", scriptPath),
				Metadata: Metadata{
					Command:     base,
					Interpreter: base,
					ScriptPath:  scriptPath,
					Sink:        "interpreter-script",
				},
			}, true
		}
	}
	if untrusted {
		ruleID := "interpreter-untrusted-script"
		if isTempPath(s.req.WorkDir, scriptPath) {
			ruleID = "interpreter-temp-script"
		}
		return PolicyDecision{
			Action: ActionEscalate,
			RuleID: ruleID,
			Reason: fmt.Sprintf("running temp, untracked, or modified script %q via %s", scriptPath, base),
			Metadata: Metadata{
				Command:     base,
				Interpreter: base,
				ScriptPath:  scriptPath,
			},
		}, true
	}
	return PolicyDecision{Action: ActionAllow}, true
}

func (s *evalState) payloadExfiltratesSecrets(code string, implicitPrint bool) bool {
	hasEnv := envAccessRE.MatchString(code)
	if !hasEnv {
		for name := range s.req.SecretNames {
			if len(name) >= 4 && strings.Contains(code, name) {
				if strings.Contains(strings.ToLower(code), "env") {
					hasEnv = true
					break
				}
			}
		}
	}
	if !hasEnv {
		return false
	}
	return implicitPrint || sinkOrObfRE.MatchString(code)
}

func (s *evalState) evalJQ(base string, args []string) PolicyDecision {
	var filter string
	var filterFile string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				filter = args[i+1]
			}
			break
		}
		if a == "-f" || a == "--from-file" {
			if i+1 < len(args) {
				filterFile = args[i+1]
				i++
			}
			continue
		}
		if a == "--arg" || a == "--argjson" || a == "--slurpfile" || a == "--rawfile" {
			i += 2
			continue
		}
		if a == "-L" || a == "--indent" {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		filter = a
		break
	}
	if filterFile != "" {
		if content, ok := readSmallFile(s.req.WorkDir, filterFile); ok {
			if jqUsesEnv(content) {
				return PolicyDecision{
					Action: ActionBlock,
					RuleID: "interpreter-jq-env",
					Reason: fmt.Sprintf("jq filter file %q reads environment variables", filterFile),
					Metadata: Metadata{
						Command:     base,
						Interpreter: base,
						ScriptPath:  filterFile,
						Sink:        "stdout",
					},
				}
			}
		}
		if isTempOrUntrustedScript(s.req.WorkDir, filterFile) {
			return PolicyDecision{
				Action: ActionEscalate,
				RuleID: "interpreter-untrusted-script",
				Reason: fmt.Sprintf("jq running temp or untracked filter file %q", filterFile),
				Metadata: Metadata{
					Command:     base,
					Interpreter: base,
					ScriptPath:  filterFile,
				},
			}
		}
	}
	if jqUsesEnv(filter) {
		return PolicyDecision{
			Action: ActionBlock,
			RuleID: "interpreter-jq-env",
			Reason: "jq filter accesses env/$ENV and prints injected secrets",
			Metadata: Metadata{
				Command:     base,
				Interpreter: base,
				InlineCode:  true,
				Sink:        "stdout",
			},
		}
	}
	return PolicyDecision{Action: ActionAllow}
}

func (s *evalState) evalAwk(base string, args []string) PolicyDecision {
	var prog string
	var progFile string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				prog = args[i+1]
			}
			break
		}
		if a == "-f" || a == "--file" {
			if i+1 < len(args) {
				progFile = args[i+1]
				i++
			}
			continue
		}
		if a == "-F" || a == "-v" {
			i++
			continue
		}
		if strings.HasPrefix(a, "-f") && len(a) > 2 {
			progFile = a[2:]
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		prog = a
		break
	}
	checkAwkSource := func(src, path string) (PolicyDecision, bool) {
		if awkEnvRE.MatchString(src) {
			return PolicyDecision{
				Action: ActionBlock,
				RuleID: "interpreter-awk-environ",
				Reason: "awk program accesses ENVIRON",
				Metadata: Metadata{
					Command:     base,
					Interpreter: base,
					InlineCode:  path == "",
					ScriptPath:  path,
					Sink:        "stdout",
				},
			}, true
		}
		if awkExecRE.MatchString(src) {
			return PolicyDecision{
				Action: ActionEscalate,
				RuleID: "interpreter-awk-exec",
				Reason: "awk program executes external shell commands via system() or getline",
				Metadata: Metadata{
					Command:     base,
					Interpreter: base,
					InlineCode:  path == "",
					ScriptPath:  path,
				},
			}, true
		}
		return PolicyDecision{}, false
	}
	if progFile != "" {
		if content, ok := readSmallFile(s.req.WorkDir, progFile); ok {
			if d, hit := checkAwkSource(content, progFile); hit {
				return d
			}
		}
		if isTempOrUntrustedScript(s.req.WorkDir, progFile) {
			return PolicyDecision{
				Action: ActionEscalate,
				RuleID: "interpreter-untrusted-script",
				Reason: fmt.Sprintf("awk running temp or untracked script %q", progFile),
				Metadata: Metadata{
					Command:     base,
					Interpreter: base,
					ScriptPath:  progFile,
				},
			}
		}
	}
	if d, hit := checkAwkSource(prog, ""); hit {
		return d
	}
	return PolicyDecision{Action: ActionAllow}
}

func shortClusterTakeInline(arg string, flagChars string) (matchedChar byte, inlineSuffix string, ok bool) {
	if len(arg) < 2 || arg[0] != '-' || arg[1] == '-' {
		return 0, "", false
	}
	for idx := 1; idx < len(arg); idx++ {
		c := arg[idx]
		if strings.IndexByte(flagChars, c) >= 0 {
			return c, arg[idx+1:], true
		}
	}
	return 0, "", false
}

func isVersionOrHelpFlag(kind interpreterKind, a string) bool {
	switch a {
	case "--version", "--help", "-h":
		return true
	case "-V":
		return kind == interpPython || kind == interpDeno || kind == interpPerl
	case "-v":
		return kind == interpNode || kind == interpBun || kind == interpRuby || kind == interpPerl || kind == interpPHP || kind == interpGeneric
	}
	return false
}

func parseInterpreterArgs(kind interpreterKind, workDir string, args []string) (inlineCode string, implicitPrint bool, scriptPath string, pyModule string, pyModuleArgs []string, isSafeTool bool, isStdin bool) {
	if len(args) == 0 {
		return "", false, "", "", nil, false, true
	}

	start := 0
	if kind == interpDeno {
		switch args[0] {
		case "eval":
			var parts []string
			for i := 1; i < len(args); i++ {
				if strings.HasPrefix(args[i], "-") {
					continue
				}
				parts = append(parts, args[i])
			}
			return strings.Join(parts, " "), false, "", "", nil, false, false
		case "run":
			start = 1
		case "test", "fmt", "lint", "check", "bench", "task", "compile", "doc", "info":
			return "", false, "", "", nil, true, false
		}
	}
	if kind == interpBun {
		switch args[0] {
		case "run":
			start = 1
		case "test", "install", "add", "remove", "build", "x", "pm", "upgrade":
			return "", false, "", "", nil, true, false
		}
	}

	var inlineParts []string
	for i := start; i < len(args); i++ {
		a := args[i]
		if isVersionOrHelpFlag(kind, a) && len(inlineParts) == 0 && scriptPath == "" {
			return "", false, "", "", nil, true, false
		}
		if a == "--" {
			if i+1 < len(args) {
				if args[i+1] == "-" {
					isStdin = true
				} else {
					scriptPath = args[i+1]
				}
			}
			break
		}
		if a == "-" {
			isStdin = true
			break
		}

		switch kind {
		case interpPython:
			if a == "-m" && i+1 < len(args) {
				return "", false, "", args[i+1], args[i+2:], false, false
			}
			if a == "-W" || a == "-X" {
				i++
				continue
			}
			if _, suffix, ok := shortClusterTakeInline(a, "c"); ok {
				if suffix != "" {
					return suffix, false, "", "", nil, false, false
				}
				if i+1 < len(args) {
					return args[i+1], false, "", "", nil, false, false
				}
				continue
			}
		case interpNode, interpBun:
			if a == "--eval" {
				if i+1 < len(args) {
					inlineParts = append(inlineParts, args[i+1])
					i++
				}
				continue
			}
			if a == "--print" {
				implicitPrint = true
				if i+1 < len(args) {
					inlineParts = append(inlineParts, args[i+1])
					i++
				}
				continue
			}
			if strings.HasPrefix(a, "--eval=") {
				inlineParts = append(inlineParts, strings.TrimPrefix(a, "--eval="))
				continue
			}
			if strings.HasPrefix(a, "--print=") {
				implicitPrint = true
				inlineParts = append(inlineParts, strings.TrimPrefix(a, "--print="))
				continue
			}
			if a == "-r" || a == "--require" || a == "--import" || a == "--loader" || a == "--env-file" {
				i++
				continue
			}
			if len(a) >= 2 && a[0] == '-' && a[1] != '-' {
				flags := a[1:]
				hasE := strings.ContainsRune(flags, 'e')
				hasP := strings.ContainsRune(flags, 'p')
				if hasP {
					implicitPrint = true
				}
				if hasE || hasP {
					if i+1 < len(args) {
						inlineParts = append(inlineParts, args[i+1])
						i++
					}
					continue
				}
			}
		case interpRuby:
			if a == "-r" || a == "-I" || a == "-C" {
				i++
				continue
			}
			if _, suffix, ok := shortClusterTakeInline(a, "e"); ok {
				if suffix != "" {
					inlineParts = append(inlineParts, suffix)
				} else if i+1 < len(args) {
					inlineParts = append(inlineParts, args[i+1])
					i++
				}
				continue
			}
		case interpPerl:
			if a == "-I" || a == "-M" {
				i++
				continue
			}
			if _, suffix, ok := shortClusterTakeInline(a, "eE"); ok {
				if suffix != "" {
					inlineParts = append(inlineParts, suffix)
				} else if i+1 < len(args) {
					inlineParts = append(inlineParts, args[i+1])
					i++
				}
				continue
			}
		case interpPHP:
			if a == "-d" || a == "-c" || a == "-f" {
				if a == "-f" && i+1 < len(args) {
					scriptPath = args[i+1]
				}
				i++
				continue
			}
			if _, suffix, ok := shortClusterTakeInline(a, "r"); ok {
				if suffix != "" {
					inlineParts = append(inlineParts, suffix)
				} else if i+1 < len(args) {
					inlineParts = append(inlineParts, args[i+1])
					i++
				}
				continue
			}
		case interpOSAScript:
			if a == "-e" && i+1 < len(args) {
				inlineParts = append(inlineParts, args[i+1])
				i++
				continue
			}
			if a == "-l" {
				i++
				continue
			}
		case interpTcl:
			if a == "-c" && i+1 < len(args) {
				inlineParts = append(inlineParts, args[i+1])
				i++
				continue
			}
		case interpGeneric:
			if (a == "-e" || a == "-c" || a == "-Command" || a == "-EncodedCommand") && i+1 < len(args) {
				inlineParts = append(inlineParts, args[i+1])
				i++
				continue
			}
		case interpDeno:
		}

		if strings.HasPrefix(a, "-") {
			continue
		}

		if kind == interpBun && !strings.Contains(a, "/") && !hasScriptExtension(a) {
			if _, err := os.Stat(resolvePath(workDir, a)); err != nil {
				return "", false, "", "", nil, true, false
			}
		}

		scriptPath = a
		break
	}

	if len(inlineParts) > 0 {
		return strings.Join(inlineParts, "\n"), implicitPrint, "", "", nil, false, false
	}
	if scriptPath == "" && !isSafeTool {
		isStdin = true
	}
	return "", implicitPrint, scriptPath, "", nil, isSafeTool, isStdin
}

func hasScriptExtension(p string) bool {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".py", ".rb", ".pl", ".php", ".sh", ".tcl", ".exp", ".lua":
		return true
	}
	return false
}

func resolvePath(workDir, p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	if workDir == "" {
		if wd, err := os.Getwd(); err == nil {
			workDir = wd
		}
	}
	if workDir == "" {
		return filepath.Clean(p)
	}
	return filepath.Clean(filepath.Join(workDir, p))
}

// readShebang reads the first `#!` line from any regular file regardless of
// total file size, so large (>256 KiB) temp/untracked shebang scripts cannot
// bypass direct-execution trust checks.
func readShebang(workDir, p string) (string, bool) {
	full := resolvePath(workDir, p)
	info, err := os.Stat(full)
	if err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	f, err := os.Open(full)
	if err != nil {
		return "", false
	}
	defer f.Close()
	var buf [512]byte
	n, err := f.Read(buf[:])
	if n < 2 || (err != nil && err != io.EOF) {
		return "", false
	}
	if buf[0] != '#' || buf[1] != '!' {
		return "", false
	}
	line, _, _ := strings.Cut(string(buf[2:n]), "\n")
	return line, true
}

// readSmallFile reads regular files up to maxInspectScriptBytes. FIFOs, device
// nodes, and stdin descriptors are skipped so pre-auth inspection never hangs
// or consumes the child's stdin.
func readSmallFile(workDir, p string) (string, bool) {
	full := resolvePath(workDir, p)
	info, err := os.Stat(full)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxInspectScriptBytes {
		return "", false
	}
	f, err := os.Open(full)
	if err != nil {
		return "", false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxInspectScriptBytes+1))
	if err != nil || len(data) > maxInspectScriptBytes {
		return "", false
	}
	return string(data), true
}

func isAlwaysTempPath(workDir, p string) bool {
	if strings.HasPrefix(p, "/dev/fd/") || p == "/dev/stdin" {
		return true
	}
	full := resolvePath(workDir, p)
	candidates := []string{full}
	if eval, err := filepath.EvalSymlinks(full); err == nil {
		candidates = append(candidates, eval)
	}
	for _, c := range candidates {
		for _, pref := range []string{"/tmp/", "/var/tmp/", "/private/tmp/", "/private/var/tmp/"} {
			if strings.HasPrefix(c, pref) {
				return true
			}
		}
	}
	return false
}

func isOSTempPath(workDir, p string) bool {
	full := resolvePath(workDir, p)
	candidates := []string{full}
	if eval, err := filepath.EvalSymlinks(full); err == nil {
		candidates = append(candidates, eval)
	}
	osTempPrefixes := []string{
		"/private/var/folders/",
		"/var/folders/",
	}
	if td := os.TempDir(); td != "" {
		td = filepath.Clean(td)
		osTempPrefixes = append(osTempPrefixes, td+"/")
		if evalTD, err := filepath.EvalSymlinks(td); err == nil {
			osTempPrefixes = append(osTempPrefixes, filepath.Clean(evalTD)+"/")
		}
	}
	for _, c := range candidates {
		for _, pref := range osTempPrefixes {
			if strings.HasPrefix(c, pref) {
				return true
			}
		}
	}
	return false
}

func isTempPath(workDir, p string) bool {
	if isAlwaysTempPath(workDir, p) {
		return true
	}
	if !isOSTempPath(workDir, p) {
		return false
	}
	if tracked, checked := gitIsTrackedCleanPath(workDir, resolvePath(workDir, p)); checked && tracked {
		return false
	}
	return true
}

// isTempOrUntrustedScript reports whether scriptPath points to a temp
// location, outside the repo/workDir, or to an untracked/dirty file in a git repo.
// Checks git at most once per call.
func isTempOrUntrustedScript(workDir, scriptPath string) bool {
	if isAlwaysTempPath(workDir, scriptPath) {
		return true
	}
	full := resolvePath(workDir, scriptPath)
	if workDir != "" {
		if trackedClean, checked := gitIsTrackedCleanPath(workDir, full); checked {
			return !trackedClean
		}
		if isOSTempPath(workDir, scriptPath) {
			return true
		}
		wd := filepath.Clean(workDir)
		rel, err := filepath.Rel(wd, full)
		if err != nil || strings.HasPrefix(rel, "..") {
			return true
		}
		return false
	}
	return isOSTempPath(workDir, scriptPath)
}

// gitIsTrackedCleanPath reports whether fullPath is tracked in git AND has no
// uncommitted local modifications.
func gitIsTrackedCleanPath(workDir, fullPath string) (trackedClean bool, checked bool) {
	if workDir == "" || !hasGitAncestor(workDir) {
		return false, false
	}
	out, err := exec.Command("git", "-C", workDir, "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return false, false
	}
	root := strings.TrimSpace(string(out))
	if root == "" {
		return false, false
	}
	if evalRoot, err := filepath.EvalSymlinks(root); err == nil {
		root = evalRoot
	}
	target := fullPath
	if evalTarget, err := filepath.EvalSymlinks(fullPath); err == nil {
		target = evalTarget
	}
	rel, err := filepath.Rel(root, target)
	if err != nil || strings.HasPrefix(rel, "..") {
		return false, true
	}
	if err := exec.Command("git", "-C", root, "ls-files", "--error-unmatch", "--", rel).Run(); err != nil {
		return false, true
	}
	// Treat locally modified tracked scripts as untrusted so edits cannot bypass inspection.
	statusOut, err := exec.Command("git", "-C", root, "status", "--porcelain", "--", rel).Output()
	if err != nil {
		return true, true
	}
	return strings.TrimSpace(string(statusOut)) == "", true
}

func hasGitAncestor(dir string) bool {
	cur := filepath.Clean(dir)
	for {
		if _, err := os.Stat(filepath.Join(cur, ".git")); err == nil {
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
}
