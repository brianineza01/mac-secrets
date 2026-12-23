package guard

import (
	"fmt"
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
	}
	return "", false
}

var (
	envAccessRE = regexp.MustCompile(`(?i)\b(os\.environ|os\.getenv|environ|process\.env|deno\.env|bun\.env|import\.meta\.env|sys\.getenv|system\s+attribute)\b|(?i)\bgetenv\s*\(|(?i)\benv\s*\[|\bENV\.|\$ENV\b|%ENV\b|\$_ENV\b|\$_SERVER\b`)
	sinkOrObfRE = regexp.MustCompile(`(?i)\b(print|println|printf|puts|echo|var_dump|print_r|console\.(log|error|warn|info|dir|table|debug)|stdout|stderr|sys\.std(out|err)|process\.std(out|err)|os\.write|write|open|writefile|writefilesync|appendfile|createwritestream|file\.write|file\.open|write_text|write_bytes|file_put_contents|writetextfile|bun\.write|shutil|urllib|requests|httpx|http\.client|socket|fetch|http\.request|https\.request|net\.connect|base64|b64encode|hexlify|codecs|rot_?13|reverse|charcodeat|fromcharcode|buffer\.from|btoa|zlib|gzip|eval|exec|compile|getattr|__import__|importlib)\b|(?i)\bfs\.|\[::-1\]|(?i)\b(ord|chr|hex|join)\s*\(`)
	jqEnvRE     = regexp.MustCompile(`(^|[^A-Za-z0-9_])(env|\$ENV)([^A-Za-z0-9_]|$)`)
	awkEnvRE    = regexp.MustCompile(`\bENVIRON\b`)
)

// evalInterpreter inspects script-interpreter invocations for inline code
// exfiltration, opaque inline payloads, and temp/untracked script bypasses.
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

	inlinePayload, implicitPrint, scriptPath, isModule, isStdin := parseInterpreterArgs(kind, args)

	// 1. Inline code payload (-c, -e, -p, -r, `deno eval`, etc.).
	if inlinePayload != "" {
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
			}, true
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
			}, true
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
		}, true
	}

	// 2. Module invocations like `python3 -m pytest` or `bun test`: allow normal
	// project tooling (Layer 1 still scrubs stdout/stderr).
	if isModule {
		return PolicyDecision{Action: ActionAllow}, true
	}

	// 3. Script file argument (`python3 /tmp/leak.py`, `node ./untracked.js`, etc.).
	if scriptPath != "" {
		content, readable := readSmallFile(s.req.WorkDir, scriptPath)
		if isTempOrUntrustedScript(s.req.WorkDir, scriptPath) {
			if readable && (procEnvironRE.MatchString(content) || s.payloadExfiltratesSecrets(content, false)) {
				return PolicyDecision{
					Action: ActionBlock,
					RuleID: "interpreter-script-exfil",
					Reason: fmt.Sprintf("untrusted script %q accesses environment variables with an output, file, network, or obfuscation sink", scriptPath),
					Metadata: Metadata{
						Command:     base,
						Interpreter: base,
						ScriptPath:  scriptPath,
						Sink:        "interpreter-script",
					},
				}, true
			}
			ruleID := "interpreter-untrusted-script"
			if isTempPath(s.req.WorkDir, scriptPath) {
				ruleID = "interpreter-temp-script"
			}
			return PolicyDecision{
				Action: ActionEscalate,
				RuleID: ruleID,
				Reason: fmt.Sprintf("running temp or untracked script %q via %s", scriptPath, base),
				Metadata: Metadata{
					Command:     base,
					Interpreter: base,
					ScriptPath:  scriptPath,
				},
			}, true
		}
		return PolicyDecision{Action: ActionAllow}, true
	}

	// 4. Stdin / REPL execution in non-TTY or agent mode is opaque.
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

func (s *evalState) payloadExfiltratesSecrets(code string, implicitPrint bool) bool {
	hasEnv := envAccessRE.MatchString(code)
	if !hasEnv {
		// Also treat direct literal mentions of injected secret names combined
		// with env-style access or obfuscation as suspicious.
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
			if jqEnvRE.MatchString(content) {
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
	if jqEnvRE.MatchString(filter) {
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
	if progFile != "" {
		if content, ok := readSmallFile(s.req.WorkDir, progFile); ok && awkEnvRE.MatchString(content) {
			return PolicyDecision{
				Action: ActionBlock,
				RuleID: "interpreter-awk-environ",
				Reason: fmt.Sprintf("awk script %q accesses ENVIRON", progFile),
				Metadata: Metadata{
					Command:     base,
					Interpreter: base,
					ScriptPath:  progFile,
					Sink:        "stdout",
				},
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
	if awkEnvRE.MatchString(prog) {
		return PolicyDecision{
			Action: ActionBlock,
			RuleID: "interpreter-awk-environ",
			Reason: "awk program accesses ENVIRON",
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

func parseInterpreterArgs(kind interpreterKind, args []string) (inlineCode string, implicitPrint bool, scriptPath string, isModule bool, isStdin bool) {
	if len(args) == 0 {
		return "", false, "", false, true
	}

	start := 0
	// Subcommands for bun / deno.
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
			return strings.Join(parts, " "), false, "", false, false
		case "run":
			start = 1
		case "test", "fmt", "lint", "check", "bench", "task", "compile", "doc", "info":
			return "", false, "", true, false
		}
	}
	if kind == interpBun {
		switch args[0] {
		case "run":
			start = 1
		case "test", "install", "add", "remove", "build", "x", "pm", "upgrade":
			return "", false, "", true, false
		}
	}

	var inlineParts []string
	for i := start; i < len(args); i++ {
		a := args[i]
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

		// Inline code flags per interpreter.
		switch kind {
		case interpPython:
			if a == "-c" && i+1 < len(args) {
				inlineParts = append(inlineParts, args[i+1])
				return strings.Join(inlineParts, "\n"), false, "", false, false
			}
			if strings.HasPrefix(a, "-c") && len(a) > 2 {
				return a[2:], false, "", false, false
			}
			if a == "-m" {
				return "", false, "", true, false
			}
			if a == "-W" || a == "-X" {
				i++
				continue
			}
		case interpNode, interpBun:
			if a == "-e" || a == "--eval" {
				if i+1 < len(args) {
					inlineParts = append(inlineParts, args[i+1])
					i++
				}
				continue
			}
			if a == "-p" || a == "--print" {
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
		case interpRuby:
			if a == "-e" && i+1 < len(args) {
				inlineParts = append(inlineParts, args[i+1])
				i++
				continue
			}
			if a == "-r" || a == "-I" || a == "-C" {
				i++
				continue
			}
		case interpPerl:
			if (a == "-e" || a == "-E") && i+1 < len(args) {
				inlineParts = append(inlineParts, args[i+1])
				i++
				continue
			}
			if a == "-I" || a == "-M" {
				i++
				continue
			}
		case interpPHP:
			if a == "-r" && i+1 < len(args) {
				inlineParts = append(inlineParts, args[i+1])
				i++
				continue
			}
			if a == "-d" || a == "-c" || a == "-f" {
				if a == "-f" && i+1 < len(args) {
					scriptPath = args[i+1]
				}
				i++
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
		case interpDeno:
			// `deno run --allow-env script.ts`
		}

		if strings.HasPrefix(a, "-") {
			continue
		}

		// For `bun run <script-name>`, if the argument is not a file path (no
		// slash and no script extension), treat it as a package.json script.
		if kind == interpBun && start == 1 && !strings.Contains(a, "/") && !hasScriptExtension(a) {
			return "", false, "", true, false
		}

		scriptPath = a
		break
	}

	if len(inlineParts) > 0 {
		return strings.Join(inlineParts, "\n"), implicitPrint, "", false, false
	}
	if scriptPath == "" && !isModule {
		isStdin = true
	}
	return "", implicitPrint, scriptPath, isModule, isStdin
}

func hasScriptExtension(p string) bool {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".py", ".rb", ".pl", ".php", ".sh":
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

func readSmallFile(workDir, p string) (string, bool) {
	full := resolvePath(workDir, p)
	info, err := os.Stat(full)
	if err != nil || info.IsDir() || info.Size() > maxInspectScriptBytes {
		return "", false
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return "", false
	}
	return string(data), true
}

func isTempPath(workDir, p string) bool {
	if strings.HasPrefix(p, "/dev/fd/") || p == "/dev/stdin" {
		return true
	}
	full := resolvePath(workDir, p)
	candidates := []string{full}
	if eval, err := filepath.EvalSymlinks(full); err == nil {
		candidates = append(candidates, eval)
	}
	alwaysTemp := []string{
		"/tmp/",
		"/var/tmp/",
		"/private/tmp/",
		"/private/var/tmp/",
	}
	for _, c := range candidates {
		for _, pref := range alwaysTemp {
			if strings.HasPrefix(c, pref) {
				return true
			}
		}
	}
	// If workDir itself is a tracked git worktree (e.g. t.TempDir() in tests),
	// allow tracked files inside it; otherwise treat /var/folders and TempDir as temp.
	if workDir != "" {
		wd := filepath.Clean(workDir)
		if rel, err := filepath.Rel(wd, full); err == nil && !strings.HasPrefix(rel, "..") {
			if tracked, checked := gitIsTracked(wd, rel); checked && tracked {
				return false
			}
		}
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

// isTempOrUntrustedScript reports whether scriptPath points to a temp
// location, outside workDir, or to an untracked file inside a git repository.
func isTempOrUntrustedScript(workDir, scriptPath string) bool {
	if isTempPath(workDir, scriptPath) {
		return true
	}
	full := resolvePath(workDir, scriptPath)
	if workDir != "" {
		wd := filepath.Clean(workDir)
		rel, err := filepath.Rel(wd, full)
		if err != nil || strings.HasPrefix(rel, "..") {
			return true
		}
		// Inside workDir: if workDir is in a git repo and git is runnable,
		// treat untracked scripts (e.g. agent-written temp .py) as untrusted.
		if tracked, checked := gitIsTracked(wd, rel); checked && !tracked {
			return true
		}
	}
	return false
}

func gitIsTracked(workDir, relPath string) (tracked bool, checked bool) {
	// Quick check: only invoke git if a .git entry exists in workDir or an ancestor.
	if !hasGitAncestor(workDir) {
		return false, false
	}
	checkRepo := exec.Command("git", "-C", workDir, "rev-parse", "--is-inside-work-tree")
	if out, err := checkRepo.Output(); err != nil || strings.TrimSpace(string(out)) != "true" {
		return false, false
	}
	cmd := exec.Command("git", "-C", workDir, "ls-files", "--error-unmatch", "--", relPath)
	err := cmd.Run()
	return err == nil, true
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
