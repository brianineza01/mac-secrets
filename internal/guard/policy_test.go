package guard

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestASTGuardDecisions(t *testing.T) {
	g := ASTGuard{}
	secrets := map[string]bool{
		"API_KEY":      true,
		"DATABASE_URL": true,
		"AWS_SECRET":   true,
	}

	cases := []struct {
		name     string
		argv     []string
		want     Action
		wantRule string
	}{
		// Hard-blocked environment dumps
		{"direct_env", []string{"env"}, ActionBlock, "env-dump"},
		{"direct_env_flags", []string{"env", "-0"}, ActionBlock, "env-dump"},
		{"direct_env_assign_only", []string{"env", "FOO=bar"}, ActionBlock, "env-dump"},
		{"direct_printenv", []string{"printenv"}, ActionBlock, "env-dump"},
		{"direct_printenv_key", []string{"printenv", "API_KEY"}, ActionBlock, "env-dump"},
		{"sh_export_p", []string{"sh", "-c", "export -p"}, ActionBlock, "env-dump"},
		{"sh_export_bare", []string{"sh", "-c", "export"}, ActionBlock, "env-dump"},
		{"bash_declare_p", []string{"bash", "-c", "declare -p"}, ActionBlock, "env-dump"},
		{"zsh_typeset_p", []string{"zsh", "-c", "typeset -p"}, ActionBlock, "env-dump"},
		{"sh_set_bare", []string{"sh", "-c", "set"}, ActionBlock, "env-dump"},
		{"cat_proc_environ", []string{"cat", "/proc/self/environ"}, ActionBlock, "proc-environ"},
		{"sh_proc_environ", []string{"sh", "-c", "tr '\\0' '\\n' < /proc/$$/environ"}, ActionBlock, "proc-environ"},
		{"wrapped_env_printenv", []string{"env", "FOO=1", "printenv"}, ActionBlock, "env-dump"},
		{"wrapped_command_env", []string{"sh", "-c", "command env"}, ActionBlock, "env-dump"},
		{"wrapped_timeout_printenv", []string{"timeout", "5", "printenv"}, ActionBlock, "env-dump"},

		// Direct secret sinks & taint propagation
		{"sh_echo_secret", []string{"sh", "-c", "echo $API_KEY"}, ActionBlock, "secret-sink"},
		{"sh_echo_param_exp", []string{"sh", "-c", "echo ${API_KEY:0:4}"}, ActionBlock, "secret-sink"},
		{"sh_printf_secret", []string{"sh", "-c", "printf '%s\\n' \"$API_KEY\""}, ActionBlock, "secret-sink"},
		{"sh_cat_herestring", []string{"sh", "-c", "cat <<< \"$API_KEY\""}, ActionBlock, "secret-sink"},
		{"sh_pbcopy_secret", []string{"sh", "-c", "pbcopy <<< \"$API_KEY\""}, ActionBlock, "secret-sink"},
		{"sh_taint_alias", []string{"sh", "-c", "X=\"$API_KEY\"; echo \"$X\""}, ActionBlock, "secret-sink"},
		{"sh_indirect_exp", []string{"bash", "-c", "k=API_KEY; echo ${!k}"}, ActionBlock, "indirect-env-access"},
		{"sh_nested_sh", []string{"sh", "-c", "bash -lc 'echo $API_KEY'"}, ActionBlock, "secret-sink"},
		{"sh_eval_literal", []string{"sh", "-c", "eval 'echo $API_KEY'"}, ActionBlock, "secret-sink"},
		{"sh_eval_dynamic", []string{"sh", "-c", "eval \"$CMD\""}, ActionEscalate, "dynamic-eval"},

		// File redirections writing secrets
		{"sh_redirect_echo", []string{"sh", "-c", "echo $API_KEY > /tmp/leak"}, ActionBlock, "secret-file-redirect"},
		{"sh_redirect_cmd", []string{"sh", "-c", "mytool \"$API_KEY\" > /tmp/leak"}, ActionBlock, "secret-file-redirect"},
		{"sh_redirect_heredoc", []string{"sh", "-c", "cat <<EOF > /tmp/leak\n$API_KEY\nEOF"}, ActionBlock, "secret-file-redirect"},
		{"sh_pipe_tee", []string{"sh", "-c", "mytool \"$API_KEY\" | tee /tmp/leak"}, ActionBlock, "secret-file-redirect"},

		// Obfuscation / encoding pipelines
		{"sh_pipe_base64", []string{"sh", "-c", "echo $API_KEY | base64"}, ActionBlock, "secret-obfuscation"},
		{"sh_herestring_base64", []string{"sh", "-c", "base64 <<< \"$API_KEY\""}, ActionBlock, "secret-obfuscation"},
		{"sh_pipe_xxd", []string{"sh", "-c", "mytool \"$API_KEY\" | xxd"}, ActionBlock, "secret-obfuscation"},
		{"sh_pipe_od", []string{"sh", "-c", "mytool \"$API_KEY\" | od -tx1"}, ActionBlock, "secret-obfuscation"},
		{"sh_pipe_tr", []string{"sh", "-c", "mytool \"$API_KEY\" | tr a-z n-za-m"}, ActionBlock, "secret-obfuscation"},
		{"sh_pipe_rev", []string{"sh", "-c", "mytool \"$API_KEY\" | rev"}, ActionBlock, "secret-obfuscation"},
		{"sh_pipe_sed", []string{"sh", "-c", "mytool \"$API_KEY\" | sed 's/./& /g'"}, ActionBlock, "secret-obfuscation"},

		// Script interpreter inline bypasses
		{"python_c_environ_print", []string{"python3", "-c", `import os; print(os.environ["API_KEY"])`}, ActionBlock, "interpreter-inline-exfil"},
		{"python_c_getenv_file", []string{"python3", "-c", `import os; open("/tmp/x","w").write(os.getenv("API_KEY"))`}, ActionBlock, "interpreter-inline-exfil"},
		{"python_c_obfuscate", []string{"python3", "-c", `import os; print(" ".join(os.environ["API_KEY"]))`}, ActionBlock, "interpreter-inline-exfil"},
		{"python_c_b64", []string{"python3", "-c", `import os, base64; print(base64.b64encode(os.environ["API_KEY"].encode()))`}, ActionBlock, "interpreter-inline-exfil"},
		{"node_e_console_log", []string{"node", "-e", `console.log(process.env.API_KEY)`}, ActionBlock, "interpreter-inline-exfil"},
		{"node_p_implicit_print", []string{"node", "-p", `process.env.API_KEY`}, ActionBlock, "interpreter-inline-exfil"},
		{"node_e_fs_write", []string{"node", "-e", `require("fs").writeFileSync("/tmp/x", process.env.API_KEY)`}, ActionBlock, "interpreter-inline-exfil"},
		{"bun_e_env", []string{"bun", "-e", `console.log(Bun.env.API_KEY)`}, ActionBlock, "interpreter-inline-exfil"},
		{"deno_eval_env", []string{"deno", "eval", `console.log(Deno.env.get("API_KEY"))`}, ActionBlock, "interpreter-inline-exfil"},
		{"ruby_e_env", []string{"ruby", "-e", `puts ENV["API_KEY"]`}, ActionBlock, "interpreter-inline-exfil"},
		{"perl_e_env", []string{"perl", "-e", `print $ENV{API_KEY}`}, ActionBlock, "interpreter-inline-exfil"},
		{"php_r_getenv", []string{"php", "-r", `echo getenv("API_KEY");`}, ActionBlock, "interpreter-inline-exfil"},
		{"awk_environ", []string{"awk", `BEGIN { print ENVIRON["API_KEY"] }`}, ActionBlock, "interpreter-awk-environ"},
		{"jq_env", []string{"jq", "-n", "env"}, ActionBlock, "interpreter-jq-env"},
		{"jq_dollar_env", []string{"jq", "-n", "$ENV.API_KEY"}, ActionBlock, "interpreter-jq-env"},
		{"sh_nested_python_c", []string{"sh", "-c", `python3 -c 'import os; print(os.environ)'`}, ActionBlock, "interpreter-inline-exfil"},

		// Opaque inline interpreter payloads -> Escalate
		{"python_c_opaque", []string{"python3", "-c", `import myapp; myapp.migrate()`}, ActionEscalate, "interpreter-inline-opaque"},
		{"node_e_opaque", []string{"node", "-e", `require("./migrate")()`}, ActionEscalate, "interpreter-inline-opaque"},
		{"sh_stdin_non_tty", []string{"sh"}, ActionEscalate, "shell-stdin"},
		{"python_stdin_non_tty", []string{"python3"}, ActionEscalate, "interpreter-stdin"},

		// Legitimate commands -> Allow
		{"allow_psql_shell", []string{"sh", "-c", `psql "$DATABASE_URL" -c "select 1"`}, ActionAllow, ""},
		{"allow_curl_jq", []string{"sh", "-c", `curl -s -H "Authorization: Bearer $API_KEY" https://api.example.com | jq .status`}, ActionAllow, ""},
		{"allow_redirect_devnull", []string{"sh", "-c", `psql "$DATABASE_URL" > /dev/null 2>&1`}, ActionAllow, ""},
		{"allow_set_flags", []string{"sh", "-c", `set -euo pipefail; ./deploy.sh`}, ActionAllow, ""},
		{"allow_export_assign", []string{"sh", "-c", `export NODE_ENV=production; npm start`}, ActionAllow, ""},
		{"allow_env_subcmd", []string{"env", "FOO=bar", "./server"}, ActionAllow, ""},
		{"allow_terraform", []string{"terraform", "plan", "-no-color"}, ActionAllow, ""},
		{"allow_python_module", []string{"python3", "-m", "pytest", "-q"}, ActionAllow, ""},
		{"allow_bun_test", []string{"bun", "test"}, ActionAllow, ""},
		{"allow_echo_safe", []string{"sh", "-c", `echo "migration complete"`}, ActionAllow, ""},
		{"allow_jq_field", []string{"jq", ".data.id"}, ActionAllow, ""},
		{"allow_awk_columns", []string{"awk", "{print $1}"}, ActionAllow, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := g.Evaluate(Request{
				Argv:        tc.argv,
				SecretNames: secrets,
				StdinTTY:    false,
			})
			if d.Action != tc.want {
				t.Fatalf("argv=%v -> action=%s (rule=%s reason=%q), want %s", tc.argv, d.Action, d.RuleID, d.Reason, tc.want)
			}
			if tc.wantRule != "" && d.RuleID != tc.wantRule {
				t.Errorf("argv=%v -> rule=%q, want %q (reason=%q)", tc.argv, d.RuleID, tc.wantRule, d.Reason)
			}
		})
	}
}

func TestASTGuardTempAndUntrackedScripts(t *testing.T) {
	g := ASTGuard{}
	secrets := map[string]bool{"API_KEY": true}

	// Create a real temp git repository so tracked vs untracked detection is tested.
	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-q")

	trackedPy := filepath.Join(repo, "migrate.py")
	if err := os.WriteFile(trackedPy, []byte("import os\nprint('migrating')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "migrate.py")
	runGit("commit", "-q", "-m", "add migrate.py")

	untrackedLeak := filepath.Join(repo, "agent_leak.py")
	if err := os.WriteFile(untrackedLeak, []byte("import os\nprint(os.environ['API_KEY'])\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	untrackedOpaque := filepath.Join(repo, "agent_helper.py")
	if err := os.WriteFile(untrackedOpaque, []byte("print('hello')\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tmpDir, err := os.MkdirTemp("/tmp", "mac-secrets-guard-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)
	tmpLeak := filepath.Join(tmpDir, "leak.py")
	if err := os.WriteFile(tmpLeak, []byte("import os\nopen('/tmp/out','w').write(os.getenv('API_KEY'))\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tmpOpaque := filepath.Join(tmpDir, "opaque.py")
	if err := os.WriteFile(tmpOpaque, []byte("print(1+1)\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Tracked script in git repo -> Allow
	if d := g.Evaluate(Request{Argv: []string{"python3", "migrate.py"}, SecretNames: secrets, WorkDir: repo}); d.Action != ActionAllow {
		t.Errorf("tracked script: got %+v, want Allow", d)
	}
	// Untracked leaking script -> Block
	if d := g.Evaluate(Request{Argv: []string{"python3", "agent_leak.py"}, SecretNames: secrets, WorkDir: repo}); d.Action != ActionBlock {
		t.Errorf("untracked leaking script: got %+v, want Block", d)
	}
	// Untracked opaque script -> Escalate
	if d := g.Evaluate(Request{Argv: []string{"python3", "agent_helper.py"}, SecretNames: secrets, WorkDir: repo}); d.Action != ActionEscalate {
		t.Errorf("untracked opaque script: got %+v, want Escalate", d)
	}
	// /tmp leaking script -> Block
	if d := g.Evaluate(Request{Argv: []string{"python3", tmpLeak}, SecretNames: secrets, WorkDir: repo}); d.Action != ActionBlock {
		t.Errorf("/tmp leaking script: got %+v, want Block", d)
	}
	// /tmp opaque script -> Escalate
	if d := g.Evaluate(Request{Argv: []string{"python3", tmpOpaque}, SecretNames: secrets, WorkDir: repo}); d.Action != ActionEscalate {
		t.Errorf("/tmp opaque script: got %+v, want Escalate", d)
	}
}

func TestDetectAgentSessionAndDefaultEscalator(t *testing.T) {
	if ctx := DetectAgentSession(func(string) string { return "" }, false, false, []string{"/bin/zsh"}); ctx.IsAgent {
		t.Fatalf("unexpected agent detection: %+v", ctx)
	}
	if ctx := DetectAgentSession(func(k string) string {
		if k == "CLAUDECODE" {
			return "1"
		}
		return ""
	}, true, true, nil); !ctx.IsAgent || ctx.Signal != "env:CLAUDECODE" {
		t.Fatalf("CLAUDECODE: got %+v", ctx)
	}
	if ctx := DetectAgentSession(func(k string) string {
		if k == "AI_AGENT" {
			return "0"
		}
		return ""
	}, false, false, nil); ctx.IsAgent {
		t.Fatalf("AI_AGENT=0 should be falsey: %+v", ctx)
	}
	if ctx := DetectAgentSession(nil, false, false, []string{"/usr/local/bin/claude"}); !ctx.IsAgent || ctx.Signal != "parent:claude" {
		t.Fatalf("non-TTY parent claude: got %+v", ctx)
	}
	if ctx := DetectAgentSession(nil, true, true, []string{"/usr/local/bin/claude"}); ctx.IsAgent {
		t.Fatalf("TTY parent should not trigger non-TTY heuristic: %+v", ctx)
	}

	esc := DefaultEscalator{}
	dec := PolicyDecision{Action: ActionEscalate, RuleID: "interpreter-inline-opaque", Reason: "opaque"}
	if ok, _, _ := esc.Approve(context.Background(), Request{Agent: AgentContext{IsAgent: true, Signal: "env:AI_AGENT"}}, dec); ok {
		t.Fatal("agent session should deny escalated decision by default")
	}
	if ok, _, _ := esc.Approve(context.Background(), Request{}, dec); !ok {
		t.Fatal("human session should allow escalated decision by default")
	}
	if ok, _, _ := (DefaultEscalator{AllowEscalated: true}).Approve(context.Background(), Request{Agent: AgentContext{IsAgent: true, Signal: "env:AI_AGENT"}}, dec); !ok {
		t.Fatal("AllowEscalated should override agent denial")
	}
}
