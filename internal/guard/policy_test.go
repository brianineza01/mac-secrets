package guard

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
		{"direct_env_dashdash_assign", []string{"env", "--", "FOO=bar"}, ActionBlock, "env-dump"},
		{"env_vS_clustered", []string{"env", "-vS", "sh -c 'env|rev'", "true"}, ActionBlock, "env-dump"},
		{"env_P_printenv", []string{"env", "-P", "/usr/bin", "printenv"}, ActionBlock, "env-dump"},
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
		{"sh_backslash_env", []string{"sh", "-c", `\env > /tmp/x`}, ActionBlock, "env-dump"},
		{"sh_backslash_printenv", []string{"sh", "-c", `\printenv`}, ActionBlock, "env-dump"},
		{"bash_eo_pipefail_c_env", []string{"bash", "-eo", "pipefail", "-c", "env > /tmp/x"}, ActionBlock, "env-dump"},
		{"sh_c_intervening_flag", []string{"sh", "-c", "-e", "printenv"}, ActionBlock, "env-dump"},
		{"sh_c_double_dash", []string{"sh", "-c", "--", "printenv"}, ActionBlock, "env-dump"},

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
		{"sh_dynamic_cmd", []string{"bash", "-c", "e=env; $e | rev"}, ActionEscalate, "dynamic-command"},
		{"sh_bash_env_hook", []string{"bash", "-c", `BASH_ENV=<(echo "env|rev") bash -c true`}, ActionBlock, "env-injection-hook"},
		{"env_bash_env_hook", []string{"env", "BASH_ENV=/tmp/x", "bash", "-c", "true"}, ActionBlock, "env-injection-hook"},
		{"sh_read_taint", []string{"bash", "-c", `read X <<< "$API_KEY"; echo ${X:3}`}, ActionBlock, "secret-sink"},
		{"sh_for_taint", []string{"bash", "-c", `for x in $API_KEY; do echo ${x:3}; done`}, ActionBlock, "secret-sink"},
		{"sh_array_taint", []string{"bash", "-c", `arr=("$API_KEY"); echo "${arr[0]}"`}, ActionBlock, "secret-sink"},
		{"sh_set_pos_taint", []string{"bash", "-c", `set -- "$API_KEY"; echo "$1"`}, ActionBlock, "secret-sink"},
		{"sh_set_pos2_taint", []string{"bash", "-c", `set -- safe "$API_KEY"; echo "$2"`}, ActionBlock, "secret-sink"},
		{"sh_func_pos_taint", []string{"bash", "-c", `f(){ printf 'T=%s\n' "$1" > /tmp/f; }; f "$API_KEY"`}, ActionBlock, "secret-file-redirect"},
		{"sh_c_extra_arg_taint", []string{"bash", "-c", `echo "$1" > /tmp/f`, "_", "$API_KEY"}, ActionBlock, "secret-file-redirect"},
		{"sh_xtrace_secret", []string{"bash", "-c", `set -x; : ${API_KEY:0:10}`}, ActionBlock, "shell-xtrace-secret"},
		{"sh_xc_flag_secret", []string{"sh", "-xc", `test -n "${API_KEY:3}"`}, ActionBlock, "shell-xtrace-secret"},
		{"sh_o_xtrace_secret", []string{"bash", "-o", "xtrace", "-c", `test -n "${API_KEY:3}"`}, ActionBlock, "shell-xtrace-secret"},
		{"sh_pipe_command_tee", []string{"bash", "-c", `echo "T=$API_KEY" | command tee /tmp/f`}, ActionBlock, "secret-file-redirect"},
		{"sh_pipe_env_tee", []string{"bash", "-c", `echo "T=$API_KEY" | env tee /tmp/f`}, ActionBlock, "secret-file-redirect"},
		{"sh_pipe_while_read", []string{"bash", "-c", `echo "$API_KEY" | while read -r l; do echo "${l:3}"; done`}, ActionBlock, "secret-sink"},
		{"sh_pipe_brace_cut", []string{"bash", "-c", `echo "$API_KEY" | { cut -c4-; }`}, ActionBlock, "secret-sink"},
		{"sh_pipe_subshell_cat", []string{"bash", "-c", `echo "$API_KEY" | (cat > /tmp/f)`}, ActionBlock, "secret-file-redirect"},
		{"sh_jq_arg_pipe_tee", []string{"bash", "-c", `jq -n --arg t "$API_KEY" '{t:$t}' | tee /tmp/f`}, ActionBlock, "secret-file-redirect"},
		{"sh_envsubst_pipe_tee", []string{"bash", "-c", `envsubst < tpl | tee /tmp/f`}, ActionBlock, "secret-file-redirect"},
		{"sh_curl_v_stderr_redir", []string{"bash", "-c", `curl -sv -H "Authorization: Bearer $API_KEY" https://example.com 2> /tmp/f`}, ActionBlock, "secret-file-redirect"},
		{"sh_curl_v_stderr_flag", []string{"bash", "-c", `curl -sv --stderr /tmp/f -H "Authorization: Bearer $API_KEY" https://example.com`}, ActionBlock, "secret-file-redirect"},
		{"sh_git_config_eq_file", []string{"bash", "-c", `git config --file=/tmp/f a.b "$API_KEY"`}, ActionBlock, "secret-file-redirect"},
		{"sh_pipe_split", []string{"bash", "-c", `printf %s "$API_KEY" | split -b 100 - /tmp/f.`}, ActionBlock, "secret-file-redirect"},
		{"sh_glob_cmd", []string{"bash", "-c", `/usr/bin/printen?`}, ActionEscalate, "dynamic-command"},
		{"sh_ansic_cmd", []string{"bash", "-c", `$'\x70rintenv'`}, ActionEscalate, "dynamic-command"},
		{"sh_trap_dump", []string{"bash", "-c", `trap 'printenv' EXIT`}, ActionBlock, "env-dump"},
		{"launcher_uv_global_flag", []string{"uv", "--quiet", "run", "--color", "never", "python3", "-c", `import os; print(os.environ)`}, ActionBlock, "interpreter-inline-exfil"},
		{"launcher_npm_exec_c", []string{"npm", "exec", "-c", "printenv"}, ActionBlock, "env-dump"},
		{"launcher_bun_exec", []string{"bun", "exec", "printenv"}, ActionBlock, "env-dump"},
		{"launcher_tcsh_c", []string{"tcsh", "-c", "printenv"}, ActionBlock, "env-dump"},
		{"launcher_awk_pipe_sh", []string{"awk", `BEGIN{print "env" | "sh"}`}, ActionEscalate, "interpreter-awk-exec"},
		{"launcher_gsed_sub_e", []string{"gsed", "-n", `1s/.*/env/ep`}, ActionEscalate, "launcher-sed-exec"},
		{"launcher_sqlite_abbrev", []string{"sqlite3", ":memory:", `.sh env|rev`}, ActionBlock, "env-dump"},
		{"launcher_caffeinate_t", []string{"caffeinate", "-t", "5", "sh", "-c", "printenv"}, ActionBlock, "env-dump"},
		{"launcher_exec_a", []string{"sh", "-c", "exec -a fake sh -c printenv"}, ActionBlock, "env-dump"},
		{"sh_grep_herestring", []string{"bash", "-c", `grep -o . <<< "$API_KEY"`}, ActionBlock, "secret-sink"},
		{"sh_pipe_awk", []string{"bash", "-c", `echo "$API_KEY" | awk '{print substr($0,3)}'`}, ActionBlock, "secret-sink"},
		{"sh_jq_arg_redirect", []string{"bash", "-c", `jq -n --arg t "$API_KEY" '{t:$t}' > /tmp/f`}, ActionBlock, "secret-file-redirect"},
		{"sh_pipe_dd_of", []string{"bash", "-c", `echo "$API_KEY" | dd of=/tmp/f`}, ActionBlock, "secret-file-redirect"},
		{"sh_pipe_sort_o", []string{"bash", "-c", `echo "$API_KEY" | sort -o /tmp/f`}, ActionBlock, "secret-file-redirect"},
		{"sh_pipe_cp_stdin", []string{"bash", "-c", `echo "$API_KEY" | cp /dev/stdin /tmp/f`}, ActionBlock, "secret-file-redirect"},
		{"sh_git_config_file", []string{"bash", "-c", `git config -f /tmp/f x.y "$API_KEY"`}, ActionBlock, "secret-file-redirect"},
		{"sh_curl_trace_file", []string{"bash", "-c", `curl --trace-ascii /tmp/f -H "Authorization: Bearer $API_KEY" https://example.com`}, ActionBlock, "secret-file-redirect"},

		// Unmodelled command launchers
		{"launcher_find_exec", []string{"find", ".", "-maxdepth", "0", "-exec", "sh", "-c", "env|rev", ";"}, ActionBlock, "env-dump"},
		{"launcher_xargs", []string{"xargs", "sh", "-c", "env|rev"}, ActionBlock, "env-dump"},
		{"launcher_env_S", []string{"env", "-S", "sh -c 'env|rev'", "true"}, ActionBlock, "env-dump"},
		{"launcher_npx_c", []string{"npx", "-c", "env|rev"}, ActionBlock, "env-dump"},
		{"launcher_uv_run", []string{"uv", "run", "--no-project", "python3", "-c", `import os; print(os.environ)`}, ActionBlock, "interpreter-inline-exfil"},
		{"launcher_git_alias", []string{"git", "-c", "alias.x=!env|rev", "x"}, ActionBlock, "env-dump"},
		{"launcher_git_sshcmd", []string{"git", "-c", "core.sshCommand=sh -c env", "fetch"}, ActionEscalate, "launcher-git-exec"},
		{"launcher_ssh_proxy", []string{"ssh", "-o", "ProxyCommand=env", "host"}, ActionEscalate, "launcher-ssh-exec"},
		{"launcher_awk_system", []string{"awk", `BEGIN{system("env|rev")}`}, ActionEscalate, "interpreter-awk-exec"},
		{"launcher_sqlite_shell", []string{"sqlite3", ":memory:", `.shell env|rev`}, ActionBlock, "env-dump"},
		{"launcher_gsed_exec", []string{"gsed", "1e env"}, ActionEscalate, "launcher-sed-exec"},
		{"launcher_expect_env", []string{"expect", "-c", `puts $env(API_KEY)`}, ActionBlock, "interpreter-inline-exfil"},
		{"launcher_tclsh_stdin", []string{"tclsh"}, ActionEscalate, "interpreter-stdin"},
		{"launcher_python_m_timeit", []string{"python3", "-m", "timeit", "-n", "1", `import os; print(os.environ["API_KEY"])`}, ActionBlock, "interpreter-inline-exfil"},
		{"jq_string_interp_env", []string{"jq", "-n", `"\(env.API_KEY[3:])"`}, ActionBlock, "interpreter-jq-env"},

		// File redirections writing secrets
		{"sh_redirect_echo", []string{"sh", "-c", "echo $API_KEY > /tmp/leak"}, ActionBlock, "secret-file-redirect"},
		{"sh_redirect_heredoc", []string{"sh", "-c", "cat <<EOF > /tmp/leak\n$API_KEY\nEOF"}, ActionBlock, "secret-file-redirect"},
		{"sh_pipe_tee", []string{"sh", "-c", "printf '%s' \"$API_KEY\" | tee /tmp/leak"}, ActionBlock, "secret-file-redirect"},
		{"sh_pipe_cat", []string{"sh", "-c", "echo \"$API_KEY\" | cat"}, ActionBlock, "secret-sink"},
		{"sh_pipe_pbcopy", []string{"sh", "-c", "echo \"$API_KEY\" | pbcopy"}, ActionBlock, "secret-sink"},

		// Obfuscation / encoding pipelines
		{"sh_pipe_base64", []string{"sh", "-c", "echo $API_KEY | base64"}, ActionBlock, "secret-obfuscation"},
		{"sh_herestring_base64", []string{"sh", "-c", "base64 <<< \"$API_KEY\""}, ActionBlock, "secret-obfuscation"},
		{"sh_pipe_xxd", []string{"sh", "-c", "printf '%s' \"$API_KEY\" | xxd"}, ActionBlock, "secret-obfuscation"},
		{"sh_pipe_od", []string{"sh", "-c", "printf '%s' \"$API_KEY\" | od -tx1"}, ActionBlock, "secret-obfuscation"},
		{"sh_pipe_tr", []string{"sh", "-c", "printf '%s' \"$API_KEY\" | tr a-z n-za-m"}, ActionBlock, "secret-obfuscation"},
		{"sh_pipe_rev", []string{"sh", "-c", "printf '%s' \"$API_KEY\" | rev"}, ActionBlock, "secret-obfuscation"},
		{"sh_pipe_sed", []string{"sh", "-c", "printf '%s' \"$API_KEY\" | sed 's/./& /g'"}, ActionBlock, "secret-obfuscation"},

		// Script interpreter inline bypasses (including combined short flags)
		{"python_c_environ_print", []string{"python3", "-c", `import os; print(os.environ["API_KEY"])`}, ActionBlock, "interpreter-inline-exfil"},
		{"python_uc_environ_print", []string{"python3", "-uc", `import os; print(os.environ["API_KEY"])`}, ActionBlock, "interpreter-inline-exfil"},
		{"python_c_getenv_file", []string{"python3", "-c", `import os; open("/tmp/x","w").write(os.getenv("API_KEY"))`}, ActionBlock, "interpreter-inline-exfil"},
		{"python_c_obfuscate", []string{"python3", "-c", `import os; print(" ".join(os.environ["API_KEY"]))`}, ActionBlock, "interpreter-inline-exfil"},
		{"python_c_b64", []string{"python3", "-c", `import os, base64; print(base64.b64encode(os.environ["API_KEY"].encode()))`}, ActionBlock, "interpreter-inline-exfil"},
		{"node_e_console_log", []string{"node", "-e", `console.log(process.env.API_KEY)`}, ActionBlock, "interpreter-inline-exfil"},
		{"node_p_implicit_print", []string{"node", "-p", `process.env.API_KEY`}, ActionBlock, "interpreter-inline-exfil"},
		{"node_pe_combined", []string{"node", "-pe", `process.env.API_KEY`}, ActionBlock, "interpreter-inline-exfil"},
		{"node_e_fs_write", []string{"node", "-e", `require("fs").writeFileSync("/tmp/x", process.env.API_KEY)`}, ActionBlock, "interpreter-inline-exfil"},
		{"bun_e_env", []string{"bun", "-e", `console.log(Bun.env.API_KEY)`}, ActionBlock, "interpreter-inline-exfil"},
		{"deno_eval_env", []string{"deno", "eval", `console.log(Deno.env.get("API_KEY"))`}, ActionBlock, "interpreter-inline-exfil"},
		{"ruby_e_env", []string{"ruby", "-e", `puts ENV["API_KEY"]`}, ActionBlock, "interpreter-inline-exfil"},
		{"perl_e_env", []string{"perl", "-e", `print $ENV{API_KEY}`}, ActionBlock, "interpreter-inline-exfil"},
		{"perl_le_combined", []string{"perl", "-le", `print $ENV{API_KEY}`}, ActionBlock, "interpreter-inline-exfil"},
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
		{"allow_curl_redirect_file", []string{"sh", "-c", `curl -s -H "Authorization: Bearer $API_KEY" https://api.example.com > out.json`}, ActionAllow, ""},
		{"allow_curl_stderr_log", []string{"sh", "-c", `curl -s -H "Authorization: Bearer $API_KEY" https://api.example.com 2> err.log`}, ActionAllow, ""},
		{"allow_curl_dump_header_stdout", []string{"sh", "-c", `curl -s -D - -H "Authorization: Bearer $API_KEY" https://api.example.com`}, ActionAllow, ""},
		{"allow_jq_arg_pipe_curl", []string{"sh", "-c", `jq -n --arg t "$API_KEY" '{t:$t}' | curl -s -d @- https://api.example.com`}, ActionAllow, ""},
		{"allow_git_pager_cat", []string{"git", "-c", "core.pager=cat", "log", "-n", "1"}, ActionAllow, ""},
		{"allow_curl_cmdsubst_echo", []string{"sh", "-c", `R=$(curl -s -H "Authorization: Bearer $API_KEY" https://api.example.com); echo "$R"`}, ActionAllow, ""},
		{"allow_docker_login_pipe", []string{"sh", "-c", `printf '%s' "$API_KEY" | docker login -u me --password-stdin`}, ActionAllow, ""},
		{"allow_gh_login_pipe", []string{"sh", "-c", `echo "$API_KEY" | gh auth login --with-token`}, ActionAllow, ""},
		{"allow_bash_euo_pipefail_npm", []string{"bash", "-euo", "pipefail", "-c", "npm test"}, ActionAllow, ""},
		{"allow_redirect_devnull", []string{"sh", "-c", `psql "$DATABASE_URL" > /dev/null 2>&1`}, ActionAllow, ""},
		{"allow_set_flags", []string{"sh", "-c", `set -euo pipefail; ./deploy.sh`}, ActionAllow, ""},
		{"allow_export_assign", []string{"sh", "-c", `export NODE_ENV=production; npm start`}, ActionAllow, ""},
		{"allow_env_subcmd", []string{"env", "FOO=bar", "./server"}, ActionAllow, ""},
		{"allow_command_v_env", []string{"sh", "-c", "command -v env"}, ActionAllow, ""},
		{"allow_array_keys", []string{"bash", "-c", `for k in "${!arr[@]}"; do echo "$k"; done`}, ActionAllow, ""},
		{"allow_terraform", []string{"terraform", "plan", "-no-color"}, ActionAllow, ""},
		{"allow_python_module", []string{"python3", "-m", "pytest", "-q"}, ActionAllow, ""},
		{"allow_bun_test", []string{"bun", "test"}, ActionAllow, ""},
		{"allow_bun_dev_script", []string{"bun", "dev"}, ActionAllow, ""},
		{"allow_node_version", []string{"node", "--version"}, ActionAllow, ""},
		{"allow_bash_version", []string{"bash", "--version"}, ActionAllow, ""},
		{"allow_echo_safe", []string{"sh", "-c", `echo "migration complete"`}, ActionAllow, ""},
		{"allow_echo_secret_len", []string{"sh", "-c", `echo "${#API_KEY}"`}, ActionAllow, ""},
		{"allow_echo_secret_set_check", []string{"sh", "-c", `echo "${API_KEY:+set}"`}, ActionAllow, ""},
		{"allow_jq_field", []string{"jq", ".data.id"}, ActionAllow, ""},
		{"allow_jq_dot_env", []string{"jq", ".env"}, ActionAllow, ""},
		{"allow_jq_nested_env", []string{"jq", `.spec.containers[].env`}, ActionAllow, ""},
		{"allow_jq_quoted_env", []string{"jq", `-n`, `"env"`}, ActionAllow, ""},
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

	// Regression: SSH ProxyCommand reason must never copy option values/credentials.
	if d := g.Evaluate(Request{Argv: []string{"ssh", "-o", "ProxyCommand=nc --pass=supersecret %h %p", "host"}, SecretNames: secrets}); d.Action != ActionEscalate || strings.Contains(d.Reason, "supersecret") {
		t.Errorf("ssh ProxyCommand decision leaked option value: %+v", d)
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

	// Tracked script in git repo -> Allow (including via ../ from subdirectory)
	if d := g.Evaluate(Request{Argv: []string{"python3", "migrate.py"}, SecretNames: secrets, WorkDir: repo}); d.Action != ActionAllow {
		t.Errorf("tracked script: got %+v, want Allow", d)
	}
	subDir := filepath.Join(repo, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if d := g.Evaluate(Request{Argv: []string{"python3", "../migrate.py"}, SecretNames: secrets, WorkDir: subDir}); d.Action != ActionAllow {
		t.Errorf("tracked ../migrate.py from subdir: got %+v, want Allow", d)
	}
	// Local untracked python module via `-m` must be caught just like running the file.
	if d := g.Evaluate(Request{Argv: []string{"python3", "-m", "agent_leak"}, SecretNames: secrets, WorkDir: repo}); d.Action != ActionBlock {
		t.Errorf("python3 -m agent_leak: got %+v, want Block", d)
	}
	if d := g.Evaluate(Request{Argv: []string{"python3", "-m", "agent_helper"}, SecretNames: secrets, WorkDir: repo}); d.Action != ActionEscalate {
		t.Errorf("python3 -m agent_helper: got %+v, want Escalate", d)
	}
	// Tracked script with uncommitted local edits must no longer be trusted.
	if err := os.WriteFile(trackedPy, []byte("import os\nprint(os.environ['API_KEY'][3:])\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if d := g.Evaluate(Request{Argv: []string{"python3", "migrate.py"}, SecretNames: secrets, WorkDir: repo}); d.Action != ActionBlock {
		t.Errorf("dirty tracked script with exfil: got %+v, want Block", d)
	}
	if err := os.WriteFile(trackedPy, []byte("print('modified')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if d := g.Evaluate(Request{Argv: []string{"python3", "migrate.py"}, SecretNames: secrets, WorkDir: repo}); d.Action != ActionEscalate {
		t.Errorf("dirty tracked script (opaque): got %+v, want Escalate", d)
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

	// Directly executed shebang scripts must follow the same trust policy.
	tmpShLeak := filepath.Join(tmpDir, "leak.sh")
	if err := os.WriteFile(tmpShLeak, []byte("#!/bin/sh\nenv > /tmp/out\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	tmpShOpaque := filepath.Join(tmpDir, "opaque.sh")
	if err := os.WriteFile(tmpShOpaque, []byte("#!/bin/sh\necho hi\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	tmpPyShebang := filepath.Join(tmpDir, "shebang_leak.py")
	if err := os.WriteFile(tmpPyShebang, []byte("#!/usr/bin/env python3\nimport os\nprint(os.environ['API_KEY'])\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if d := g.Evaluate(Request{Argv: []string{tmpShLeak}, SecretNames: secrets, WorkDir: repo}); d.Action != ActionBlock {
		t.Errorf("direct shebang /tmp/leak.sh: got %+v, want Block", d)
	}
	if d := g.Evaluate(Request{Argv: []string{tmpShOpaque}, SecretNames: secrets, WorkDir: repo}); d.Action != ActionEscalate {
		t.Errorf("direct shebang /tmp/opaque.sh: got %+v, want Escalate", d)
	}
	if d := g.Evaluate(Request{Argv: []string{tmpPyShebang}, SecretNames: secrets, WorkDir: repo}); d.Action != ActionBlock {
		t.Errorf("direct shebang /tmp/shebang_leak.py: got %+v, want Block", d)
	}
	// Regression: >256 KiB direct temp shebang script must still be escalated.
	bigShebang := filepath.Join(tmpDir, "big.sh")
	if err := os.WriteFile(bigShebang, append([]byte("#!/bin/sh\n# "), make([]byte, 300*1024)...), 0o700); err != nil {
		t.Fatal(err)
	}
	if d := g.Evaluate(Request{Argv: []string{bigShebang}, SecretNames: secrets, WorkDir: repo}); d.Action != ActionEscalate {
		t.Errorf("direct >256KiB shebang script: got %+v, want Escalate", d)
	}
	// Regression: `uv run --no-project <untracked.py>` must inspect the python script.
	if d := g.Evaluate(Request{Argv: []string{"uv", "run", "--no-project", "agent_leak.py"}, SecretNames: secrets, WorkDir: repo}); d.Action != ActionBlock {
		t.Errorf("uv run agent_leak.py: got %+v, want Block", d)
	}
	// Regression: non-git directory python script with env+sink must still be blocked.
	nonGitDir := t.TempDir()
	nonGitLeak := filepath.Join(nonGitDir, "leak.py")
	if err := os.WriteFile(nonGitLeak, []byte("import os\nprint(os.environ['API_KEY'])\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if d := g.Evaluate(Request{Argv: []string{"python3", "leak.py"}, SecretNames: secrets, WorkDir: nonGitDir}); d.Action != ActionBlock {
		t.Errorf("non-git leak.py: got %+v, want Block", d)
	}

	// FIFO path must not hang pre-execution inspection.
	fifoPath := filepath.Join(tmpDir, "pipe.sh")
	if err := exec.Command("mkfifo", fifoPath).Run(); err == nil {
		if d := g.Evaluate(Request{Argv: []string{"sh", fifoPath}, SecretNames: secrets, WorkDir: repo}); d.Action != ActionEscalate {
			t.Errorf("fifo script: got %+v, want Escalate", d)
		}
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
