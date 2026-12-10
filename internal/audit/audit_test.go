package audit

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	for _, tc := range []struct{ in, want []string }{
		{[]string{"psql", "postgres://app:s3cr%40t@db:5432/app"}, []string{"psql", "postgres://app:***@db:5432/app"}},
		{[]string{"tool", "--url=https://u:p@h/x"}, []string{"tool", "--url=https://u:***@h/x"}},
		{[]string{"mysql", "--password=hunter2", "--user=root"}, []string{"mysql", "--password=***", "--user=root"}},
		{[]string{"cli", "--token", "abc123", "--verbose"}, []string{"cli", "--token", "***", "--verbose"}},
		{[]string{"cli", "--api-key", "k", "--client-secret=x"}, []string{"cli", "--api-key", "***", "--client-secret=***"}},
		{[]string{"env", "DB_PASSWORD=x", "GITHUB_TOKEN=y", "HOME=/h", "./app"}, []string{"env", "DB_PASSWORD=***", "GITHUB_TOKEN=***", "HOME=/h", "./app"}},
		{[]string{"terraform", "plan", "-var", "db_password=x", "-var=api_key=y", "-var=region=eu"}, []string{"terraform", "plan", "-var", "db_password=***", "-var=api_key=***", "-var=region=eu"}},
		{[]string{"curl", "-u", "admin:pw", "-H", "Authorization: Bearer abc.def.ghi", "https://x"}, []string{"curl", "-u", "admin:***", "-H", "Authorization: ***", "https://x"}},
		{[]string{"sh", "-c", "curl -H 'X: Bearer abcdefgh12345' x"}, []string{"sh", "-c", "curl -H 'X: Bearer ***' x"}},
		// Words that merely contain a sensitive fragment are kept.
		{[]string{"rsync", "--passive", "--bypass=1", "--author=me", "./deploy.sh"}, []string{"rsync", "--passive", "--bypass=1", "--author=me", "./deploy.sh"}},
		{[]string{"git", "push", "git@github.com:o/r.git"}, []string{"git", "push", "git@github.com:o/r.git"}},
	} {
		got := Redact(tc.in)
		if strings.Join(got, "\x00") != strings.Join(tc.want, "\x00") {
			t.Errorf("Redact(%q)\n got %q\nwant %q", tc.in, got, tc.want)
		}
	}
}

func TestRedactCapsAndCleans(t *testing.T) {
	got := Redact([]string{"echo", "a\x1b[2Jb\nc"})
	if got[1] != "a?[2Jb?c" {
		t.Fatalf("control characters kept: %q", got[1])
	}
	long := make([]string, 100)
	for i := range long {
		long[i] = strings.Repeat("x", 100)
	}
	got = Redact(long)
	total := 0
	for _, a := range got {
		total += len(a)
	}
	if total > maxArgv+len("…") || got[len(got)-1] != "…" {
		t.Fatalf("not capped: %d bytes, last %q", total, got[len(got)-1])
	}
}

func TestClean(t *testing.T) {
	if got := Clean("ok\u202eevil\u2028x\x00"); got != "ok?evil?x?" {
		t.Fatalf("%q", got)
	}
	if got := Clean(strings.Repeat("é", maxField)); len(got) > maxField+len("…") || !strings.HasSuffix(got, "…") {
		t.Fatalf("not capped on a rune boundary: %d", len(got))
	}
}

func TestOutput(t *testing.T) {
	if Output(&strings.Builder{}) != "" {
		t.Fatal("non-file output described")
	}
	if runtime.GOOS != "darwin" {
		t.Skip("F_GETPATH is darwin-only")
	}
	path := filepath.Join(t.TempDir(), ".env")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	real, _ := filepath.EvalSymlinks(path)
	if got := Output(f); got != "file "+real {
		t.Fatalf("got %q, want file %s", got, real)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if got := Output(w); got != "pipe" {
		t.Fatalf("pipe: %q", got)
	}
}

func TestProcess(t *testing.T) {
	a := Process("9.9.9")
	if a.PID != os.Getpid() || a.PPID != os.Getppid() || a.Version != "9.9.9" || a.UID == "" || a.Cwd == "" || a.Executable == "" {
		t.Fatalf("%+v", a)
	}
	if runtime.GOOS != "darwin" {
		return
	}
	if len(a.Parents) == 0 || a.Parents[0].PID != os.Getppid() || a.Parents[0].Path == "" {
		t.Fatalf("parents %+v", a.Parents)
	}
	for _, p := range a.Parents {
		if p.PID <= 1 {
			t.Fatalf("walked into launchd: %+v", a.Parents)
		}
	}
}
