// Package audit gathers the context recorded with activity events: who ran
// mac-secrets, from where, through which process, and where plaintext went.
// It never sees secret values. Free text is cleaned of control characters and
// capped, and command lines are redacted of credentials that look typed in.
package audit

import (
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/brianineza/mac-secrets/internal/store"
)

// Limits on what is stored per invocation.
const (
	maxField   = 1024 // any single text field
	maxArgv    = 2048 // all of a command line together
	maxParents = 8    // ancestor processes
)

// Process describes the current process. Channel, Command and the other
// per-action fields are left for the caller to fill in.
func Process(version string) store.Audit {
	a := store.Audit{PID: os.Getpid(), PPID: os.Getppid(), Version: Clean(version)}
	if u, err := user.Current(); err == nil {
		a.User, a.UID = Clean(u.Username), u.Uid
	} else {
		a.UID = strconv.Itoa(os.Getuid())
	}
	if h, err := os.Hostname(); err == nil {
		a.Host = Clean(h)
	}
	if wd, err := os.Getwd(); err == nil {
		a.Cwd = Clean(wd)
	}
	if exe, err := os.Executable(); err == nil {
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			exe = real
		}
		a.Executable = Clean(exe)
	}
	a.Parents = Parents(a.PPID)
	if p := fdPath(0); strings.HasPrefix(p, "/dev/tty") {
		a.TTY = Clean(p)
	}
	if ssh := os.Getenv("SSH_CONNECTION"); ssh != "" {
		// "client_ip client_port server_ip server_port": keep the client side.
		f := strings.Fields(ssh)
		a.SSHClient = Clean(strings.Join(f[:min(2, len(f))], " "))
	}
	return a
}

// Parents walks up from pid (inclusive) until launchd, nearest first.
func Parents(pid int) []store.Process {
	var out []store.Process
	seen := map[int]bool{}
	for pid > 1 && len(out) < maxParents && !seen[pid] {
		seen[pid] = true
		path, ppid, ok := procInfo(pid)
		if !ok {
			break
		}
		out = append(out, store.Process{PID: pid, Path: Clean(path)})
		pid = ppid
	}
	return out
}

// Output describes where a write to f lands: "terminal /dev/ttys003",
// "file /path/.env", "pipe", or "" when f isn't a file this can inspect.
func Output(f any) string {
	file, ok := f.(*os.File)
	if !ok {
		return ""
	}
	st, err := file.Stat()
	if err != nil {
		return ""
	}
	path := Clean(fdPath(int(file.Fd())))
	switch m := st.Mode(); {
	case m&os.ModeNamedPipe != 0:
		return "pipe"
	case m&os.ModeSocket != 0:
		return "socket"
	case m&os.ModeCharDevice != 0 && strings.HasPrefix(path, "/dev/tty"):
		return "terminal " + path
	case path != "":
		if m.IsRegular() {
			return "file " + path
		}
		return path
	}
	return ""
}

// Clean replaces control and invalid characters, so a stored value can't
// move the cursor or rewrite a terminal when history prints it, and caps it.
func Clean(s string) string { return clean(s, maxField) }

func clean(s string, limit int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "?")
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Bidi_Control, r) {
			return '?'
		}
		return r
	}, s)
	if len(s) > limit {
		cut := limit
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "…"
	}
	return s
}

const redacted = "***"

var (
	// scheme://user:password@ → scheme://user:***@
	urlUserinfo = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://[^\s/@:]*):[^\s@]*@`)
	// "Authorization: Bearer x", "X-Api-Key: x", "Cookie: x"
	secretHeader = regexp.MustCompile(`(?i)^(\s*(?:proxy-)?(?:authorization|x-api-key|api-key|x-auth-token|cookie)\s*:\s*).+$`)
	bearer       = regexp.MustCompile(`(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}`)
	// Matched against a normalized name: lowercase, leading dashes removed,
	// "-" and "." turned into "_".
	secretName = regexp.MustCompile(`(^|_)(password|passwd|passphrase|pass|pwd|secret|secrets|token|apikey|api_key|access_key|private_key|client_secret|credential|credentials|auth_token|authorization|session_key)($|_)`)
)

func normalizeName(name string) string {
	name = strings.ToLower(strings.TrimLeft(name, "-"))
	return strings.NewReplacer("-", "_", ".", "_").Replace(name)
}

// sensitiveName reports whether a flag, variable or key name suggests its
// value is a credential (--password, DB_PASSWORD, api-key, github.token).
func sensitiveName(name string) bool {
	return name != "" && secretName.MatchString(normalizeName(name))
}

func redactArg(arg string) string {
	if m := secretHeader.FindStringSubmatchIndex(arg); m != nil {
		return arg[:m[3]] + redacted
	}
	arg = urlUserinfo.ReplaceAllString(arg, "${1}:"+redacted+"@")
	arg = bearer.ReplaceAllString(arg, "${1} "+redacted)
	// NAME=value, --name=value and nested forms such as -var=db_password=x.
	if i := strings.IndexByte(arg, '='); i > 0 {
		name, value := arg[:i], arg[i+1:]
		if sensitiveName(name) {
			return name + "=" + redacted
		}
		return name + "=" + redactArg(value)
	}
	return arg
}

// Redact cleans and redacts a command line so typed-in credentials aren't
// stored: URL passwords, sensitive --flag=value and NAME=value pairs, the
// value after a sensitive flag (--password x), curl -u user:password, and
// credential headers. The whole line is capped at 2 KB.
func Redact(argv []string) []string {
	out := make([]string, 0, len(argv))
	total := 0
	for i := 0; i < len(argv); i++ {
		arg := redactArg(argv[i])
		if i > 0 {
			prev := argv[i-1]
			switch {
			case strings.HasPrefix(prev, "-") && !strings.Contains(prev, "=") && sensitiveName(prev):
				arg = redacted
			case prev == "-u" || prev == "--user" || prev == "--proxy-user":
				if user, _, ok := strings.Cut(argv[i], ":"); ok {
					arg = user + ":" + redacted
				}
			}
		}
		arg = clean(arg, maxField)
		if total+len(arg) > maxArgv {
			out = append(out, "…")
			break
		}
		total += len(arg)
		out = append(out, arg)
	}
	return out
}
