package oneshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Tunnel publishes a loopback server.
type Tunnel interface {
	// Open publishes origin (http://127.0.0.1:<port>) and returns once
	// origin+probe answers through the public URL. allowHost is called with
	// the public host before probing, so the server accepts its Host header.
	Open(ctx context.Context, origin, probe string, allowHost func(string)) (Endpoint, error)
	// TrustsForwardedIP reports whether CF-Connecting-IP is set by the tunnel.
	TrustsForwardedIP() bool
}

// Endpoint is an open tunnel.
type Endpoint interface {
	URL() string           // public base URL, no trailing slash
	Done() <-chan struct{} // closed if the tunnel stops on its own
	Err() error            // why it stopped, after Done
	Close() error          // stop the tunnel
}

// Local publishes nothing: the link is the loopback URL. For tests and for
// sharing with someone on the same machine.
type Local struct{}

func (Local) TrustsForwardedIP() bool { return false }

func (Local) Open(_ context.Context, origin, _ string, _ func(string)) (Endpoint, error) {
	return localEndpoint{url: origin, done: make(chan struct{})}, nil
}

type localEndpoint struct {
	url  string
	done chan struct{}
}

func (e localEndpoint) URL() string           { return e.url }
func (e localEndpoint) Done() <-chan struct{} { return e.done }
func (e localEndpoint) Err() error            { return nil }
func (e localEndpoint) Close() error          { return nil }

// Cloudflared runs a Cloudflare quick tunnel (a random *.trycloudflare.com
// hostname, no account) for each share.
type Cloudflared struct {
	Path string // cloudflared binary; looked up on PATH when empty
	// Resolvers are DNS servers ("1.1.1.1:53") used to check that the new
	// hostname resolves. Asking them directly keeps the Mac's own resolver
	// from caching a "no such host" answer before the name exists.
	Resolvers []string
	// Timeout bounds Open; 90s when zero.
	Timeout time.Duration
	// Log, if set, receives cloudflared's own output.
	Log func(line string)

	// reach replaces waitReachable in tests, which can't resolve the host.
	reach func(ctx context.Context, origin, probe string) error
	// args are extra arguments before "tunnel", for the fake in tests.
	args []string
}

func (Cloudflared) TrustsForwardedIP() bool { return true }

// ErrRateLimited means Cloudflare refused another quick tunnel for now.
var ErrRateLimited = errors.New("Cloudflare is rate-limiting new quick tunnels from this network (HTTP 429); wait a few minutes and try again")

// ErrNoCloudflared means the binary isn't installed.
var ErrNoCloudflared = errors.New("cloudflared is not installed: run \"brew install cloudflared\", or pass --tunnel none to share on this machine only")

func (c Cloudflared) Open(ctx context.Context, origin, probe string, allowHost func(string)) (Endpoint, error) {
	bin := c.Path
	if bin == "" {
		var err error
		if bin, err = exec.LookPath("cloudflared"); err != nil {
			return nil, ErrNoCloudflared
		}
	}
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 90 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	reapTunnels()
	metrics, err := freeLoopbackAddr()
	if err != nil {
		return nil, err
	}
	args := append(append([]string(nil), c.args...), "tunnel", "--no-autoupdate", "--loglevel", "info", "--metrics", metrics, "--url", origin)
	cmd := exec.Command(bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Env = cloudflaredEnv()
	out := &tailBuffer{max: 8 << 10, log: c.Log}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start cloudflared: %w", err)
	}
	e := &cloudflaredEndpoint{cmd: cmd, done: make(chan struct{}), out: out}
	go func() {
		err := cmd.Wait()
		e.mu.Lock()
		if !e.closing {
			e.err = fmt.Errorf("cloudflared exited (%v): %s", err, out.problem())
		}
		e.mu.Unlock()
		forgetTunnel(cmd.Process.Pid)
		close(e.done)
	}()
	recordTunnel(cmd.Process.Pid)

	fail := func(err error) (Endpoint, error) {
		e.Close()
		return nil, err
	}
	host, err := c.waitReady(ctx, e, metrics)
	if err != nil {
		return fail(err)
	}
	e.url = "https://" + host
	allowHost(host)
	reach := func() error { return c.waitReachable(ctx, e, host, probe) }
	if c.reach != nil {
		reach = func() error { return c.reach(ctx, origin, probe) }
	}
	if err := reach(); err != nil {
		return fail(err)
	}
	return e, nil
}

// waitReady polls cloudflared's metrics server until the tunnel has a
// hostname and a registered connection.
func (c Cloudflared) waitReady(ctx context.Context, e *cloudflaredEndpoint, metrics string) (string, error) {
	client := &http.Client{Timeout: 2 * time.Second}
	get := func(p string, dst any) int {
		resp, err := client.Get("http://" + metrics + p)
		if err != nil {
			return 0
		}
		defer resp.Body.Close()
		if dst != nil {
			json.NewDecoder(resp.Body).Decode(dst)
		}
		return resp.StatusCode
	}
	host := ""
	for {
		if host == "" {
			var q struct {
				Hostname string `json:"hostname"`
			}
			if get("/quicktunnel", &q) == 200 && validTunnelHost(q.Hostname) {
				host = q.Hostname
			}
		}
		if host != "" && get("/ready", nil) == 200 {
			return host, nil
		}
		select {
		case <-e.done:
			if p := e.out.problem(); strings.Contains(p, "status 429") {
				return "", ErrRateLimited
			} else {
				return "", fmt.Errorf("cloudflared stopped before the tunnel was ready: %s", p)
			}
		case <-ctx.Done():
			return "", fmt.Errorf("the tunnel did not come up in time: %s", e.out.problem())
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func validTunnelHost(h string) bool {
	label, ok := strings.CutSuffix(h, ".trycloudflare.com")
	if !ok || label == "" || len(label) > 63 {
		return false
	}
	for _, r := range label {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// waitReachable waits until public DNS has the hostname and the probe path
// answers through the tunnel, so the recipient's first click works and their
// resolver doesn't cache a "no such host".
func (c Cloudflared) waitReachable(ctx context.Context, e *cloudflaredEndpoint, host, probe string) error {
	resolvers := c.Resolvers
	if len(resolvers) == 0 {
		resolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	r := directResolver(resolvers)
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				h, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				ips, err := r.LookupHost(ctx, h)
				if err != nil {
					return nil, err
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0], port))
			},
			TLSHandshakeTimeout: 5 * time.Second,
			DisableKeepAlives:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	last := errors.New("not tried")
	for {
		if _, err := r.LookupHost(ctx, host); err != nil {
			last = fmt.Errorf("DNS: %w", err)
		} else if resp, err := client.Get("https://" + host + probe); err != nil {
			last = err
		} else {
			resp.Body.Close()
			if resp.StatusCode == http.StatusNoContent {
				return nil
			}
			last = fmt.Errorf("probe returned %s", resp.Status)
		}
		if c.Log != nil {
			c.Log("mac-secrets: link not reachable yet: " + last.Error())
		}
		select {
		case <-e.done:
			return fmt.Errorf("cloudflared stopped before the link worked: %s", e.out.problem())
		case <-ctx.Done():
			return fmt.Errorf("the link %s did not become reachable in time (%v)", "https://"+host, last)
		case <-time.After(time.Second):
		}
	}
}

// directResolver asks the given DNS servers in turn, bypassing the system's
// caching resolver.
func directResolver(servers []string) *net.Resolver {
	var next int
	var mu sync.Mutex
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			mu.Lock()
			server := servers[next%len(servers)]
			next++
			mu.Unlock()
			d := net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, network, server)
		},
	}
}

func freeLoopbackAddr() (string, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer l.Close()
	return l.Addr().String(), nil
}

// cloudflaredEnv drops TUNNEL_* variables that would change what the quick
// tunnel does (a token or named tunnel, a different origin).
func cloudflaredEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "TUNNEL_") {
			continue
		}
		env = append(env, kv)
	}
	return env
}

type cloudflaredEndpoint struct {
	cmd  *exec.Cmd
	url  string
	done chan struct{}
	out  *tailBuffer

	mu      sync.Mutex
	closing bool
	err     error
}

func (e *cloudflaredEndpoint) URL() string           { return e.url }
func (e *cloudflaredEndpoint) Done() <-chan struct{} { return e.done }
func (e *cloudflaredEndpoint) Err() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.err
}

// Close stops cloudflared's process group: SIGTERM, then SIGKILL after 3s.
func (e *cloudflaredEndpoint) Close() error {
	e.mu.Lock()
	already := e.closing
	e.closing = true
	e.mu.Unlock()
	if !already {
		syscall.Kill(-e.cmd.Process.Pid, syscall.SIGTERM)
	}
	select {
	case <-e.done:
	case <-time.After(3 * time.Second):
		syscall.Kill(-e.cmd.Process.Pid, syscall.SIGKILL)
		<-e.done
	}
	return nil
}

// tailBuffer keeps the end of cloudflared's output for error messages.
type tailBuffer struct {
	mu   sync.Mutex
	buf  []byte
	max  int
	log  func(string)
	line []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = t.buf[len(t.buf)-t.max:]
	}
	if t.log != nil {
		t.line = append(t.line, p...)
		for {
			i := bytes.IndexByte(t.line, '\n')
			if i < 0 {
				break
			}
			t.log(string(t.line[:i]))
			t.line = t.line[i+1:]
		}
	}
	return len(p), nil
}

// problem returns cloudflared's most recent error lines (ERR/failed/error),
// without its log prefix, or its last line when none look like errors.
func (t *tailBuffer) problem() string {
	t.mu.Lock()
	lines := strings.Split(strings.TrimSpace(string(t.buf)), "\n")
	t.mu.Unlock()
	var picked []string
	for _, l := range lines {
		low := strings.ToLower(l)
		if strings.Contains(l, " ERR ") || strings.Contains(low, "failed") || strings.Contains(low, "error") {
			picked = append(picked, cleanLogLine(l))
		}
	}
	if len(picked) == 0 && len(lines) > 0 {
		picked = []string{cleanLogLine(lines[len(lines)-1])}
	}
	if len(picked) > 2 {
		picked = picked[len(picked)-2:]
	}
	return strings.Join(picked, " | ")
}

// cleanLogLine drops cloudflared's "2026-01-02T03:04:05Z ERR " prefix.
func cleanLogLine(l string) string {
	f := strings.SplitN(strings.TrimSpace(l), " ", 3)
	if len(f) == 3 && strings.HasSuffix(f[0], "Z") && len(f[1]) == 3 {
		return f[2]
	}
	return strings.TrimSpace(l)
}

func (t *tailBuffer) lastLines(n int) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	lines := strings.Split(strings.TrimSpace(string(t.buf)), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}

// ---- leftover tunnels ----
//
// If mac-secrets dies without closing a tunnel, cloudflared keeps a public
// hostname pointed at a dead port. Each tunnel is recorded as
// <tmp>/mac-secrets-tunnels/<cloudflared pid> holding the owner's pid, and the
// next share stops any whose owner is gone.

func tunnelDir() string { return filepath.Join(os.TempDir(), "mac-secrets-tunnels") }

func recordTunnel(pid int) {
	dir := tunnelDir()
	if os.MkdirAll(dir, 0o700) != nil {
		return
	}
	os.WriteFile(filepath.Join(dir, strconv.Itoa(pid)), []byte(strconv.Itoa(os.Getpid())), 0o600)
}

func forgetTunnel(pid int) { os.Remove(filepath.Join(tunnelDir(), strconv.Itoa(pid))) }

func reapTunnels() {
	entries, err := os.ReadDir(tunnelDir())
	if err != nil {
		return
	}
	for _, ent := range entries {
		pid, err := strconv.Atoi(ent.Name())
		if err != nil {
			continue
		}
		raw, _ := os.ReadFile(filepath.Join(tunnelDir(), ent.Name()))
		owner, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
		if owner > 0 && alive(owner) {
			continue
		}
		if alive(pid) && isCloudflared(pid) {
			syscall.Kill(-pid, syscall.SIGTERM)
		}
		forgetTunnel(pid)
	}
}

func alive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func isCloudflared(pid int) bool {
	out, err := exec.Command("ps", "-o", "comm=", "-p", strconv.Itoa(pid)).Output()
	return err == nil && strings.HasSuffix(strings.TrimSpace(string(out)), "cloudflared")
}

// parseLink splits a share link into its base URL, id and fragment.
// ErrBadLink matches errors for text that isn't a complete share link.
var ErrBadLink = errors.New("not a share link")

type badLinkError string

func (e badLinkError) Error() string        { return string(e) }
func (e badLinkError) Is(target error) bool { return target == ErrBadLink }

func parseLink(link string) (base, id, fragment string, err error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", "", "", badLinkError("not a share link")
	}
	id = strings.Trim(u.Path, "/")
	if id == "" || strings.Contains(id, "/") {
		return "", "", "", badLinkError("not a share link: expected https://<host>/<id>#<key>")
	}
	if u.Fragment == "" {
		return "", "", "", badLinkError("the link is incomplete: the part after # is missing (some apps cut it off; copy the whole link)")
	}
	return u.Scheme + "://" + u.Host, id, u.Fragment, nil
}
