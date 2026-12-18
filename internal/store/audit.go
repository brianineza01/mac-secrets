package store

import (
	"database/sql"
	"encoding/json"
)

// Process is one process in an invocation's ancestry.
type Process struct {
	PID  int    `json:"pid"`
	Path string `json:"path"`
}

// Audit is the context recorded with events: who acted, through which
// channel and command, from where, and where plaintext went. It never holds
// secret values. internal/audit fills it in.
type Audit struct {
	Channel    string    `json:"channel"` // "cli" or "web"
	User       string    `json:"user"`    // macOS account name
	UID        string    `json:"uid"`
	Host       string    `json:"host"`
	Command    string    `json:"command"`             // mac-secrets subcommand, e.g. "run"
	Flags      string    `json:"flags,omitempty"`     // e.g. "--env=dev --format=json"
	ExecPath   string    `json:"exec_path,omitempty"` // program run receives the secrets
	ExecArgv   []string  `json:"exec_argv,omitempty"` // its command line, redacted
	Input      string    `json:"input,omitempty"`     // import source
	Output     string    `json:"output,omitempty"`    // where plaintext went
	Cwd        string    `json:"cwd,omitempty"`
	PID        int       `json:"pid,omitempty"`
	PPID       int       `json:"ppid,omitempty"`
	Parents    []Process `json:"parents,omitempty"` // nearest first, starting at PPID
	TTY        string    `json:"tty,omitempty"`
	SSHClient  string    `json:"ssh_client,omitempty"` // "ip port" when run over SSH
	Executable string    `json:"executable,omitempty"` // the mac-secrets binary
	Version    string    `json:"version,omitempty"`
	Endpoint   string    `json:"endpoint,omitempty"`    // web: "POST /api/reveal"
	UserAgent  string    `json:"user_agent,omitempty"`  // web: the browser
	WebSession string    `json:"web_session,omitempty"` // web: random id per UI login
}

// Invocation is a stored Audit: one CLI process, or one web request, that
// wrote at least one event.
type Invocation struct {
	ID int64 `json:"id"`
	Audit
}

// SetAudit sets the context recorded with events from now on; nil stops
// recording it. The invocation row is written with the first event that
// follows, inside that event's transaction, so commands that change nothing
// leave nothing behind. Changing the context starts a new invocation.
func (s *Store) SetAudit(a *Audit) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	s.audit, s.auditID, s.auditPending = nil, 0, 0
	if a != nil {
		c := *a
		s.audit = &c
	}
}

// SetEventAuth sets how the owner check was satisfied for the events that
// follow ("prompt", or "" to clear). Reveals set their own value.
func (s *Store) SetEventAuth(auth string) {
	s.auditMu.Lock()
	s.eventAuth = auth
	s.auditMu.Unlock()
}

func jsonText[T any](v []T) string {
	if len(v) == 0 {
		return ""
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// invocationID returns the current invocation's row, inserting it through x
// the first time. A row inserted in a transaction is only kept as current
// once that transaction commits (see tx).
func (s *Store) invocationID(x execer) (any, error) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	if s.audit == nil {
		return nil, nil
	}
	if s.auditID != 0 {
		return s.auditID, nil
	}
	if s.auditPending != 0 {
		return s.auditPending, nil
	}
	a := s.audit
	res, err := x.Exec(`INSERT INTO invocations (at, channel, os_user, uid, host, command, flags, exec_path, exec_argv,
		input, output, cwd, pid, ppid, parents, tty, ssh_client, executable, version, endpoint, user_agent, web_session)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		s.now(), a.Channel, a.User, a.UID, a.Host, a.Command, a.Flags, a.ExecPath, jsonText(a.ExecArgv),
		a.Input, a.Output, a.Cwd, a.PID, a.PPID, jsonText(a.Parents), a.TTY, a.SSHClient, a.Executable, a.Version,
		a.Endpoint, a.UserAgent, a.WebSession)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	s.auditPending = id
	return id, nil
}

// settle runs when a transaction ends: a committed invocation becomes
// current, a rolled-back one is forgotten.
func (s *Store) settle(committed bool) {
	s.auditMu.Lock()
	if committed && s.auditPending != 0 {
		s.auditID = s.auditPending
	}
	s.auditPending = 0
	s.auditMu.Unlock()
}

func (s *Store) currentEventAuth() string {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	return s.eventAuth
}

// scanInvocation reads the LEFT JOINed invocation columns of an event row.
type invocationCols struct {
	id                                                                    sql.NullInt64
	channel, user, uid, host, command, flags, execPath, execArgv, input   sql.NullString
	output, cwd, parents, tty, ssh, executable, version, endpoint, ua, ws sql.NullString
	pid, ppid                                                             sql.NullInt64
}

const invocationSelect = `i.id, i.channel, i.os_user, i.uid, i.host, i.command, i.flags, i.exec_path, i.exec_argv,
	i.input, i.output, i.cwd, i.pid, i.ppid, i.parents, i.tty, i.ssh_client, i.executable, i.version, i.endpoint, i.user_agent, i.web_session`

func (c *invocationCols) dest() []any {
	return []any{&c.id, &c.channel, &c.user, &c.uid, &c.host, &c.command, &c.flags, &c.execPath, &c.execArgv,
		&c.input, &c.output, &c.cwd, &c.pid, &c.ppid, &c.parents, &c.tty, &c.ssh, &c.executable, &c.version, &c.endpoint, &c.ua, &c.ws}
}

func (c *invocationCols) invocation() *Invocation {
	if !c.id.Valid {
		return nil
	}
	inv := &Invocation{ID: c.id.Int64, Audit: Audit{
		Channel: c.channel.String, User: c.user.String, UID: c.uid.String, Host: c.host.String,
		Command: c.command.String, Flags: c.flags.String, ExecPath: c.execPath.String, Input: c.input.String,
		Output: c.output.String, Cwd: c.cwd.String, PID: int(c.pid.Int64), PPID: int(c.ppid.Int64),
		TTY: c.tty.String, SSHClient: c.ssh.String, Executable: c.executable.String, Version: c.version.String,
		Endpoint: c.endpoint.String, UserAgent: c.ua.String, WebSession: c.ws.String,
	}}
	if c.execArgv.String != "" {
		json.Unmarshal([]byte(c.execArgv.String), &inv.ExecArgv)
	}
	if c.parents.String != "" {
		json.Unmarshal([]byte(c.parents.String), &inv.Parents)
	}
	return inv
}
