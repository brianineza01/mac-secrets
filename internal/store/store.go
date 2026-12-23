// Package store persists projects, environments, encrypted secrets and the
// audit log in SQLite. It never sees plaintext secret values.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"modernc.org/sqlite"
)

var (
	ErrNotFound = errors.New("not found")
	ErrExists   = errors.New("already exists")
)

// Event actions.
const (
	ActionProjectCreate = "project.create"
	ActionProjectRemove = "project.remove"
	ActionEnvCreate     = "env.create"
	ActionEnvRemove     = "env.remove"
	ActionEnvPolicy     = "env.policy"
	ActionEnvUnlock     = "env.unlock"
	ActionEnvLock       = "env.lock"
	ActionSecretAdd     = "secret.add"
	ActionSecretUpdate  = "secret.update"
	ActionSecretRemove  = "secret.remove"
	ActionSecretReveal  = "secret.reveal"
	ActionSecretRename  = "secret.rename"
	ActionShareCreate   = "share.create"
	ActionShareClaim    = "share.claim"
	ActionShareClose    = "share.close"
	ActionAuthDenied    = "auth.denied"
	ActionAWSSSOLogin   = "aws_sso.login"
	ActionAWSSSOBind    = "aws_sso.bind"
	ActionAWSSSOUnbind  = "aws_sso.unbind"
	ActionAWSSSOAccess  = "aws_sso.access"
	ActionGuardBlock    = "guard.block"
	ActionGuardOverride = "guard.override"
)

// NormalizeAction expands a short action name from a filter: "unlock",
// "lock" and "policy" are env actions, "denied" is auth.denied, and any other
// name without a dot is a secret action ("reveal" -> "secret.reveal").
func NormalizeAction(a string) string {
	switch {
	case strings.Contains(a, "."):
		return a
	case a == "unlock" || a == "lock" || a == "policy":
		return "env." + a
	case a == "denied":
		return ActionAuthDenied
	}
	return "secret." + a
}

// Meta keys.
const (
	MetaKeyID          = "key_id"
	MetaKeyCheck       = "key_check"
	MetaCurrentProject = "current_project"
	MetaCurrentEnv     = "current_env"
	metaBootstrapped   = "bootstrapped"
)

// DefaultName is the project and environment created in a fresh database.
const DefaultName = "default"

var nameRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// ValidName reports whether s is usable as a project, environment or secret
// name: letters, digits, dots, dashes and underscores (same rule as ks).
func ValidName(s string) bool { return len(s) <= 256 && nameRE.MatchString(s) }

const timeLayout = "2006-01-02T15:04:05.000000Z07:00"

func formatTime(t time.Time) string { return t.UTC().Format(timeLayout) }

func parseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

type Project struct {
	ID        int64
	Name      string
	CreatedAt time.Time
	EnvCount  int // filled by ListProjects
}

type Env struct {
	ID               int64
	ProjectID        int64
	Project          string
	Name             string
	CreatedAt        time.Time
	SecretCount      int // active secrets; filled by ListEnvs
	UnlockTTLSeconds int
}

// Path renders the environment as "project/env".
func (e Env) Path() string { return e.Project + "/" + e.Name }

type Secret struct {
	ID         int64
	EnvID      int64
	Name       string
	Ciphertext []byte
	Hint       string
	CreatedAt  time.Time
	UpdatedAt  time.Time
	DeletedAt  *time.Time
}

type Event struct {
	ID         int64       `json:"id"`
	At         time.Time   `json:"at"`
	Action     string      `json:"action"`
	Project    string      `json:"project"`
	Env        string      `json:"env"`
	Secret     string      `json:"secret"`
	Detail     string      `json:"detail"`
	Auth       string      `json:"auth"`             // prompt, unlock, denied or ""
	Invocation *Invocation `json:"invocation"`       // nil for events recorded before migration 3
	Device     string      `json:"device,omitempty"` // the other Mac it came from, when synced
}

type Store struct {
	db   *sql.DB
	path string
	Now  func() time.Time

	auditMu      sync.Mutex
	audit        *Audit
	auditID      int64 // committed invocations row for audit
	auditPending int64 // inserted by the open transaction
	eventAuth    string
}

// Open opens (creating if needed) the database at path, applies migrations
// and creates the default project on first use.
func Open(path string) (*Store, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// Create the file up front so it is never world-readable, and tighten an
	// existing one: SQLite gives the -wal/-shm sidecars the database's mode.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Chmod(p, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("restrict permissions of %s: %w", p, err)
		}
	}

	// Switching to WAL takes a lock. busy_timeout has to be in effect before
	// that, or a second process creating this file fails immediately with
	// SQLITE_BUSY. The driver applies _busy_timeout before any _pragma, and
	// also sorts a busy_timeout pragma ahead of the rest; journal_mode stays
	// after it here so the order is obvious.
	var last error
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 100 * time.Millisecond) // 100+200+300+400ms
		}
		s, err := openDB(path)
		if err == nil {
			return s, nil
		}
		last = err
		if !isSQLiteBusy(err) {
			return nil, err
		}
	}
	return nil, last
}

func openDB(path string) (*Store, error) {
	q := url.Values{}
	q.Set("_busy_timeout", "5000")
	// Every transaction here writes; take the write lock at BEGIN so
	// check-then-write sequences are serialized across processes.
	q.Set("_txlock", "immediate")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "journal_mode(WAL)")
	// Overwrite freed pages so wiped ciphertext doesn't linger in the file.
	q.Add("_pragma", "secure_delete(1)")
	// Escape the path so '?', '#' and '%' in file names can't be read as
	// URI syntax (which would open a different file and drop the pragmas).
	dsn := (&url.URL{Scheme: "file", Path: path, RawQuery: q.Encode()}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, path: path, Now: time.Now}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	if err := s.bootstrap(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// isSQLiteBusy reports driver SQLITE_BUSY (extended codes included), the
// error Open retries while two processes create one database.
func isSQLiteBusy(err error) bool {
	var se *sqlite.Error
	if errors.As(err, &se) && se.Code()&0xff == 5 {
		return true
	}
	return strings.Contains(err.Error(), "database is locked")
}

func (s *Store) Close() error { return s.db.Close() }

// Path returns the absolute path of the SQLite database file.
func (s *Store) Path() string { return s.path }

func (s *Store) now() string { return formatTime(s.Now()) }

func (s *Store) tx(fn func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		s.settle(false)
		return err
	}
	err = tx.Commit()
	s.settle(err == nil)
	return err
}

// bootstrap creates default/default once, so a fresh install works like ks
// without any setup. It is not re-created if the user later deletes it.
func (s *Store) bootstrap() error {
	if _, ok, err := s.GetMeta(metaBootstrapped); err != nil || ok {
		return err
	}
	if _, err := s.CreateProject(DefaultName, nil); err != nil && !errors.Is(err, ErrExists) {
		return err
	}
	return s.tx(func(tx *sql.Tx) error {
		var v string
		err := tx.QueryRow(`SELECT value FROM meta WHERE key = ?`, metaBootstrapped).Scan(&v)
		if err == nil {
			return nil // a concurrent Open already finished bootstrap
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		// Insert-if-absent: repeating bootstrap, or overlapping with the
		// winner, must not overwrite context the other process just saved.
		for _, kv := range [][2]string{
			{metaBootstrapped, "1"},
			{MetaCurrentProject, DefaultName},
			{MetaCurrentEnv, DefaultName},
		} {
			if _, err := tx.Exec(`INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO NOTHING`, kv[0], kv[1]); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- meta ----

type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

func setMeta(x execer, key, value string) error {
	_, err := x.Exec(`INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func (s *Store) GetMeta(key string) (string, bool, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return v, err == nil, err
}

func (s *Store) SetMeta(key, value string) error { return setMeta(s.db, key, value) }

// InstallMasterKey records the master key id and check value unless another
// process already did. It returns the id in effect afterwards and whether
// ours was installed; on false the caller must discard its key.
func (s *Store) InstallMasterKey(id, check string) (string, bool, error) {
	installed := false
	err := s.tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO NOTHING`, MetaKeyID, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return tx.QueryRow(`SELECT value FROM meta WHERE key = ?`, MetaKeyID).Scan(&id)
		}
		installed = true
		return setMeta(tx, MetaKeyCheck, check)
	})
	return id, installed, err
}

// SetMetas sets several meta keys atomically.
func (s *Store) SetMetas(kv map[string]string) error {
	return s.tx(func(tx *sql.Tx) error {
		for k, v := range kv {
			if err := setMeta(tx, k, v); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- events ----

// logEvent records an event with the current audit context. x must be the
// transaction the change is made in (see tx), so the invocation row and the
// event commit or roll back together.
func (s *Store) logEvent(x execer, action, project, env, secret, detail string) error {
	return s.logEventAuth(x, action, project, env, secret, detail, s.currentEventAuth())
}

func (s *Store) logEventAuth(x execer, action, project, env, secret, detail, auth string) error {
	inv, err := s.invocationID(x)
	if err != nil {
		return err
	}
	_, err = x.Exec(`INSERT INTO events (at, action, project, environment, secret, detail, invocation_id, auth) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		s.now(), action, project, env, secret, detail, inv, auth)
	return err
}

// LogEvent appends an event outside of any other change (e.g. a reveal).
func (s *Store) LogEvent(action string, env Env, secret, detail string) error {
	return s.tx(func(tx *sql.Tx) error {
		return s.logEvent(tx, action, env.Project, env.Name, secret, detail)
	})
}

// LogAuthDenied records a refused or failed owner prompt. project and env
// may be empty when the prompt covered several environments.
func (s *Store) LogAuthDenied(project, env, detail string) error {
	return s.tx(func(tx *sql.Tx) error {
		return s.logEventAuth(tx, ActionAuthDenied, project, env, "", detail, "denied")
	})
}

// LogEvents appends one event per name in a single transaction. If any insert
// fails, none of them are kept.
func (s *Store) LogEvents(action string, env Env, names []string, detail string) error {
	return s.tx(func(tx *sql.Tx) error {
		for _, name := range names {
			if err := s.logEvent(tx, action, env.Project, env.Name, name, detail); err != nil {
				return err
			}
		}
		return nil
	})
}

// EventFilter narrows ListEvents; empty fields match everything.
type EventFilter struct {
	Project string
	Env     string
	Secret  string
	Actions []string
	Limit   int // most recent N; 0 = all
}

// ListEvents returns matching events, oldest first, with their invocation.
func (s *Store) ListEvents(f EventFilter) ([]Event, error) {
	q := `SELECT ev.id, ev.at, ev.action, ev.project, ev.environment, ev.secret, ev.detail, ev.auth,
		COALESCE(ev.origin, ''), COALESCE(sp.name, ''), ` + invocationSelect + `
		FROM events ev LEFT JOIN sync_peers sp ON ev.origin IS NOT NULL AND sp.device = substr(ev.origin, 1, instr(ev.origin, ':') - 1) LEFT JOIN invocations i ON i.id = ev.invocation_id WHERE 1=1`
	var args []any
	if f.Project != "" {
		q += ` AND ev.project = ?`
		args = append(args, f.Project)
	}
	if f.Env != "" {
		q += ` AND ev.environment = ?`
		args = append(args, f.Env)
	}
	if f.Secret != "" {
		q += ` AND ev.secret = ?`
		args = append(args, f.Secret)
	}
	if len(f.Actions) > 0 {
		q += ` AND ev.action IN (?` + strings.Repeat(",?", len(f.Actions)-1) + `)`
		for _, a := range f.Actions {
			args = append(args, a)
		}
	}
	q += ` ORDER BY ev.id DESC`
	if f.Limit > 0 {
		q += fmt.Sprintf(` LIMIT %d`, f.Limit)
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var at string
		var inv invocationCols
		var origin, peer string
		if err := rows.Scan(append([]any{&e.ID, &at, &e.Action, &e.Project, &e.Env, &e.Secret, &e.Detail, &e.Auth, &origin, &peer}, inv.dest()...)...); err != nil {
			return nil, err
		}
		e.At = parseTime(at)
		if origin != "" {
			e.Device = peer
			if e.Device == "" {
				e.Device, _, _ = strings.Cut(origin, ":")
			}
		}
		e.Invocation = inv.invocation()
		out = append(out, e)
	}
	// reverse to chronological order
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, rows.Err()
}

// ---- projects ----

// CreateProject creates a project and its environments (default: "default").
func (s *Store) CreateProject(name string, envs []string) (Project, error) {
	if !ValidName(name) {
		return Project{}, fmt.Errorf("invalid project name %q: use letters, digits, dots, dashes and underscores", name)
	}
	if len(envs) == 0 {
		envs = []string{DefaultName}
	}
	for _, e := range envs {
		if !ValidName(e) {
			return Project{}, fmt.Errorf("invalid environment name %q: use letters, digits, dots, dashes and underscores", e)
		}
	}
	p := Project{Name: name}
	err := s.tx(func(tx *sql.Tx) error {
		var exists int
		tx.QueryRow(`SELECT COUNT(*) FROM projects WHERE name = ?`, name).Scan(&exists)
		if exists > 0 {
			return fmt.Errorf("project %q: %w", name, ErrExists)
		}
		now := s.now()
		res, err := tx.Exec(`INSERT INTO projects (name, created_at) VALUES (?, ?)`, name, now)
		if err != nil {
			return err
		}
		p.ID, _ = res.LastInsertId()
		p.CreatedAt = parseTime(now)
		if err := s.logEvent(tx, ActionProjectCreate, name, "", "", ""); err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, e := range envs {
			if seen[e] {
				continue
			}
			seen[e] = true
			if _, err := tx.Exec(`INSERT INTO environments (project_id, name, created_at) VALUES (?, ?, ?)`, p.ID, e, now); err != nil {
				return err
			}
			if err := s.logEvent(tx, ActionEnvCreate, name, e, "", ""); err != nil {
				return err
			}
		}
		p.EnvCount = len(seen)
		return nil
	})
	return p, err
}

func (s *Store) GetProject(name string) (Project, error) {
	var p Project
	var at string
	err := s.db.QueryRow(`SELECT id, name, created_at, (SELECT COUNT(*) FROM environments WHERE project_id = projects.id) FROM projects WHERE name = ?`, name).
		Scan(&p.ID, &p.Name, &at, &p.EnvCount)
	if errors.Is(err, sql.ErrNoRows) {
		return p, fmt.Errorf("project %q: %w", name, ErrNotFound)
	}
	p.CreatedAt = parseTime(at)
	return p, err
}

func (s *Store) ListProjects() ([]Project, error) {
	rows, err := s.db.Query(`SELECT id, name, created_at, (SELECT COUNT(*) FROM environments WHERE project_id = projects.id) FROM projects ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Project
	for rows.Next() {
		var p Project
		var at string
		if err := rows.Scan(&p.ID, &p.Name, &at, &p.EnvCount); err != nil {
			return nil, err
		}
		p.CreatedAt = parseTime(at)
		out = append(out, p)
	}
	return out, rows.Err()
}

// DeleteProject removes a project with all its environments and secrets,
// logging a removal event for each active secret.
func (s *Store) DeleteProject(name string) error {
	p, err := s.GetProject(name)
	if err != nil {
		return err
	}
	envs, err := s.ListEnvs(name)
	if err != nil {
		return err
	}
	n := 0
	for _, e := range envs {
		n += e.SecretCount
	}
	return s.DeleteProjectChecked(p, n)
}

// DeleteProjectChecked rejects changes to the project or its active secret count.
func (s *Store) DeleteProjectChecked(p Project, count int) error {
	return s.tx(func(tx *sql.Tx) error {
		var id, n int
		err := tx.QueryRow(`SELECT id, (SELECT COUNT(*) FROM secrets s JOIN environments e ON e.id=s.environment_id WHERE e.project_id=projects.id AND s.deleted_at IS NULL) FROM projects WHERE name=?`, p.Name).Scan(&id, &n)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && int64(id) != p.ID) {
			return fmt.Errorf("project %q: %w", p.Name, ErrNotFound)
		}
		if err != nil {
			return err
		}
		if n != count {
			return errors.New("project secrets changed; retry removal")
		}
		rows, err := tx.Query(envSelect+` WHERE p.id = ? ORDER BY e.name`, p.ID)
		if err != nil {
			return err
		}
		var envs []Env
		for rows.Next() {
			e, err := scanEnv(rows)
			if err != nil {
				rows.Close()
				return err
			}
			envs = append(envs, e)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for _, e := range envs {
			if err := s.removeEnvTx(tx, e); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`DELETE FROM projects WHERE id = ?`, p.ID); err != nil {
			return err
		}
		return s.logEvent(tx, ActionProjectRemove, p.Name, "", "", "")
	})
}

// ---- environments ----

func (s *Store) CreateEnv(project, name string) (Env, error) {
	if !ValidName(name) {
		return Env{}, fmt.Errorf("invalid environment name %q: use letters, digits, dots, dashes and underscores", name)
	}
	p, err := s.GetProject(project)
	if err != nil {
		return Env{}, err
	}
	e := Env{ProjectID: p.ID, Project: p.Name, Name: name}
	err = s.tx(func(tx *sql.Tx) error {
		var exists int
		tx.QueryRow(`SELECT COUNT(*) FROM environments WHERE project_id = ? AND name = ?`, p.ID, name).Scan(&exists)
		if exists > 0 {
			return fmt.Errorf("environment %q: %w", e.Path(), ErrExists)
		}
		now := s.now()
		res, err := tx.Exec(`INSERT INTO environments (project_id, name, created_at) VALUES (?, ?, ?)`, p.ID, name, now)
		if err != nil {
			return err
		}
		e.ID, _ = res.LastInsertId()
		e.CreatedAt = parseTime(now)
		return s.logEvent(tx, ActionEnvCreate, p.Name, name, "", "")
	})
	return e, err
}

const envSelect = `SELECT e.id, e.project_id, p.name, e.name, e.created_at, e.unlock_ttl_seconds,
	(SELECT COUNT(*) FROM secrets s WHERE s.environment_id = e.id AND s.deleted_at IS NULL)
	FROM environments e JOIN projects p ON p.id = e.project_id`

func scanEnv(sc interface{ Scan(...any) error }) (Env, error) {
	var e Env
	var at string
	err := sc.Scan(&e.ID, &e.ProjectID, &e.Project, &e.Name, &at, &e.UnlockTTLSeconds, &e.SecretCount)
	e.CreatedAt = parseTime(at)
	return e, err
}

func (s *Store) GetEnv(project, name string) (Env, error) {
	e, err := scanEnv(s.db.QueryRow(envSelect+` WHERE p.name = ? AND e.name = ?`, project, name))
	if errors.Is(err, sql.ErrNoRows) {
		if _, perr := s.GetProject(project); perr != nil {
			return e, perr
		}
		return e, fmt.Errorf("environment %q: %w", project+"/"+name, ErrNotFound)
	}
	return e, err
}

// ListEnvs lists a project's environments, or every environment when
// project is empty.
func (s *Store) ListEnvs(project string) ([]Env, error) {
	q, args := envSelect, []any{}
	if project != "" {
		if _, err := s.GetProject(project); err != nil {
			return nil, err
		}
		q += ` WHERE p.name = ?`
		args = append(args, project)
	}
	rows, err := s.db.Query(q+` ORDER BY p.name, e.name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Env
	for rows.Next() {
		e, err := scanEnv(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) DeleteEnv(project, name string) error {
	e, err := s.GetEnv(project, name)
	if err != nil {
		return err
	}
	return s.DeleteEnvChecked(e)
}

// DeleteEnvChecked verifies the selected environment and its active count.
func (s *Store) DeleteEnvChecked(e Env) error {
	return s.tx(func(tx *sql.Tx) error {
		if err := checkEnv(tx, e); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM secrets WHERE environment_id=? AND deleted_at IS NULL`, e.ID).Scan(&n); err != nil {
			return err
		}
		if n != e.SecretCount {
			return errors.New("environment secrets changed; retry removal")
		}
		return s.removeEnvTx(tx, e)
	})
}

func (s *Store) removeEnvTx(tx *sql.Tx, e Env) error {
	rows, err := tx.Query(`SELECT name FROM secrets WHERE environment_id = ? AND deleted_at IS NULL ORDER BY name`, e.ID)
	if err != nil {
		return err
	}
	var names []string
	for rows.Next() {
		var n string
		rows.Scan(&n)
		names = append(names, n)
	}
	rows.Close()
	for _, n := range names {
		if err := s.logEvent(tx, ActionSecretRemove, e.Project, e.Name, n, "environment removed"); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM environments WHERE id = ?`, e.ID); err != nil {
		return err
	}
	return s.logEvent(tx, ActionEnvRemove, e.Project, e.Name, "", "")
}

// ---- secrets ----

const secretSelect = `SELECT id, environment_id, name, ciphertext, hint, created_at, updated_at, deleted_at FROM secrets`

func scanSecret(sc interface{ Scan(...any) error }) (Secret, error) {
	var sec Secret
	var created, updated string
	var deleted sql.NullString
	err := sc.Scan(&sec.ID, &sec.EnvID, &sec.Name, &sec.Ciphertext, &sec.Hint, &created, &updated, &deleted)
	sec.CreatedAt, sec.UpdatedAt = parseTime(created), parseTime(updated)
	if deleted.Valid {
		t := parseTime(deleted.String)
		sec.DeletedAt = &t
	}
	return sec, err
}

// GetSecret returns the active secret called name in env.
func (s *Store) GetSecret(env Env, name string) (Secret, error) {
	sec, err := scanSecret(s.db.QueryRow(secretSelect+` WHERE environment_id = ? AND name = ? AND deleted_at IS NULL`, env.ID, name))
	if errors.Is(err, sql.ErrNoRows) {
		return sec, fmt.Errorf("secret %q in %s: %w", name, env.Path(), ErrNotFound)
	}
	return sec, err
}

// ListSecrets lists env's active secrets by name; with includeDeleted,
// removed ones too (most recent first within a name).
func (s *Store) ListSecrets(env Env, includeDeleted bool) ([]Secret, error) {
	q := secretSelect + ` WHERE environment_id = ?`
	if !includeDeleted {
		q += ` AND deleted_at IS NULL`
	}
	rows, err := s.db.Query(q+` ORDER BY name, deleted_at IS NOT NULL, id DESC`, env.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Secret
	for rows.Next() {
		sec, err := scanSecret(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sec)
	}
	return out, rows.Err()
}

// checkEnv verifies inside a write transaction that env still exists under
// the same id, name and project. Row ids can be reused after a removal, so a
// command that resolved env earlier must not write into a newer namesake.
func checkEnv(tx *sql.Tx, env Env) error {
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM environments e JOIN projects p ON p.id = e.project_id
		WHERE e.id = ? AND e.project_id = ? AND e.name = ? AND p.name = ?`,
		env.ID, env.ProjectID, env.Name, env.Project).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("environment %q: %w", env.Path(), ErrNotFound)
	}
	return nil
}

// InsertSecret stores a new secret; ErrExists if an active one has the name.
func (s *Store) InsertSecret(env Env, name string, ciphertext []byte, hint string) error {
	if !ValidName(name) {
		return fmt.Errorf("invalid secret name %q: use letters, digits, dots, dashes and underscores", name)
	}
	return s.tx(func(tx *sql.Tx) error {
		if err := checkEnv(tx, env); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM secrets WHERE environment_id = ? AND name = ? AND deleted_at IS NULL`, env.ID, name).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("secret %q in %s: %w", name, env.Path(), ErrExists)
		}
		now := s.now()
		if _, err := tx.Exec(`INSERT INTO secrets (environment_id, name, ciphertext, hint, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`,
			env.ID, name, ciphertext, hint, now, now); err != nil {
			return err
		}
		return s.logEvent(tx, ActionSecretAdd, env.Project, env.Name, name, "")
	})
}

// UpdateSecret replaces an active secret's value; ErrNotFound if missing.
func (s *Store) UpdateSecret(env Env, name string, ciphertext []byte, hint string) error {
	return s.tx(func(tx *sql.Tx) error {
		if err := checkEnv(tx, env); err != nil {
			return err
		}
		res, err := tx.Exec(`UPDATE secrets SET ciphertext = ?, hint = ?, updated_at = ? WHERE environment_id = ? AND name = ? AND deleted_at IS NULL`,
			ciphertext, hint, s.now(), env.ID, name)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("secret %q in %s: %w", name, env.Path(), ErrNotFound)
		}
		return s.logEvent(tx, ActionSecretUpdate, env.Project, env.Name, name, "")
	})
}

// RemoveSecret soft-deletes an active secret: it records deleted_at and wipes
// the ciphertext and hint.
func (s *Store) RemoveSecret(env Env, name string) error { return s.RemoveSecrets(env, name) }

// RemoveSecrets removes all names atomically.
func (s *Store) RemoveSecrets(env Env, names ...string) error {
	return s.tx(func(tx *sql.Tx) error {
		if err := checkEnv(tx, env); err != nil {
			return err
		}
		for _, name := range names {
			now := s.now()
			res, err := tx.Exec(`UPDATE secrets SET ciphertext = NULL, hint = '', updated_at = ?, deleted_at = ? WHERE environment_id = ? AND name = ? AND deleted_at IS NULL`, now, now, env.ID, name)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return fmt.Errorf("secret %q in %s: %w", name, env.Path(), ErrNotFound)
			}
			if err := s.logEvent(tx, ActionSecretRemove, env.Project, env.Name, name, ""); err != nil {
				return err
			}
		}
		return nil
	})
}

// RenameSecret transforms ciphertext while holding the transaction's write lock.
func (s *Store) RenameSecret(env Env, old, new string, transform func([]byte) ([]byte, error)) error {
	if !ValidName(new) {
		return fmt.Errorf("invalid secret name %q: use letters, digits, dots, dashes and underscores", new)
	}
	return s.tx(func(tx *sql.Tx) error {
		if err := checkEnv(tx, env); err != nil {
			return err
		}
		sec, err := scanSecret(tx.QueryRow(secretSelect+` WHERE environment_id=? AND name=? AND deleted_at IS NULL`, env.ID, old))
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("secret %q in %s: %w", old, env.Path(), ErrNotFound)
		}
		if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM secrets WHERE environment_id=? AND name=? AND deleted_at IS NULL`, env.ID, new).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			return fmt.Errorf("secret %q in %s: %w", new, env.Path(), ErrExists)
		}
		ct, err := transform(sec.Ciphertext)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE secrets SET name=?, ciphertext=?, updated_at=? WHERE id=?`, new, ct, s.now(), sec.ID); err != nil {
			return err
		}
		if err := s.logEvent(tx, ActionSecretRename, env.Project, env.Name, old, "to "+new); err != nil {
			return err
		}
		return s.logEvent(tx, ActionSecretRename, env.Project, env.Name, new, "from "+old)
	})
}

// CountSecrets counts active secrets across the whole database.
func (s *Store) CountSecrets() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM secrets WHERE deleted_at IS NULL`).Scan(&n)
	return n, err
}

// ImportItem is one secret written by ImportSecrets. Update replaces the
// active row; otherwise the name is inserted and must not already exist.
type ImportItem struct {
	Name       string
	Ciphertext []byte
	Hint       string
	Update     bool
}

// ImportSecrets inserts and updates items in a single transaction. Each item
// gets its own add or update event. The environment's identity is re-checked,
// and any error rolls the whole batch back.
func (s *Store) ImportSecrets(env Env, items []ImportItem) error {
	for _, it := range items {
		if !ValidName(it.Name) {
			return fmt.Errorf("invalid secret name %q: use letters, digits, dots, dashes and underscores", it.Name)
		}
	}
	return s.tx(func(tx *sql.Tx) error {
		if err := checkEnv(tx, env); err != nil {
			return err
		}
		now := s.now()
		for _, it := range items {
			if it.Update {
				res, err := tx.Exec(`UPDATE secrets SET ciphertext = ?, hint = ?, updated_at = ? WHERE environment_id = ? AND name = ? AND deleted_at IS NULL`,
					it.Ciphertext, it.Hint, now, env.ID, it.Name)
				if err != nil {
					return err
				}
				if n, _ := res.RowsAffected(); n == 0 {
					return fmt.Errorf("secret %q in %s: %w", it.Name, env.Path(), ErrNotFound)
				}
				if err := s.logEvent(tx, ActionSecretUpdate, env.Project, env.Name, it.Name, ""); err != nil {
					return err
				}
				continue
			}
			var n int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM secrets WHERE environment_id = ? AND name = ? AND deleted_at IS NULL`, env.ID, it.Name).Scan(&n); err != nil {
				return err
			}
			if n > 0 {
				return fmt.Errorf("secret %q in %s: %w", it.Name, env.Path(), ErrExists)
			}
			if _, err := tx.Exec(`INSERT INTO secrets (environment_id, name, ciphertext, hint, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`,
				env.ID, it.Name, it.Ciphertext, it.Hint, now, now); err != nil {
				return err
			}
			if err := s.logEvent(tx, ActionSecretAdd, env.Project, env.Name, it.Name, ""); err != nil {
				return err
			}
		}
		return nil
	})
}
