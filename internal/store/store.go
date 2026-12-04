// Package store persists projects, environments, encrypted secrets and the
// audit log in SQLite. It never sees plaintext secret values.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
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
)

// Meta keys.
const (
	MetaKeyID          = "key_id"
	MetaKeyCheck       = "key_check"
	MetaCurrentProject = "current_project"
	MetaCurrentEnv     = "current_env"
	metaBootstrapped   = "bootstrapped"

	// Next row id to hand out for projects and environments. Row ids are never
	// reused (see allocID): ciphertext is bound to its environment id, and open
	// Env handles are matched by id, so a recycled id would let a deleted
	// environment's data decrypt in, or a stale handle write to, an unrelated
	// one.
	metaNextProjectID = "next_project_id"
	metaNextEnvID     = "next_env_id"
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
	ID      int64
	At      time.Time
	Action  string
	Project string
	Env     string
	Secret  string
	Detail  string
}

type Store struct {
	db  *sql.DB
	Now func() time.Time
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
	s := &Store{db: db, Now: time.Now}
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

func (s *Store) now() string { return formatTime(s.Now()) }

func (s *Store) tx(fn func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// txWipe is tx for changes that destroy data: wiped ciphertext, replaced
// ciphertext, removed environments, revoked unlock grants. secure_delete
// zeroes the freed bytes in the page, but in WAL mode the commit only appends
// the new page to the -wal file and the previous page image, ciphertext
// included, stays there until a checkpoint. So once the transaction has
// committed, fold the log back into the database and truncate it.
func (s *Store) txWipe(fn func(*sql.Tx) error) error {
	if err := s.tx(fn); err != nil {
		return err
	}
	s.checkpoint()
	return nil
}

// checkpoint is a best-effort PRAGMA wal_checkpoint(TRUNCATE). It runs after
// the transaction has committed (a checkpoint cannot run inside one) and
// never fails the caller: the data change already happened. A reader in
// another process that still holds an old snapshot makes SQLite leave the
// frames it can still see in the log (SQLITE_BUSY), and the next successful
// checkpoint, or closing the last connection, cleans up. The wait for such a
// reader is capped at 100ms instead of the usual 5s busy timeout.
func (s *Store) checkpoint() {
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.ExecContext(ctx, `PRAGMA busy_timeout(100)`)
	var busy, logFrames, checkpointed int
	conn.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logFrames, &checkpointed)
	conn.ExecContext(ctx, `PRAGMA busy_timeout(5000)`)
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

func (s *Store) logEvent(x execer, action, project, env, secret, detail string) error {
	_, err := x.Exec(`INSERT INTO events (at, action, project, environment, secret, detail) VALUES (?, ?, ?, ?, ?, ?)`,
		s.now(), action, project, env, secret, detail)
	return err
}

// eventStmt prepares the event insert once for a transaction that logs many
// events, so SQLite parses and plans it once instead of once per row.
func eventStmt(tx *sql.Tx) (*sql.Stmt, error) {
	return tx.Prepare(`INSERT INTO events (at, action, project, environment, secret, detail) VALUES (?, ?, ?, ?, ?, ?)`)
}

func (s *Store) logEventStmt(st *sql.Stmt, action, project, env, secret, detail string) error {
	_, err := st.Exec(s.now(), action, project, env, secret, detail)
	return err
}

// LogEvent appends an event outside of any other change (e.g. a reveal).
func (s *Store) LogEvent(action string, env Env, secret, detail string) error {
	return s.logEvent(s.db, action, env.Project, env.Name, secret, detail)
}

// LogEvents appends one event per name in a single transaction. If any insert
// fails, none of them are kept.
func (s *Store) LogEvents(action string, env Env, names []string, detail string) error {
	if len(names) == 0 {
		return nil
	}
	return s.tx(func(tx *sql.Tx) error {
		ev, err := eventStmt(tx)
		if err != nil {
			return err
		}
		defer ev.Close()
		for _, name := range names {
			if err := s.logEventStmt(ev, action, env.Project, env.Name, name, detail); err != nil {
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

// ListEvents returns matching events, oldest first.
func (s *Store) ListEvents(f EventFilter) ([]Event, error) {
	q := `SELECT id, at, action, project, environment, secret, detail FROM events WHERE 1=1`
	var args []any
	if f.Project != "" {
		q += ` AND project = ?`
		args = append(args, f.Project)
	}
	if f.Env != "" {
		q += ` AND environment = ?`
		args = append(args, f.Env)
	}
	if f.Secret != "" {
		q += ` AND secret = ?`
		args = append(args, f.Secret)
	}
	if len(f.Actions) > 0 {
		q += ` AND action IN (?` + strings.Repeat(",?", len(f.Actions)-1) + `)`
		for _, a := range f.Actions {
			args = append(args, a)
		}
	}
	q += ` ORDER BY id DESC`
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
		if err := rows.Scan(&e.ID, &at, &e.Action, &e.Project, &e.Env, &e.Secret, &e.Detail); err != nil {
			return nil, err
		}
		e.At = parseTime(at)
		out = append(out, e)
	}
	// reverse to chronological order
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, rows.Err()
}

// ---- projects ----

// allocID returns a row id for table that has never been used, and records the
// next one under metaKey. SQLite's INTEGER PRIMARY KEY reuses the highest id
// once that row is deleted; here the counter, kept in the same IMMEDIATE
// transaction as the insert, only ever moves forward. It starts from the larger
// of the stored counter and the table's current maximum, so a database created
// before the counter existed picks up where its rows end.
func allocID(tx *sql.Tx, metaKey, table string) (int64, error) {
	var stored int64
	var raw string
	switch err := tx.QueryRow(`SELECT value FROM meta WHERE key = ?`, metaKey).Scan(&raw); {
	case err == nil:
		stored, _ = strconv.ParseInt(raw, 10, 64)
	case !errors.Is(err, sql.ErrNoRows):
		return 0, err
	}
	var top int64
	if err := tx.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM ` + table).Scan(&top); err != nil {
		return 0, err
	}
	id := max(stored, top+1)
	return id, setMeta(tx, metaKey, strconv.FormatInt(id+1, 10))
}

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
		var err error
		if p.ID, err = allocID(tx, metaNextProjectID, "projects"); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO projects (id, name, created_at) VALUES (?, ?, ?)`, p.ID, name, now); err != nil {
			return err
		}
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
			envID, err := allocID(tx, metaNextEnvID, "environments")
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO environments (id, project_id, name, created_at) VALUES (?, ?, ?, ?)`, envID, p.ID, e, now); err != nil {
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
	return s.txWipe(func(tx *sql.Tx) error {
		var id, n int
		var created string
		err := tx.QueryRow(`SELECT id, created_at, (SELECT COUNT(*) FROM secrets s JOIN environments e ON e.id=s.environment_id WHERE e.project_id=projects.id AND s.deleted_at IS NULL) FROM projects WHERE name=?`, p.Name).Scan(&id, &created, &n)
		// A handle to a deleted project must not delete a namesake created
		// later, even one that ended up with the same row id.
		if errors.Is(err, sql.ErrNoRows) || (err == nil && (int64(id) != p.ID || !parseTime(created).Equal(p.CreatedAt))) {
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
		var err error
		if e.ID, err = allocID(tx, metaNextEnvID, "environments"); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO environments (id, project_id, name, created_at) VALUES (?, ?, ?, ?)`, e.ID, p.ID, name, now); err != nil {
			return err
		}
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

// ListAllEnvs returns every environment of every project in one query, ordered
// by project name then environment name (the order of ListEnvs("") ).
func (s *Store) ListAllEnvs() ([]Env, error) {
	return s.queryEnvs(s.db, ` ORDER BY p.name, e.name`)
}

// ListAllEnvsByProject is ListAllEnvs grouped by project id. Within a project
// the environments are ordered by name. Projects without environments have no
// entry.
func (s *Store) ListAllEnvsByProject() (map[int64][]Env, error) {
	all, err := s.ListAllEnvs()
	if err != nil {
		return nil, err
	}
	out := make(map[int64][]Env)
	for _, e := range all {
		out[e.ProjectID] = append(out[e.ProjectID], e)
	}
	return out, nil
}

// queryEnvs runs envSelect with a trailing clause and scans every row.
func (s *Store) queryEnvs(q querier, tail string, args ...any) ([]Env, error) {
	rows, err := q.Query(envSelect+tail, args...)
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

// ListEnvs lists a project's environments, or every environment when
// project is empty.
func (s *Store) ListEnvs(project string) ([]Env, error) {
	where, args := "", []any{}
	if project != "" {
		if _, err := s.GetProject(project); err != nil {
			return nil, err
		}
		where = ` WHERE p.name = ?`
		args = append(args, project)
	}
	return s.queryEnvs(s.db, where+` ORDER BY p.name, e.name`, args...)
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
	return s.txWipe(func(tx *sql.Tx) error {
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
	if len(names) > 0 {
		ev, err := eventStmt(tx)
		if err != nil {
			return err
		}
		defer ev.Close()
		for _, n := range names {
			if err := s.logEventStmt(ev, ActionSecretRemove, e.Project, e.Name, n, "environment removed"); err != nil {
				return err
			}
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

// secretMetaSelect is secretSelect without the ciphertext column. SQLite
// stores a large blob in overflow pages, and a column that is not selected is
// not read from them at all, so listing names and hints stays cheap however
// large the values are.
const secretMetaSelect = `SELECT id, environment_id, name, hint, created_at, updated_at, deleted_at FROM secrets`

func scanSecretMeta(sc interface{ Scan(...any) error }) (Secret, error) {
	var sec Secret
	var created, updated string
	var deleted sql.NullString
	err := sc.Scan(&sec.ID, &sec.EnvID, &sec.Name, &sec.Hint, &created, &updated, &deleted)
	sec.CreatedAt, sec.UpdatedAt = parseTime(created), parseTime(updated)
	if deleted.Valid {
		t := parseTime(deleted.String)
		sec.DeletedAt = &t
	}
	return sec, err
}

// ListSecretMetas is ListSecrets without the ciphertext: the returned Secrets
// carry names, hints and timestamps, and a nil Ciphertext. Use it wherever the
// values are not decrypted (listing, existence checks).
func (s *Store) ListSecretMetas(env Env, includeRemoved bool) ([]Secret, error) {
	q := secretMetaSelect + ` WHERE environment_id = ?`
	if !includeRemoved {
		q += ` AND deleted_at IS NULL`
	}
	rows, err := s.db.Query(q+` ORDER BY name, deleted_at IS NOT NULL, id DESC`, env.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Secret
	for rows.Next() {
		sec, err := scanSecretMeta(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sec)
	}
	return out, rows.Err()
}

// nameChunk is how many names go into one IN (...) query. It keeps the
// statement far below SQLite's bound-parameter limit (999 on older builds).
const nameChunk = 500

// activeByNames reads the active secrets called names in env, a chunk of
// names per query instead of one query per name. Names that do not exist are
// simply absent from the result.
func (s *Store) activeByNames(env Env, names []string, withCiphertext bool) (map[string]Secret, error) {
	out := make(map[string]Secret, len(names))
	sel, scan := secretMetaSelect, scanSecretMeta
	if withCiphertext {
		sel, scan = secretSelect, scanSecret
	}
	uniq := make([]string, 0, len(names))
	seen := make(map[string]struct{}, len(names))
	for _, n := range names {
		if _, dup := seen[n]; !dup {
			seen[n] = struct{}{}
			uniq = append(uniq, n)
		}
	}
	for start := 0; start < len(uniq); start += nameChunk {
		chunk := uniq[start:min(start+nameChunk, len(uniq))]
		args := make([]any, 0, len(chunk)+1)
		args = append(args, env.ID)
		for _, n := range chunk {
			args = append(args, n)
		}
		rows, err := s.db.Query(sel+` WHERE environment_id = ? AND deleted_at IS NULL AND name IN (?`+strings.Repeat(",?", len(chunk)-1)+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			sec, err := scan(rows)
			if err != nil {
				rows.Close()
				return nil, err
			}
			out[sec.Name] = sec
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// GetActiveSecretsByNames returns the active secrets called names in env,
// keyed by name, in about len(names)/500 queries. Missing names are absent from
// the map (compare GetSecret, which reports ErrNotFound).
func (s *Store) GetActiveSecretsByNames(env Env, names []string) (map[string]Secret, error) {
	return s.activeByNames(env, names, true)
}

// ActiveSecretMetasByNames is GetActiveSecretsByNames without the ciphertext,
// for existence checks that never decrypt.
func (s *Store) ActiveSecretMetasByNames(env Env, names []string) (map[string]Secret, error) {
	return s.activeByNames(env, names, false)
}

// checkEnv verifies inside a write transaction that env is still the same
// environment: same id, project and name, and the same creation time. A
// command that resolved env earlier must not write into a namesake created
// after the original was removed. Ids are never reused (allocID), but a
// database created before that rule can still hold a recycled one, and the
// creation time tells the two environments apart there.
func checkEnv(tx *sql.Tx, env Env) error {
	_, err := checkEnvRow(tx, env)
	return err
}

// checkEnvRow is checkEnv that also returns the row's current unlock policy.
func checkEnvRow(tx *sql.Tx, env Env) (ttl int, err error) {
	var created string
	err = tx.QueryRow(`SELECT e.created_at, e.unlock_ttl_seconds FROM environments e JOIN projects p ON p.id = e.project_id
		WHERE e.id = ? AND e.project_id = ? AND e.name = ? AND p.name = ?`,
		env.ID, env.ProjectID, env.Name, env.Project).Scan(&created, &ttl)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !parseTime(created).Equal(env.CreatedAt)) {
		return 0, fmt.Errorf("environment %q: %w", env.Path(), ErrNotFound)
	}
	return ttl, err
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
	return s.txWipe(func(tx *sql.Tx) error {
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
	return s.txWipe(func(tx *sql.Tx) error {
		if err := checkEnv(tx, env); err != nil {
			return err
		}
		if len(names) == 0 {
			return nil
		}
		rm, err := tx.Prepare(`UPDATE secrets SET ciphertext = NULL, hint = '', updated_at = ?, deleted_at = ? WHERE environment_id = ? AND name = ? AND deleted_at IS NULL`)
		if err != nil {
			return err
		}
		defer rm.Close()
		ev, err := eventStmt(tx)
		if err != nil {
			return err
		}
		defer ev.Close()
		for _, name := range names {
			now := s.now()
			res, err := rm.Exec(now, now, env.ID, name)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return fmt.Errorf("secret %q in %s: %w", name, env.Path(), ErrNotFound)
			}
			if err := s.logEventStmt(ev, ActionSecretRemove, env.Project, env.Name, name, ""); err != nil {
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
	return s.txWipe(func(tx *sql.Tx) error {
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
// and any error rolls the whole batch back. The statements are prepared once
// per batch rather than parsed again for every row.
func (s *Store) ImportSecrets(env Env, items []ImportItem) error {
	replaces := false
	for _, it := range items {
		if !ValidName(it.Name) {
			return fmt.Errorf("invalid secret name %q: use letters, digits, dots, dashes and underscores", it.Name)
		}
		replaces = replaces || it.Update
	}
	run := s.tx
	if replaces {
		run = s.txWipe // replaced ciphertext must not linger in the WAL
	}
	return run(func(tx *sql.Tx) error {
		if err := checkEnv(tx, env); err != nil {
			return err
		}
		if len(items) == 0 {
			return nil
		}
		update, err := tx.Prepare(`UPDATE secrets SET ciphertext = ?, hint = ?, updated_at = ? WHERE environment_id = ? AND name = ? AND deleted_at IS NULL`)
		if err != nil {
			return err
		}
		defer update.Close()
		exists, err := tx.Prepare(`SELECT COUNT(*) FROM secrets WHERE environment_id = ? AND name = ? AND deleted_at IS NULL`)
		if err != nil {
			return err
		}
		defer exists.Close()
		insert, err := tx.Prepare(`INSERT INTO secrets (environment_id, name, ciphertext, hint, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer insert.Close()
		ev, err := eventStmt(tx)
		if err != nil {
			return err
		}
		defer ev.Close()
		now := s.now()
		for _, it := range items {
			if it.Update {
				res, err := update.Exec(it.Ciphertext, it.Hint, now, env.ID, it.Name)
				if err != nil {
					return err
				}
				if n, _ := res.RowsAffected(); n == 0 {
					return fmt.Errorf("secret %q in %s: %w", it.Name, env.Path(), ErrNotFound)
				}
				if err := s.logEventStmt(ev, ActionSecretUpdate, env.Project, env.Name, it.Name, ""); err != nil {
					return err
				}
				continue
			}
			var n int
			if err := exists.QueryRow(env.ID, it.Name).Scan(&n); err != nil {
				return err
			}
			if n > 0 {
				return fmt.Errorf("secret %q in %s: %w", it.Name, env.Path(), ErrExists)
			}
			if _, err := insert.Exec(env.ID, it.Name, it.Ciphertext, it.Hint, now, now); err != nil {
				return err
			}
			if err := s.logEventStmt(ev, ActionSecretAdd, env.Project, env.Name, it.Name, ""); err != nil {
				return err
			}
		}
		return nil
	})
}
