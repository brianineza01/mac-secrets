package store

import (
	"database/sql"
	"fmt"
	"strings"
)

// migrations are applied in order; PRAGMA user_version records how many ran.
// Never edit a shipped migration — append a new one.
var migrations = []string{
	// 1: initial schema
	`
CREATE TABLE meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE projects (
	id         INTEGER PRIMARY KEY,
	name       TEXT NOT NULL UNIQUE,
	created_at TEXT NOT NULL
);

CREATE TABLE environments (
	id         INTEGER PRIMARY KEY,
	project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	name       TEXT NOT NULL,
	created_at TEXT NOT NULL,
	UNIQUE (project_id, name)
);

-- One row per stored secret. Removing a secret soft-deletes it: deleted_at is
-- set and the ciphertext and hint are wiped, so the row only keeps metadata.
-- Re-adding the same name creates a new row.
CREATE TABLE secrets (
	id             INTEGER PRIMARY KEY,
	environment_id INTEGER NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
	name           TEXT NOT NULL,
	ciphertext     BLOB,
	hint           TEXT NOT NULL DEFAULT '',
	created_at     TEXT NOT NULL,
	updated_at     TEXT NOT NULL,
	deleted_at     TEXT
);
CREATE UNIQUE INDEX secrets_active_name ON secrets (environment_id, name) WHERE deleted_at IS NULL;

-- Append-only audit log. Names are denormalised so history survives the
-- removal of projects and environments.
CREATE TABLE events (
	id          INTEGER PRIMARY KEY,
	at          TEXT NOT NULL,
	action      TEXT NOT NULL,
	project     TEXT NOT NULL DEFAULT '',
	environment TEXT NOT NULL DEFAULT '',
	secret      TEXT NOT NULL DEFAULT '',
	detail      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX events_target ON events (project, environment, secret);

CREATE TRIGGER events_no_update BEFORE UPDATE ON events
BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
CREATE TRIGGER events_no_delete BEFORE DELETE ON events
BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
`,
	// 2: per-environment read policies and authenticated unlock grants
	`
ALTER TABLE environments ADD COLUMN unlock_ttl_seconds INTEGER NOT NULL DEFAULT 0;
CREATE TABLE unlocks (
	id INTEGER PRIMARY KEY,
	environment_id INTEGER NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
	granted_at TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	revoked_at TEXT,
	reason TEXT NOT NULL DEFAULT '',
	mac BLOB NOT NULL
);
CREATE INDEX unlocks_environment ON unlocks(environment_id);
`,
	// 3: who and what caused each event. One invocations row per CLI process
	// or web request that wrote events; never holds secret values.
	`
CREATE TABLE invocations (
	id          INTEGER PRIMARY KEY,
	at          TEXT NOT NULL,
	channel     TEXT NOT NULL DEFAULT '',
	os_user     TEXT NOT NULL DEFAULT '',
	uid         TEXT NOT NULL DEFAULT '',
	host        TEXT NOT NULL DEFAULT '',
	command     TEXT NOT NULL DEFAULT '',
	flags       TEXT NOT NULL DEFAULT '',
	exec_path   TEXT NOT NULL DEFAULT '',
	exec_argv   TEXT NOT NULL DEFAULT '', -- JSON array, redacted
	input       TEXT NOT NULL DEFAULT '',
	output      TEXT NOT NULL DEFAULT '',
	cwd         TEXT NOT NULL DEFAULT '',
	pid         INTEGER NOT NULL DEFAULT 0,
	ppid        INTEGER NOT NULL DEFAULT 0,
	parents     TEXT NOT NULL DEFAULT '', -- JSON array of {pid, path}, nearest first
	tty         TEXT NOT NULL DEFAULT '',
	ssh_client  TEXT NOT NULL DEFAULT '',
	executable  TEXT NOT NULL DEFAULT '',
	version     TEXT NOT NULL DEFAULT '',
	endpoint    TEXT NOT NULL DEFAULT '',
	user_agent  TEXT NOT NULL DEFAULT '',
	web_session TEXT NOT NULL DEFAULT ''
);
CREATE TRIGGER invocations_no_update BEFORE UPDATE ON invocations
BEGIN SELECT RAISE(ABORT, 'invocations are append-only'); END;
CREATE TRIGGER invocations_no_delete BEFORE DELETE ON invocations
BEGIN SELECT RAISE(ABORT, 'invocations are append-only'); END;

ALTER TABLE events ADD COLUMN invocation_id INTEGER REFERENCES invocations(id);
-- How the owner check was met: prompt, unlock (a timed unlock), denied, or ''.
ALTER TABLE events ADD COLUMN auth TEXT NOT NULL DEFAULT '';
CREATE INDEX events_invocation ON events (invocation_id);
`,
	// 4: sync between Macs (see sync.go)
	syncMigration,
	// 5: AWS IAM Identity Center (SSO) bindings and strictly device-local token/STS caches
	`
-- Non-secret per-environment AWS SSO binding metadata (device-local for now;
-- no sync triggers are attached so rotating tokens and bindings stay cleanly
-- isolated from R2 sync records).
CREATE TABLE aws_sso_bindings (
	environment_id INTEGER PRIMARY KEY REFERENCES environments(id) ON DELETE CASCADE,
	session_name   TEXT NOT NULL,
	start_url      TEXT NOT NULL DEFAULT '',
	sso_region     TEXT NOT NULL DEFAULT '',
	account_id     TEXT NOT NULL,
	role_name      TEXT NOT NULL,
	region         TEXT NOT NULL,
	created_at     TEXT NOT NULL,
	updated_at     TEXT NOT NULL
);
CREATE INDEX aws_sso_bindings_session ON aws_sso_bindings(session_name);

-- Strictly device-local: NEVER sync across Macs (holds encrypted OIDC client
-- credentials and rotating OAuth refresh tokens).
CREATE TABLE local_aws_sso_sessions (
	session_name             TEXT PRIMARY KEY,
	start_url                TEXT NOT NULL,
	sso_region               TEXT NOT NULL,
	client_secret_expires_at TEXT NOT NULL,
	access_expires_at        TEXT NOT NULL,
	ciphertext               BLOB NOT NULL,
	updated_at               TEXT NOT NULL
);

-- Strictly device-local: NEVER sync across Macs (holds encrypted short-lived
-- STS credentials per session/account/role).
CREATE TABLE local_aws_sso_sts_cache (
	session_name TEXT NOT NULL,
	account_id   TEXT NOT NULL,
	role_name    TEXT NOT NULL,
	expires_at   TEXT NOT NULL,
	ciphertext   BLOB NOT NULL,
	updated_at   TEXT NOT NULL,
	PRIMARY KEY (session_name, account_id, role_name)
);
`,
}

// syncMigration adds the sync bookkeeping. Projects, environments and
// secrets are identified across Macs by name ("p", "p/e", "p/e/name"); every
// local change to one of them stamps a hybrid-clock version in sync_state
// through the triggers below, so no write path in Go has to know about sync.
// Triggers only run while sync is enabled and stay quiet while a remote
// record is being applied (sync_applying has a row).
var syncMigration = func() string {
	var b strings.Builder
	b.WriteString(`
CREATE TABLE sync_clock (id INTEGER PRIMARY KEY CHECK (id = 1), v INTEGER NOT NULL);
INSERT INTO sync_clock (id, v) VALUES (1, 0);
INSERT INTO meta (key, value) VALUES ('device_id', lower(hex(randomblob(8)))) ON CONFLICT (key) DO NOTHING;
CREATE TABLE sync_applying (id INTEGER PRIMARY KEY CHECK (id = 1));

-- Latest known version of every synced item. base_* is the version this Mac
-- had seen when it last changed the item, so a receiver can tell an edit made
-- on top of its own state from a concurrent one.
CREATE TABLE sync_state (
	kind         TEXT NOT NULL,
	key          TEXT NOT NULL,
	version      INTEGER NOT NULL,
	device       TEXT NOT NULL,
	base_version INTEGER NOT NULL DEFAULT 0,
	base_device  TEXT NOT NULL DEFAULT '',
	pending      INTEGER NOT NULL DEFAULT 0,
	staged_seq   INTEGER NOT NULL DEFAULT 0, -- this Mac's record that last carried it
	PRIMARY KEY (kind, key)
);
CREATE INDEX sync_state_pending ON sync_state (pending) WHERE pending = 1;

-- Local events not uploaded yet.
CREATE TABLE sync_outbox_events (event_id INTEGER PRIMARY KEY);

-- Sealed records waiting for upload, in sequence order.
CREATE TABLE sync_outgoing (seq INTEGER PRIMARY KEY, data BLOB NOT NULL);

-- Other Macs: how far their log has been applied here.
CREATE TABLE sync_peers (
	device      TEXT PRIMARY KEY,
	name        TEXT NOT NULL DEFAULT '',
	seq         INTEGER NOT NULL DEFAULT 0,
	hash        TEXT NOT NULL DEFAULT '',
	last_change TEXT NOT NULL DEFAULT '',
	head_etag   TEXT NOT NULL DEFAULT ''
);

-- Values that lost a concurrent edit, still sealed with the master key.
CREATE TABLE sync_conflicts (
	id          INTEGER PRIMARY KEY,
	project     TEXT NOT NULL,
	environment TEXT NOT NULL,
	secret      TEXT NOT NULL,
	ciphertext  BLOB,
	hint        TEXT NOT NULL DEFAULT '',
	device      TEXT NOT NULL DEFAULT '',
	version     INTEGER NOT NULL DEFAULT 0,
	updated_at  TEXT NOT NULL DEFAULT '',
	reason      TEXT NOT NULL DEFAULT '',
	recorded_at TEXT NOT NULL
);

-- Events received from another Mac: "<device>:<its event id>".
ALTER TABLE events ADD COLUMN origin TEXT;
CREATE UNIQUE INDEX events_origin ON events (origin) WHERE origin IS NOT NULL;
`)
	const when = `WHEN EXISTS (SELECT 1 FROM meta WHERE key = 'sync_enabled') AND NOT EXISTS (SELECT 1 FROM sync_applying)`
	stamp := func(kind, key, extra string) string {
		return fmt.Sprintf(`
	INSERT INTO sync_state (kind, key, version, device, pending)
	SELECT '%s', k, (SELECT v FROM sync_clock), (SELECT value FROM meta WHERE key = 'device_id'), 1
	FROM (SELECT %s AS k) WHERE k IS NOT NULL%s
	ON CONFLICT (kind, key) DO UPDATE SET
		base_version = CASE WHEN pending = 1 THEN base_version ELSE version END,
		base_device = CASE WHEN pending = 1 THEN base_device ELSE device END,
		version = excluded.version, device = excluded.device, pending = 1;`, kind, key, extra)
	}
	const tick = `
	UPDATE sync_clock SET v = MAX(v + 1, CAST((julianday('now') - 2440587.5) * 86400000000.0 AS INTEGER));`
	trigger := func(name, event, table, body string) {
		fmt.Fprintf(&b, "CREATE TRIGGER %s AFTER %s ON %s %s\nBEGIN%s%s\nEND;\n", name, event, table, when, tick, body)
	}
	envKey := func(row string) string {
		return fmt.Sprintf(`(SELECT name FROM projects WHERE id = %[1]s.project_id) || '/' || %[1]s.name`, row)
	}
	secretKey := func(row string) string {
		return fmt.Sprintf(`(SELECT p.name || '/' || e.name FROM environments e JOIN projects p ON p.id = e.project_id WHERE e.id = %[1]s.environment_id) || '/' || %[1]s.name`, row)
	}
	trigger("sync_project_insert", "INSERT", "projects", stamp("project", "NEW.name", ""))
	trigger("sync_project_delete", "DELETE", "projects", stamp("project", "OLD.name", ""))
	trigger("sync_env_insert", "INSERT", "environments", stamp("env", envKey("NEW"), ""))
	trigger("sync_env_update", "UPDATE", "environments", stamp("env", envKey("NEW"), ""))
	trigger("sync_env_delete", "DELETE", "environments", stamp("env", envKey("OLD"), ""))
	trigger("sync_secret_insert", "INSERT", "secrets", stamp("secret", secretKey("NEW"), ""))
	trigger("sync_secret_update", "UPDATE", "secrets",
		stamp("secret", secretKey("NEW"), "")+stamp("secret", secretKey("OLD"), " AND OLD.name <> NEW.name"))
	trigger("sync_secret_delete", "DELETE", "secrets", stamp("secret", secretKey("OLD"), ""))
	fmt.Fprintf(&b, `CREATE TRIGGER sync_event_insert AFTER INSERT ON events %s AND NEW.origin IS NULL
BEGIN
	INSERT INTO sync_outbox_events (event_id) VALUES (NEW.id);
END;
`, when)
	return b.String()
}()

func migrate(db *sql.DB) error {
	// Begin before reading user_version. The DSN uses _txlock=immediate, so
	// this takes the write lock and a second process creating the same file
	// waits instead of applying migration 1 again.
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var version int
	if err := tx.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version > len(migrations) {
		return fmt.Errorf("database schema version %d is newer than this build supports (%d); upgrade mac-secrets", version, len(migrations))
	}
	if version == len(migrations) {
		return nil
	}
	for i := version; i < len(migrations); i++ {
		if _, err := tx.Exec(migrations[i]); err != nil {
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
	}
	if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, len(migrations))); err != nil {
		return err
	}
	return tx.Commit()
}
