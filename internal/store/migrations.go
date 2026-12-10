package store

import (
	"database/sql"
	"fmt"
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
}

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
