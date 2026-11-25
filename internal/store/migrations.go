package store

import (
	"database/sql"
	"fmt"
)

// migrations are applied in order; PRAGMA user_version records how many ran.
//
// Reserved numbers for features developed in parallel (keep this order when
// merging; never renumber a migration that has shipped):
//
//	3: remote access (passkeys, devices, enrollment links, remote-enabled environments)
//	4: share links (shares, share_requests)
//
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
	// 3: remote access. Every row that grants access carries an HMAC under a
	// subkey of the Keychain master key, so editing the database cannot add a
	// passkey, a device, an enrollment link or a remote-enabled environment.
	`
CREATE TABLE remote_envs (
	environment_id INTEGER PRIMARY KEY REFERENCES environments(id) ON DELETE CASCADE,
	enabled_at TEXT NOT NULL,
	mac BLOB NOT NULL
);
CREATE TABLE enrollments (
	id INTEGER PRIMARY KEY,
	kind TEXT NOT NULL CHECK (kind IN ('passkey', 'device')),
	token_hash BLOB NOT NULL UNIQUE,
	name TEXT NOT NULL,
	scopes TEXT NOT NULL DEFAULT '[]',
	device_ttl_seconds INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	used_at TEXT,
	mac BLOB NOT NULL
);
CREATE TABLE passkeys (
	id INTEGER PRIMARY KEY,
	credential_id BLOB NOT NULL UNIQUE,
	name TEXT NOT NULL,
	rp_id TEXT NOT NULL,
	public_key BLOB NOT NULL,
	credential TEXT NOT NULL,
	prf INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	last_used_at TEXT,
	revoked_at TEXT,
	mac BLOB NOT NULL
);
CREATE TABLE devices (
	id INTEGER PRIMARY KEY,
	name TEXT NOT NULL,
	public_key BLOB NOT NULL UNIQUE,
	enc_key BLOB NOT NULL,
	scopes TEXT NOT NULL,
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	last_used_at TEXT,
	revoked_at TEXT,
	mac BLOB NOT NULL
);
`,
	// 4: share links. key_sealed is the share key (derived from the link
	// secret and password) sealed with the master key; the link secret and
	// password themselves are never stored. names is a JSON array, empty for
	// a whole-environment share. A request's envelope is sealed to the
	// recipient's key and wiped once delivered or expired.
	`
CREATE TABLE shares (
	id              TEXT PRIMARY KEY,
	environment_id  INTEGER NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
	names           TEXT NOT NULL DEFAULT '[]',
	whole_env       INTEGER NOT NULL DEFAULT 0,
	label           TEXT NOT NULL DEFAULT '',
	origin          TEXT NOT NULL,
	created_at      TEXT NOT NULL,
	expires_at      TEXT NOT NULL,
	max_uses        INTEGER NOT NULL DEFAULT 1,
	uses            INTEGER NOT NULL DEFAULT 0,
	failed_attempts INTEGER NOT NULL DEFAULT 0,
	revoked_at      TEXT,
	revoke_reason   TEXT NOT NULL DEFAULT '',
	key_id          TEXT NOT NULL,
	key_sealed      BLOB NOT NULL
);
CREATE INDEX shares_environment ON shares(environment_id);
CREATE TABLE share_requests (
	id           TEXT PRIMARY KEY,
	share_id     TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
	created_at   TEXT NOT NULL,
	expires_at   TEXT NOT NULL,
	requester    TEXT NOT NULL DEFAULT '',
	client_ip    TEXT NOT NULL DEFAULT '',
	user_agent   TEXT NOT NULL DEFAULT '',
	public_key   BLOB NOT NULL,
	code         TEXT NOT NULL,
	status       TEXT NOT NULL,
	decided_at   TEXT,
	names        TEXT NOT NULL DEFAULT '[]',
	envelope     BLOB,
	delivered_at TEXT
);
CREATE INDEX share_requests_share ON share_requests(share_id);
CREATE INDEX share_requests_status ON share_requests(status);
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
