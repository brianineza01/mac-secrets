package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// AWSSSOBinding stores non-secret per-environment AWS IAM Identity Center
// binding metadata in the vault.
type AWSSSOBinding struct {
	EnvID       int64
	Project     string
	Env         string
	SessionName string
	StartURL    string
	SSORegion   string
	AccountID   string
	RoleName    string
	Region      string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// LocalAWSSSOSession stores encrypted OIDC client and OAuth session tokens in
// the strictly device-local local_aws_sso_sessions table. Never synced across Macs.
type LocalAWSSSOSession struct {
	SessionName           string
	StartURL              string
	SSORegion             string
	ClientSecretExpiresAt time.Time
	AccessExpiresAt       time.Time
	Ciphertext            []byte
	UpdatedAt             time.Time
}

// LocalAWSSSOSTSCache stores encrypted short-lived STS credentials in the
// strictly device-local local_aws_sso_sts_cache table. Never synced across Macs.
type LocalAWSSSOSTSCache struct {
	SessionName string
	AccountID   string
	RoleName    string
	ExpiresAt   time.Time
	Ciphertext  []byte
	UpdatedAt   time.Time
}

const awsSSOBindingSelect = `SELECT b.environment_id, p.name, e.name, b.session_name, b.start_url, b.sso_region, b.account_id, b.role_name, b.region, b.created_at, b.updated_at
	FROM aws_sso_bindings b
	JOIN environments e ON e.id = b.environment_id
	JOIN projects p ON p.id = e.project_id`

func scanAWSSSOBinding(sc interface{ Scan(...any) error }) (AWSSSOBinding, error) {
	var b AWSSSOBinding
	var created, updated string
	err := sc.Scan(&b.EnvID, &b.Project, &b.Env, &b.SessionName, &b.StartURL, &b.SSORegion, &b.AccountID, &b.RoleName, &b.Region, &created, &updated)
	b.CreatedAt, b.UpdatedAt = parseTime(created), parseTime(updated)
	return b, err
}

// SetAWSSSOBinding creates or replaces an environment's AWS SSO binding.
func (s *Store) SetAWSSSOBinding(env Env, b AWSSSOBinding) error {
	if !ValidName(b.SessionName) {
		return fmt.Errorf("invalid AWS SSO session name %q: use letters, digits, dots, dashes and underscores", b.SessionName)
	}
	return s.tx(func(tx *sql.Tx) error {
		if err := checkEnv(tx, env); err != nil {
			return err
		}
		now := s.now()
		_, err := tx.Exec(`INSERT INTO aws_sso_bindings (environment_id, session_name, start_url, sso_region, account_id, role_name, region, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (environment_id) DO UPDATE SET
				session_name = excluded.session_name,
				start_url = excluded.start_url,
				sso_region = excluded.sso_region,
				account_id = excluded.account_id,
				role_name = excluded.role_name,
				region = excluded.region,
				updated_at = excluded.updated_at`,
			env.ID, b.SessionName, b.StartURL, b.SSORegion, b.AccountID, b.RoleName, b.Region, now, now)
		if err != nil {
			return err
		}
		detail := fmt.Sprintf("session=%s account=%s role=%s region=%s", b.SessionName, b.AccountID, b.RoleName, b.Region)
		return s.logEvent(tx, ActionAWSSSOBind, env.Project, env.Name, "", detail)
	})
}

// GetAWSSSOBinding returns the AWS SSO binding for env, or ErrNotFound.
func (s *Store) GetAWSSSOBinding(env Env) (AWSSSOBinding, error) {
	b, err := scanAWSSSOBinding(s.db.QueryRow(awsSSOBindingSelect+` WHERE b.environment_id = ?`, env.ID))
	if errors.Is(err, sql.ErrNoRows) {
		return b, fmt.Errorf("AWS SSO binding for %s: %w", env.Path(), ErrNotFound)
	}
	return b, err
}

// ListAWSSSOBindings returns every AWS SSO binding ordered by project and environment.
func (s *Store) ListAWSSSOBindings() ([]AWSSSOBinding, error) {
	rows, err := s.db.Query(awsSSOBindingSelect + ` ORDER BY p.name, e.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AWSSSOBinding
	for rows.Next() {
		b, err := scanAWSSSOBinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// DeleteAWSSSOBinding removes the AWS SSO binding for env, or returns ErrNotFound.
func (s *Store) DeleteAWSSSOBinding(env Env) error {
	return s.tx(func(tx *sql.Tx) error {
		if err := checkEnv(tx, env); err != nil {
			return err
		}
		var sessionName string
		err := tx.QueryRow(`SELECT session_name FROM aws_sso_bindings WHERE environment_id = ?`, env.ID).Scan(&sessionName)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("AWS SSO binding for %s: %w", env.Path(), ErrNotFound)
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM aws_sso_bindings WHERE environment_id = ?`, env.ID); err != nil {
			return err
		}
		return s.logEvent(tx, ActionAWSSSOUnbind, env.Project, env.Name, "", "session="+sessionName)
	})
}

// SaveLocalAWSSSOSession upserts an encrypted device-local AWS SSO session.
// When clearSTSCache is true (on fresh login), cached STS entries for the
// session are cleared and an aws_sso.login audit event is recorded.
func (s *Store) SaveLocalAWSSSOSession(sess LocalAWSSSOSession, clearSTSCache, logLogin bool) error {
	if !ValidName(sess.SessionName) {
		return fmt.Errorf("invalid AWS SSO session name %q: use letters, digits, dots, dashes and underscores", sess.SessionName)
	}
	return s.tx(func(tx *sql.Tx) error {
		now := s.now()
		_, err := tx.Exec(`INSERT INTO local_aws_sso_sessions
			(session_name, start_url, sso_region, client_secret_expires_at, access_expires_at, ciphertext, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (session_name) DO UPDATE SET
				start_url = excluded.start_url,
				sso_region = excluded.sso_region,
				client_secret_expires_at = excluded.client_secret_expires_at,
				access_expires_at = excluded.access_expires_at,
				ciphertext = excluded.ciphertext,
				updated_at = excluded.updated_at`,
			sess.SessionName, sess.StartURL, sess.SSORegion,
			formatTime(sess.ClientSecretExpiresAt), formatTime(sess.AccessExpiresAt),
			sess.Ciphertext, now)
		if err != nil {
			return err
		}
		if clearSTSCache {
			if _, err := tx.Exec(`DELETE FROM local_aws_sso_sts_cache WHERE session_name = ?`, sess.SessionName); err != nil {
				return err
			}
			// Keep existing bindings' non-secret portal metadata in sync on re-login.
			if _, err := tx.Exec(`UPDATE aws_sso_bindings SET start_url = ?, sso_region = ?, updated_at = ? WHERE session_name = ?`,
				sess.StartURL, sess.SSORegion, now, sess.SessionName); err != nil {
				return err
			}
		}
		if logLogin {
			detail := fmt.Sprintf("session=%s region=%s start_url=%s", sess.SessionName, sess.SSORegion, sess.StartURL)
			return s.logEvent(tx, ActionAWSSSOLogin, "", "", "", detail)
		}
		return nil
	})
}

func scanLocalAWSSSOSession(sc interface{ Scan(...any) error }) (LocalAWSSSOSession, error) {
	var sess LocalAWSSSOSession
	var clientExp, accessExp, updated string
	err := sc.Scan(&sess.SessionName, &sess.StartURL, &sess.SSORegion, &clientExp, &accessExp, &sess.Ciphertext, &updated)
	sess.ClientSecretExpiresAt = parseTime(clientExp)
	sess.AccessExpiresAt = parseTime(accessExp)
	sess.UpdatedAt = parseTime(updated)
	return sess, err
}

// GetLocalAWSSSOSession fetches a device-local AWS SSO session, or ErrNotFound.
func (s *Store) GetLocalAWSSSOSession(sessionName string) (LocalAWSSSOSession, error) {
	sess, err := scanLocalAWSSSOSession(s.db.QueryRow(`SELECT session_name, start_url, sso_region, client_secret_expires_at, access_expires_at, ciphertext, updated_at
		FROM local_aws_sso_sessions WHERE session_name = ?`, sessionName))
	if errors.Is(err, sql.ErrNoRows) {
		return sess, fmt.Errorf("AWS SSO session %q: %w", sessionName, ErrNotFound)
	}
	return sess, err
}

// ListLocalAWSSSOSessions returns all device-local AWS SSO sessions ordered by name.
func (s *Store) ListLocalAWSSSOSessions() ([]LocalAWSSSOSession, error) {
	rows, err := s.db.Query(`SELECT session_name, start_url, sso_region, client_secret_expires_at, access_expires_at, ciphertext, updated_at
		FROM local_aws_sso_sessions ORDER BY session_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LocalAWSSSOSession
	for rows.Next() {
		sess, err := scanLocalAWSSSOSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

// SaveLocalAWSSSOSTSCache upserts an encrypted device-local STS cache entry.
func (s *Store) SaveLocalAWSSSOSTSCache(entry LocalAWSSSOSTSCache) error {
	return s.tx(func(tx *sql.Tx) error {
		now := s.now()
		_, err := tx.Exec(`INSERT INTO local_aws_sso_sts_cache
			(session_name, account_id, role_name, expires_at, ciphertext, updated_at)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT (session_name, account_id, role_name) DO UPDATE SET
				expires_at = excluded.expires_at,
				ciphertext = excluded.ciphertext,
				updated_at = excluded.updated_at`,
			entry.SessionName, entry.AccountID, entry.RoleName, formatTime(entry.ExpiresAt), entry.Ciphertext, now)
		return err
	})
}

// GetLocalAWSSSOSTSCache fetches a device-local STS cache entry, or ErrNotFound.
func (s *Store) GetLocalAWSSSOSTSCache(sessionName, accountID, roleName string) (LocalAWSSSOSTSCache, error) {
	var e LocalAWSSSOSTSCache
	var expires, updated string
	err := s.db.QueryRow(`SELECT session_name, account_id, role_name, expires_at, ciphertext, updated_at
		FROM local_aws_sso_sts_cache WHERE session_name = ? AND account_id = ? AND role_name = ?`,
		sessionName, accountID, roleName).Scan(&e.SessionName, &e.AccountID, &e.RoleName, &expires, &e.Ciphertext, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return e, fmt.Errorf("AWS SSO STS cache for %s/%s/%s: %w", sessionName, accountID, roleName, ErrNotFound)
	}
	e.ExpiresAt = parseTime(expires)
	e.UpdatedAt = parseTime(updated)
	return e, err
}

// RecordRunReveal atomically enforces the environment's unlock policy, grants
// any timed unlock, logs secret reveals, and logs an optional AWS SSO access event.
func (s *Store) RecordRunReveal(e Env, a UnlockAuth, secretNames []string, awsDetail string, purpose string, authenticated bool, grantSeconds int) error {
	return s.tx(func(tx *sql.Tx) error {
		if err := checkedPolicy(tx, e); err != nil {
			return err
		}
		detail, how := purpose, "prompt"
		unlocked := false
		if grantSeconds > 0 {
			if !authenticated {
				return errors.New("unlock requires authentication")
			}
			if _, err := s.grantUnlock(tx, e, a, grantSeconds, purpose); err != nil {
				return err
			}
		} else if !authenticated {
			until, err := unlockedUntil(tx, e, a, s.Now())
			if err != nil {
				return err
			}
			if until == nil {
				return errors.New("environment locked during read; retry")
			}
			detail += " (unlocked)"
			how = "unlock"
			unlocked = true
		}
		for _, name := range secretNames {
			if err := s.logEventAuth(tx, ActionSecretReveal, e.Project, e.Name, name, detail, how); err != nil {
				return err
			}
		}
		if awsDetail != "" {
			evDetail := purpose + " (" + awsDetail + ")"
			if unlocked {
				evDetail = purpose + " (" + awsDetail + ", unlocked)"
			}
			if err := s.logEventAuth(tx, ActionAWSSSOAccess, e.Project, e.Name, "", evDetail, how); err != nil {
				return err
			}
		}
		return nil
	})
}
