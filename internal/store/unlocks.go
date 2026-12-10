package store

import (
	"crypto/hmac"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/brianineza/mac-secrets/internal/crypto"
)

// DefaultUnlockSeconds is the duration "timed" stands for (owner decision: 4 hours).
const DefaultUnlockSeconds = 4 * 60 * 60

// ParseUnlockPolicy accepts always, timed (DefaultUnlockSeconds) or a whole
// number of seconds from 1m to 24h.
func ParseUnlockPolicy(raw string) (int, error) {
	switch raw {
	case "always":
		return 0, nil
	case "timed":
		return DefaultUnlockSeconds, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < time.Minute || d > 24*time.Hour || d%time.Second != 0 {
		return 0, errors.New("unlock policy must be always, timed (4h), or a duration between 1m and 24h in whole seconds")
	}
	return int(d / time.Second), nil
}

func FormatUnlockPolicy(seconds int) string {
	if seconds == 0 {
		return "always"
	}
	s := (time.Duration(seconds) * time.Second).String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

func validTTL(seconds int) bool { return seconds == 0 || seconds >= 60 && seconds <= 86400 }

// UnlockAuth holds only the derived HMAC key, never the encryption key.
type UnlockAuth struct {
	KeyID string
	Key   []byte
}

type unlockGrant struct {
	id               int64
	granted, expires string
	revoked          sql.NullString
	mac              []byte
}

func (a UnlockAuth) mac(e Env, g unlockGrant) []byte {
	return crypto.UnlockMAC(a.Key, a.KeyID, strconv.FormatInt(g.id, 10), strconv.FormatInt(e.ID, 10), e.Project, e.Name, g.granted, g.expires)
}

func (a UnlockAuth) valid(e Env, g unlockGrant, now time.Time) bool {
	if len(a.Key) != 32 || a.KeyID == "" || !validTTL(e.UnlockTTLSeconds) || e.UnlockTTLSeconds == 0 || g.revoked.Valid {
		return false
	}
	start, err := time.Parse(time.RFC3339Nano, g.granted)
	if err != nil {
		return false
	}
	end, err := time.Parse(time.RFC3339Nano, g.expires)
	if err != nil || !end.After(start) || now.Before(start) || !now.Before(end) || end.Sub(start) > time.Duration(e.UnlockTTLSeconds)*time.Second {
		return false
	}
	return hmac.Equal(a.mac(e, g), g.mac)
}

type querier interface {
	Query(string, ...any) (*sql.Rows, error)
}

func unlockedUntil(q querier, e Env, a UnlockAuth, now time.Time) (*time.Time, error) {
	rows, err := q.Query(`SELECT id, granted_at, expires_at, revoked_at, mac FROM unlocks WHERE environment_id=? AND revoked_at IS NULL`, e.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var until *time.Time
	for rows.Next() {
		var g unlockGrant
		if err := rows.Scan(&g.id, &g.granted, &g.expires, &g.revoked, &g.mac); err != nil {
			return nil, err
		}
		if a.valid(e, g, now) {
			end := parseTime(g.expires)
			if until == nil || end.After(*until) {
				until = &end
			}
		}
	}
	return until, rows.Err()
}

// UnlockedUntil verifies the grant against the CURRENT policy, without auth.
func (s *Store) UnlockedUntil(env Env, a UnlockAuth) (*time.Time, error) {
	e, err := s.GetEnv(env.Project, env.Name)
	if err != nil {
		return nil, err
	}
	if e.ID != env.ID || e.ProjectID != env.ProjectID || !e.CreatedAt.Equal(env.CreatedAt) {
		return nil, ErrNotFound
	}
	return unlockedUntil(s.db, e, a, s.Now())
}

// checkedPolicy rejects identity or policy changes while an auth sheet was open.
func checkedPolicy(tx *sql.Tx, e Env) error {
	if err := checkEnv(tx, e); err != nil {
		return err
	}
	var ttl int
	var created string
	if err := tx.QueryRow(`SELECT unlock_ttl_seconds, created_at FROM environments WHERE id=?`, e.ID).Scan(&ttl, &created); err != nil {
		return err
	}
	if ttl != e.UnlockTTLSeconds || !parseTime(created).Equal(e.CreatedAt) {
		return errors.New("environment or unlock policy changed; retry")
	}
	if !validTTL(ttl) {
		return errors.New("invalid unlock policy")
	}
	return nil
}

func (s *Store) SetUnlockPolicy(e Env, seconds int) error {
	if !validTTL(seconds) {
		return errors.New("unlock duration must be between 1m and 24h")
	}
	return s.tx(func(tx *sql.Tx) error {
		if err := checkedPolicy(tx, e); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE environments SET unlock_ttl_seconds=? WHERE id=?`, seconds, e.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE unlocks SET revoked_at=? WHERE environment_id=? AND revoked_at IS NULL`, s.now(), e.ID); err != nil {
			return err
		}
		return s.logEvent(tx, ActionEnvPolicy, e.Project, e.Name, "", FormatUnlockPolicy(e.UnlockTTLSeconds)+" -> "+FormatUnlockPolicy(seconds))
	})
}

func (s *Store) grantUnlock(tx *sql.Tx, e Env, a UnlockAuth, seconds int, purpose string) (time.Time, error) {
	if len(a.Key) != 32 || a.KeyID == "" || seconds < 60 || seconds > e.UnlockTTLSeconds {
		return time.Time{}, errors.New("unlock duration exceeds the policy or is less than 1m")
	}
	// Timestamp after authentication, retaining the store's microsecond precision.
	start := parseTime(s.now())
	end := start.Add(time.Duration(seconds) * time.Second)
	if _, err := tx.Exec(`UPDATE unlocks SET revoked_at=? WHERE environment_id=? AND revoked_at IS NULL`, formatTime(start), e.ID); err != nil {
		return time.Time{}, err
	}
	g := unlockGrant{granted: formatTime(start), expires: formatTime(end)}
	res, err := tx.Exec(`INSERT INTO unlocks(environment_id, granted_at, expires_at, reason, mac) VALUES (?, ?, ?, ?, ?)`, e.ID, g.granted, g.expires, purpose, []byte{})
	if err != nil {
		return time.Time{}, err
	}
	g.id, err = res.LastInsertId()
	if err != nil {
		return time.Time{}, err
	}
	if _, err := tx.Exec(`UPDATE unlocks SET mac=? WHERE id=?`, a.mac(e, g), g.id); err != nil {
		return time.Time{}, err
	}
	detail := fmt.Sprintf("until %s, requested by %s", end.Local().Format(time.RFC3339), purpose)
	// A grant only ever follows a successful owner prompt.
	return end, s.logEventAuth(tx, ActionEnvUnlock, e.Project, e.Name, "", detail, "prompt")
}

func (s *Store) GrantUnlock(e Env, a UnlockAuth, seconds int, purpose string) (time.Time, error) {
	var end time.Time
	err := s.tx(func(tx *sql.Tx) error {
		if err := checkedPolicy(tx, e); err != nil {
			return err
		}
		var err error
		end, err = s.grantUnlock(tx, e, a, seconds, purpose)
		return err
	})
	return end, err
}

// RecordReveal rechecks authorization at the commit boundary. New grants and
// all reveal audit events are atomic; errors never authorize plaintext output.
func (s *Store) RecordReveal(e Env, a UnlockAuth, names []string, purpose string, authenticated bool, grantSeconds int) error {
	return s.tx(func(tx *sql.Tx) error {
		if err := checkedPolicy(tx, e); err != nil {
			return err
		}
		detail, how := purpose, "prompt"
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
		}
		for _, name := range names {
			if err := s.logEventAuth(tx, ActionSecretReveal, e.Project, e.Name, name, detail, how); err != nil {
				return err
			}
		}
		return nil
	})
}

// Lock revokes every grant in the selection, including malformed grants. Only
// environments with a currently valid grant get an env.lock audit event.
func (s *Store) Lock(env *Env, a UnlockAuth) ([]string, error) {
	locked := []string{}
	err := s.tx(func(tx *sql.Tx) error {
		q := envSelect
		var args []any
		if env != nil {
			if err := checkEnv(tx, *env); err != nil {
				return err
			}
			q += ` WHERE e.id=?`
			args = append(args, env.ID)
		}
		rows, err := tx.Query(q+` ORDER BY p.name, e.name`, args...)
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
			until, err := unlockedUntil(tx, e, a, s.Now())
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE unlocks SET revoked_at=? WHERE environment_id=? AND revoked_at IS NULL`, s.now(), e.ID); err != nil {
				return err
			}
			if until != nil {
				if err := s.logEvent(tx, ActionEnvLock, e.Project, e.Name, "", ""); err != nil {
					return err
				}
				locked = append(locked, e.Path())
			}
		}
		return nil
	})
	return locked, err
}
