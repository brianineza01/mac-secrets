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
	env              int64 // only set by activeGrants
	granted, expires string
	revoked          sql.NullString
	mac              []byte
}

// revokeActive revokes every active grant of an environment. It also blanks the
// grant's MAC, not just stamps revoked_at: revoked_at is plain data, so
// otherwise anyone able to write the database file could run
// UPDATE unlocks SET revoked_at = NULL and bring a locked environment back
// without Touch ID, the MAC of the old grant still being valid. With the MAC
// gone, no database edit can revive a revoked grant; only a fresh
// authenticated grant is accepted. secure_delete overwrites the old MAC bytes
// in the page, and the callers' checkpoint clears them from the WAL.
func revokeActive(x execer, envID int64, at string) error {
	_, err := x.Exec(`UPDATE unlocks SET revoked_at=?, mac=X'' WHERE environment_id=? AND revoked_at IS NULL`, at, envID)
	return err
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
	ttl, err := checkEnvRow(tx, e)
	if err != nil {
		return err
	}
	if ttl != e.UnlockTTLSeconds {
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
	return s.txWipe(func(tx *sql.Tx) error {
		if err := checkedPolicy(tx, e); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE environments SET unlock_ttl_seconds=? WHERE id=?`, seconds, e.ID); err != nil {
			return err
		}
		if err := revokeActive(tx, e.ID, s.now()); err != nil {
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
	if err := revokeActive(tx, e.ID, formatTime(start)); err != nil {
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
	return end, s.logEvent(tx, ActionEnvUnlock, e.Project, e.Name, "", detail)
}

func (s *Store) GrantUnlock(e Env, a UnlockAuth, seconds int, purpose string) (time.Time, error) {
	var end time.Time
	err := s.txWipe(func(tx *sql.Tx) error {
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
	run := s.tx
	if grantSeconds > 0 {
		run = s.txWipe // a new grant revokes the previous one
	}
	return run(func(tx *sql.Tx) error {
		if err := checkedPolicy(tx, e); err != nil {
			return err
		}
		detail := purpose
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
		}
		if len(names) == 0 {
			return nil
		}
		ev, err := eventStmt(tx)
		if err != nil {
			return err
		}
		defer ev.Close()
		for _, name := range names {
			if err := s.logEventStmt(ev, ActionSecretReveal, e.Project, e.Name, name, detail); err != nil {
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
	err := s.txWipe(func(tx *sql.Tx) error {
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
			if err := revokeActive(tx, e.ID, s.now()); err != nil {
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

// UnlockGrant is an unlock grant row that has not been revoked. Nothing here
// is verified: the MAC has to be checked against the current policy before a
// grant counts (see UnlockStates).
type UnlockGrant struct {
	ID        int64
	EnvID     int64
	GrantedAt string
	ExpiresAt string
	MAC       []byte
}

// activeGrants loads the unrevoked grants of envIDs, a chunk of environments
// per query, served by the partial index on active grants.
func activeGrants(q querier, envIDs []int64) (map[int64][]unlockGrant, error) {
	out := make(map[int64][]unlockGrant, len(envIDs))
	for start := 0; start < len(envIDs); start += nameChunk {
		chunk := envIDs[start:min(start+nameChunk, len(envIDs))]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		rows, err := q.Query(`SELECT id, environment_id, granted_at, expires_at, revoked_at, mac FROM unlocks WHERE revoked_at IS NULL AND environment_id IN (?`+strings.Repeat(",?", len(chunk)-1)+`) ORDER BY id`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var g unlockGrant
			if err := rows.Scan(&g.id, &g.env, &g.granted, &g.expires, &g.revoked, &g.mac); err != nil {
				rows.Close()
				return nil, err
			}
			out[g.env] = append(out[g.env], g)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ActiveGrantsByEnv returns the unrevoked grants of every environment in
// envIDs, keyed by environment id, in about len(envIDs)/500 queries instead of
// one per environment. The grants are unverified.
func (s *Store) ActiveGrantsByEnv(envIDs []int64) (map[int64][]UnlockGrant, error) {
	grants, err := activeGrants(s.db, envIDs)
	if err != nil {
		return nil, err
	}
	out := make(map[int64][]UnlockGrant, len(grants))
	for id, list := range grants {
		for _, g := range list {
			out[id] = append(out[id], UnlockGrant{ID: g.id, EnvID: g.env, GrantedAt: g.granted, ExpiresAt: g.expires, MAC: g.mac})
		}
	}
	return out, nil
}

// UnlockState is one environment's current row and when its verified unlock
// grant ends.
type UnlockState struct {
	Env   Env        // the live row: current policy and active secret count
	Until *time.Time // nil when locked, or when the policy is "always"
}

// UnlockStates is UnlockedUntil for many environments at once: one query for
// the live rows, one for their active grants, and a single call to auth for
// the whole batch. auth is called at most once, and only when some
// environment has a timed policy; the key it returns is used for every MAC
// check. A nil auth, or one returning a zero UnlockAuth (no master key yet),
// leaves every timed environment locked. A handle that no longer matches its
// live row (removed, or replaced by a namesake) fails the whole call with
// ErrNotFound, as UnlockedUntil does. The result is keyed by environment id.
func (s *Store) UnlockStates(envs []Env, auth func() (UnlockAuth, error)) (map[int64]UnlockState, error) {
	ids := make([]int64, 0, len(envs))
	seen := make(map[int64]struct{}, len(envs))
	for _, e := range envs {
		if _, dup := seen[e.ID]; !dup {
			seen[e.ID] = struct{}{}
			ids = append(ids, e.ID)
		}
	}
	live := make(map[int64]Env, len(ids))
	for start := 0; start < len(ids); start += nameChunk {
		chunk := ids[start:min(start+nameChunk, len(ids))]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		rows, err := s.queryEnvs(s.db, ` WHERE e.id IN (?`+strings.Repeat(",?", len(chunk)-1)+`)`, args...)
		if err != nil {
			return nil, err
		}
		for _, e := range rows {
			live[e.ID] = e
		}
	}
	out := make(map[int64]UnlockState, len(ids))
	var timed []int64
	for _, h := range envs {
		if _, done := out[h.ID]; done {
			continue
		}
		cur, ok := live[h.ID]
		if !ok || cur.ProjectID != h.ProjectID || cur.Project != h.Project || cur.Name != h.Name || !cur.CreatedAt.Equal(h.CreatedAt) {
			return nil, fmt.Errorf("environment %q: %w", h.Path(), ErrNotFound)
		}
		out[h.ID] = UnlockState{Env: cur}
		if cur.UnlockTTLSeconds != 0 {
			timed = append(timed, cur.ID)
		}
	}
	if len(timed) == 0 {
		return out, nil
	}
	var a UnlockAuth
	if auth != nil {
		var err error
		if a, err = auth(); err != nil {
			return nil, err
		}
	}
	grants, err := activeGrants(s.db, timed)
	if err != nil {
		return nil, err
	}
	now := s.Now()
	for _, id := range timed {
		st := out[id]
		for _, g := range grants[id] {
			if a.valid(st.Env, g, now) {
				end := parseTime(g.expires)
				if st.Until == nil || end.After(*st.Until) {
					st.Until = &end
				}
			}
		}
		out[id] = st
	}
	return out, nil
}
