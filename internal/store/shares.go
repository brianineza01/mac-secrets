package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Share-link actions in the audit log. Values revealed for a share are also
// logged as secret.reveal with a "share ..." detail, atomically with approval.
const (
	ActionShareCreate  = "share.create"
	ActionShareRequest = "share.request"
	ActionShareFail    = "share.fail"
	ActionShareApprove = "share.approve"
	ActionShareDeny    = "share.deny"
	ActionShareDeliver = "share.deliver"
	ActionShareRevoke  = "share.revoke"
)

// MetaShareOrigin is the public origin `mac-secrets serve` last ran with;
// new links default to it.
const MetaShareOrigin = "share_origin"

// Request statuses. pending and approved expire; the rest are final.
const (
	RequestPending   = "pending"
	RequestApproved  = "approved"
	RequestDelivered = "delivered"
	RequestDenied    = "denied"
	RequestExpired   = "expired"
	RequestCanceled  = "canceled"
)

// Share states, derived when read.
const (
	ShareActive  = "active"
	ShareUsed    = "used"
	ShareExpired = "expired"
	ShareRevoked = "revoked"
)

const (
	// MaxShareFailures wrong passwords revoke a share.
	MaxShareFailures = 5
	// MaxPendingShareRequests bounds what one leaked link can queue.
	MaxPendingShareRequests = 3
	// ShareRequestTTL is how long a request waits for approval, and how long
	// an approved delivery waits for the recipient's browser to collect it.
	ShareRequestTTL = 15 * time.Minute
)

var (
	// ErrShareInactive covers unknown, expired, used and revoked shares
	// alike, so the public side learns nothing about which.
	ErrShareInactive = errors.New("this link is not valid, has expired or was already used")
	ErrShareBusy     = errors.New("too many requests are waiting for approval on this link; try again later")
	// ErrRequestClosed means the request was already decided or expired.
	ErrRequestClosed = errors.New("this request is no longer waiting for approval")
)

type Share struct {
	ID             string
	Env            Env
	Names          []string // nil for a whole-environment share
	WholeEnv       bool
	Label          string
	Origin         string
	CreatedAt      time.Time
	ExpiresAt      time.Time
	MaxUses        int
	Uses           int
	FailedAttempts int
	RevokedAt      *time.Time
	RevokeReason   string
	KeyID          string
	KeySealed      []byte
	Pending        int // pending requests; filled by reads
}

// State is active, used, expired or revoked at now.
func (s Share) State(now time.Time) string {
	switch {
	case s.RevokedAt != nil:
		return ShareRevoked
	case s.Uses >= s.MaxUses:
		return ShareUsed
	case !now.Before(s.ExpiresAt):
		return ShareExpired
	}
	return ShareActive
}

type ShareRequest struct {
	ID          string
	ShareID     string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	Requester   string
	ClientIP    string
	UserAgent   string
	PublicKey   []byte
	Code        string
	Status      string
	DecidedAt   *time.Time
	Names       []string // what was delivered; set on approval
	Envelope    []byte   // sealed to PublicKey; only while approved
	DeliveredAt *time.Time
}

func nullTime(ns sql.NullString) *time.Time {
	if !ns.Valid {
		return nil
	}
	t := parseTime(ns.String)
	return &t
}

func encodeNames(names []string) string {
	if names == nil {
		names = []string{}
	}
	b, _ := json.Marshal(names) // []string always encodes
	return string(b)
}

func decodeNames(text string) []string {
	var names []string
	if json.Unmarshal([]byte(text), &names) != nil || len(names) == 0 {
		return nil
	}
	return names
}

const shareSelect = `SELECT s.id, s.names, s.whole_env, s.label, s.origin, s.created_at, s.expires_at, s.max_uses, s.uses,
	s.failed_attempts, s.revoked_at, s.revoke_reason, s.key_id, s.key_sealed,
	(SELECT COUNT(*) FROM share_requests r WHERE r.share_id = s.id AND r.status = 'pending'),
	e.id, e.project_id, p.name, e.name, e.created_at, e.unlock_ttl_seconds,
	(SELECT COUNT(*) FROM secrets x WHERE x.environment_id = e.id AND x.deleted_at IS NULL)
	FROM shares s JOIN environments e ON e.id = s.environment_id JOIN projects p ON p.id = e.project_id`

func scanShare(sc interface{ Scan(...any) error }) (Share, error) {
	var sh Share
	var names, created, expires, envCreated string
	var revoked sql.NullString
	err := sc.Scan(&sh.ID, &names, &sh.WholeEnv, &sh.Label, &sh.Origin, &created, &expires, &sh.MaxUses, &sh.Uses,
		&sh.FailedAttempts, &revoked, &sh.RevokeReason, &sh.KeyID, &sh.KeySealed, &sh.Pending,
		&sh.Env.ID, &sh.Env.ProjectID, &sh.Env.Project, &sh.Env.Name, &envCreated, &sh.Env.UnlockTTLSeconds, &sh.Env.SecretCount)
	if err != nil {
		return sh, err
	}
	sh.Names = decodeNames(names)
	sh.CreatedAt, sh.ExpiresAt, sh.Env.CreatedAt = parseTime(created), parseTime(expires), parseTime(envCreated)
	sh.RevokedAt = nullTime(revoked)
	return sh, nil
}

const requestSelect = `SELECT id, share_id, created_at, expires_at, requester, client_ip, user_agent, public_key, code, status,
	decided_at, names, envelope, delivered_at FROM share_requests`

func scanRequest(sc interface{ Scan(...any) error }) (ShareRequest, error) {
	var r ShareRequest
	var created, expires, names string
	var decided, delivered sql.NullString
	err := sc.Scan(&r.ID, &r.ShareID, &created, &expires, &r.Requester, &r.ClientIP, &r.UserAgent, &r.PublicKey, &r.Code, &r.Status,
		&decided, &names, &r.Envelope, &delivered)
	if err != nil {
		return r, err
	}
	r.CreatedAt, r.ExpiresAt = parseTime(created), parseTime(expires)
	r.DecidedAt, r.DeliveredAt = nullTime(decided), nullTime(delivered)
	r.Names = decodeNames(names)
	return r, nil
}

type rowQuerier interface {
	QueryRow(string, ...any) *sql.Row
}

func getShare(q rowQuerier, id string) (Share, error) {
	sh, err := scanShare(q.QueryRow(shareSelect+` WHERE s.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return sh, fmt.Errorf("share %q: %w", id, ErrNotFound)
	}
	return sh, err
}

func getRequest(q rowQuerier, id string) (ShareRequest, error) {
	r, err := scanRequest(q.QueryRow(requestSelect+` WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return r, fmt.Errorf("share request %q: %w", id, ErrNotFound)
	}
	return r, err
}

// expireRequests closes waiting requests and uncollected deliveries whose
// time is up, wiping their envelopes, and cancels the waiting requests of
// shares that can no longer be used. Every share write runs it first.
func (s *Store) expireRequests(tx *sql.Tx) error {
	now := s.now()
	if _, err := tx.Exec(`UPDATE share_requests SET status = 'expired', envelope = NULL
		WHERE status IN ('pending', 'approved') AND expires_at <= ?`, now); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE share_requests SET status = 'canceled', decided_at = ?
		WHERE status = 'pending' AND share_id IN (SELECT id FROM shares WHERE revoked_at IS NOT NULL OR uses >= max_uses OR expires_at <= ?)`, now, now)
	return err
}

func (s *Store) logShare(tx *sql.Tx, action string, sh Share, detail string) error {
	return s.logEvent(tx, action, sh.Env.Project, sh.Env.Name, "", detail)
}

// shareDetail names the share in audit details: its id, plus the label.
func shareDetail(sh Share, rest ...string) string {
	parts := []string{"share " + sh.ID}
	if sh.Label != "" {
		parts[0] += fmt.Sprintf(" (%s)", sh.Label)
	}
	return strings.Join(append(parts, rest...), "; ")
}

// CreateShare stores a new share for env. Named secrets must exist now; a
// whole-environment share resolves its secrets when a request is approved.
func (s *Store) CreateShare(env Env, sh Share) error {
	if sh.ID == "" || sh.Origin == "" || sh.KeyID == "" || len(sh.KeySealed) == 0 || sh.MaxUses < 1 {
		return errors.New("incomplete share")
	}
	if sh.WholeEnv != (len(sh.Names) == 0) {
		return errors.New("a share names secrets or covers the whole environment")
	}
	return s.tx(func(tx *sql.Tx) error {
		if err := checkEnv(tx, env); err != nil {
			return err
		}
		for _, name := range sh.Names {
			var n int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM secrets WHERE environment_id = ? AND name = ? AND deleted_at IS NULL`, env.ID, name).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				return fmt.Errorf("secret %q in %s: %w", name, env.Path(), ErrNotFound)
			}
		}
		if _, err := tx.Exec(`INSERT INTO shares (id, environment_id, names, whole_env, label, origin, created_at, expires_at, max_uses, key_id, key_sealed)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			sh.ID, env.ID, encodeNames(sh.Names), sh.WholeEnv, sh.Label, sh.Origin, s.now(), formatTime(sh.ExpiresAt), sh.MaxUses, sh.KeyID, sh.KeySealed); err != nil {
			return err
		}
		sh.Env = env
		what := "whole environment"
		if !sh.WholeEnv {
			what = strings.Join(sh.Names, ", ")
		}
		return s.logShare(tx, ActionShareCreate, sh, shareDetail(sh, what, "expires "+formatTime(sh.ExpiresAt), fmt.Sprintf("uses %d", sh.MaxUses)))
	})
}

func (s *Store) GetShare(id string) (Share, error) { return getShare(s.db, id) }

// ListShares returns shares newest first; inactive ones only when all.
func (s *Store) ListShares(all bool) ([]Share, error) {
	rows, err := s.db.Query(shareSelect + ` ORDER BY s.created_at DESC, s.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Share
	now := s.Now()
	for rows.Next() {
		sh, err := scanShare(rows)
		if err != nil {
			return nil, err
		}
		if all || sh.State(now) == ShareActive {
			out = append(out, sh)
		}
	}
	return out, rows.Err()
}

// RevokeShare ends a share at once: waiting requests are canceled and
// uncollected deliveries wiped. Revoking an inactive share is a no-op.
func (s *Store) RevokeShare(id, reason string) (Share, error) {
	var sh Share
	err := s.tx(func(tx *sql.Tx) error {
		var err error
		if sh, err = getShare(tx, id); err != nil {
			return err
		}
		if sh.RevokedAt != nil {
			return nil
		}
		now := s.now()
		if _, err := tx.Exec(`UPDATE shares SET revoked_at = ?, revoke_reason = ? WHERE id = ?`, now, reason, id); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE share_requests SET status = 'canceled', decided_at = ?, envelope = NULL
			WHERE share_id = ? AND status IN ('pending', 'approved')`, now, id); err != nil {
			return err
		}
		t := parseTime(now)
		sh.RevokedAt, sh.RevokeReason, sh.Pending = &t, reason, 0
		return s.logShare(tx, ActionShareRevoke, sh, shareDetail(sh, reason))
	})
	return sh, err
}

// activeShare loads a share that can take a request right now.
func (s *Store) activeShare(tx *sql.Tx, id string) (Share, error) {
	sh, err := getShare(tx, id)
	if errors.Is(err, ErrNotFound) {
		return sh, ErrShareInactive
	}
	if err != nil {
		return sh, err
	}
	if sh.State(s.Now()) != ShareActive {
		return sh, ErrShareInactive
	}
	return sh, nil
}

// RecordShareFailure counts a wrong password. The share is revoked at
// MaxShareFailures; burned reports that.
func (s *Store) RecordShareFailure(id, clientIP string) (burned bool, err error) {
	err = s.tx(func(tx *sql.Tx) error {
		sh, err := s.activeShare(tx, id)
		if err != nil {
			return err
		}
		sh.FailedAttempts++
		if _, err := tx.Exec(`UPDATE shares SET failed_attempts = ? WHERE id = ?`, sh.FailedAttempts, id); err != nil {
			return err
		}
		if err := s.logShare(tx, ActionShareFail, sh, shareDetail(sh, "wrong password", "from "+clientIP)); err != nil {
			return err
		}
		if sh.FailedAttempts < MaxShareFailures {
			return nil
		}
		burned = true
		reason := "too many wrong passwords"
		now := s.now()
		if _, err := tx.Exec(`UPDATE shares SET revoked_at = ?, revoke_reason = ? WHERE id = ?`, now, reason, id); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE share_requests SET status = 'canceled', decided_at = ?, envelope = NULL
			WHERE share_id = ? AND status IN ('pending', 'approved')`, now, id); err != nil {
			return err
		}
		return s.logShare(tx, ActionShareRevoke, sh, shareDetail(sh, reason))
	})
	return burned, err
}

// CreateShareRequest queues a verified request for the owner's approval.
func (s *Store) CreateShareRequest(r ShareRequest) (ShareRequest, error) {
	err := s.tx(func(tx *sql.Tx) error {
		if err := s.expireRequests(tx); err != nil {
			return err
		}
		sh, err := s.activeShare(tx, r.ShareID)
		if err != nil {
			return err
		}
		if sh.Pending >= MaxPendingShareRequests {
			return ErrShareBusy
		}
		r.CreatedAt = s.Now().UTC()
		r.ExpiresAt = r.CreatedAt.Add(ShareRequestTTL)
		if r.ExpiresAt.After(sh.ExpiresAt) {
			r.ExpiresAt = sh.ExpiresAt
		}
		r.Status = RequestPending
		if _, err := tx.Exec(`INSERT INTO share_requests (id, share_id, created_at, expires_at, requester, client_ip, user_agent, public_key, code, status)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, r.ShareID, formatTime(r.CreatedAt), formatTime(r.ExpiresAt), r.Requester, r.ClientIP, r.UserAgent, r.PublicKey, r.Code, r.Status); err != nil {
			return err
		}
		return s.logShare(tx, ActionShareRequest, sh, shareDetail(sh, fmt.Sprintf("request %s from %q", r.ID, r.Requester), "code "+r.Code, "from "+r.ClientIP))
	})
	return r, err
}

// GetShareRequest returns a request with expiry applied.
func (s *Store) GetShareRequest(id string) (ShareRequest, error) {
	r, err := getRequest(s.db, id)
	if err == nil && (r.Status == RequestPending || r.Status == RequestApproved) && !s.Now().Before(r.ExpiresAt) {
		r.Status, r.Envelope = RequestExpired, nil
	}
	return r, err
}

// ShareRequestFilter narrows ListShareRequests.
type ShareRequestFilter struct {
	ShareID     string
	PendingOnly bool
	Limit       int // most recent N; 0 = all
}

// ListShareRequests returns requests newest first, expiry applied.
func (s *Store) ListShareRequests(f ShareRequestFilter) ([]ShareRequest, error) {
	q := requestSelect
	var where []string
	var args []any
	if f.ShareID != "" {
		where, args = append(where, "share_id = ?"), append(args, f.ShareID)
	}
	if f.PendingOnly {
		where, args = append(where, "status = 'pending' AND expires_at > ?"), append(args, s.now())
	}
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY created_at DESC, id"
	if f.Limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", f.Limit)
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ShareRequest
	now := s.Now()
	for rows.Next() {
		r, err := scanRequest(rows)
		if err != nil {
			return nil, err
		}
		if (r.Status == RequestPending || r.Status == RequestApproved) && !now.Before(r.ExpiresAt) {
			r.Status, r.Envelope = RequestExpired, nil
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// FindShare resolves a share id or a unique prefix of at least 4 characters.
func (s *Store) FindShare(prefix string) (Share, error) {
	id, err := s.findID(`SELECT id FROM shares WHERE substr(id, 1, ?) = ? LIMIT 2`, "share", prefix)
	if err != nil {
		return Share{}, err
	}
	return s.GetShare(id)
}

// FindShareRequest resolves a request id or a unique prefix.
func (s *Store) FindShareRequest(prefix string) (ShareRequest, error) {
	id, err := s.findID(`SELECT id FROM share_requests WHERE substr(id, 1, ?) = ? LIMIT 2`, "share request", prefix)
	if err != nil {
		return ShareRequest{}, err
	}
	return s.GetShareRequest(id)
}

func (s *Store) findID(query, what, prefix string) (string, error) {
	if len(prefix) < 4 {
		return "", fmt.Errorf("%s id %q is too short; use at least 4 characters", what, prefix)
	}
	rows, err := s.db.Query(query, len(prefix), prefix)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return "", err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	switch len(ids) {
	case 0:
		return "", fmt.Errorf("%s %q: %w", what, prefix, ErrNotFound)
	case 1:
		return ids[0], nil
	}
	return "", fmt.Errorf("%s id %q is ambiguous; use more characters", what, prefix)
}

// ApproveShareRequest records an approved delivery. It rechecks, inside one
// transaction, that the request still waits, the share is still usable and
// env is still the share's environment, then stores the envelope and logs
// the approval and one secret.reveal per name. Nothing is deliverable unless
// all of that commits.
func (s *Store) ApproveShareRequest(requestID string, env Env, names []string, envelope []byte) error {
	if len(envelope) == 0 {
		return errors.New("approval needs an envelope")
	}
	return s.tx(func(tx *sql.Tx) error {
		if err := s.expireRequests(tx); err != nil {
			return err
		}
		r, err := getRequest(tx, requestID)
		if err != nil {
			return err
		}
		if r.Status != RequestPending {
			return ErrRequestClosed
		}
		sh, err := s.activeShare(tx, r.ShareID)
		if err != nil {
			return err
		}
		if err := checkEnv(tx, env); err != nil {
			return err
		}
		if env.ID != sh.Env.ID {
			return errors.New("the share's environment changed; create a new link")
		}
		now := s.Now().UTC()
		expires := now.Add(ShareRequestTTL)
		if _, err := tx.Exec(`UPDATE share_requests SET status = 'approved', decided_at = ?, expires_at = ?, names = ?, envelope = ? WHERE id = ?`,
			formatTime(now), formatTime(expires), encodeNames(names), envelope, r.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE shares SET uses = uses + 1 WHERE id = ?`, sh.ID); err != nil {
			return err
		}
		to := fmt.Sprintf("request %s to %q", r.ID, r.Requester)
		if err := s.logShare(tx, ActionShareApprove, sh, shareDetail(sh, to, "code "+r.Code, fmt.Sprintf("%d secrets", len(names)))); err != nil {
			return err
		}
		for _, name := range names {
			if err := s.logEvent(tx, ActionSecretReveal, env.Project, env.Name, name, shareDetail(sh, to)); err != nil {
				return err
			}
		}
		// A share at its last use stops queuing; other waiters are canceled.
		return s.expireRequests(tx)
	})
}

// DenyShareRequest closes a waiting request without delivering anything.
func (s *Store) DenyShareRequest(requestID string) error {
	return s.tx(func(tx *sql.Tx) error {
		if err := s.expireRequests(tx); err != nil {
			return err
		}
		r, err := getRequest(tx, requestID)
		if err != nil {
			return err
		}
		if r.Status != RequestPending {
			return ErrRequestClosed
		}
		sh, err := getShare(tx, r.ShareID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE share_requests SET status = 'denied', decided_at = ? WHERE id = ?`, s.now(), r.ID); err != nil {
			return err
		}
		return s.logShare(tx, ActionShareDeny, sh, shareDetail(sh, fmt.Sprintf("request %s from %q", r.ID, r.Requester)))
	})
}

// CollectShareDelivery hands an approved envelope to the recipient once:
// the row moves to delivered and the envelope is wiped in the same
// transaction. Otherwise it reports the request's current status.
func (s *Store) CollectShareDelivery(shareID, requestID string) (ShareRequest, error) {
	var r ShareRequest
	err := s.tx(func(tx *sql.Tx) error {
		if err := s.expireRequests(tx); err != nil {
			return err
		}
		var err error
		r, err = getRequest(tx, requestID)
		if err != nil || r.ShareID != shareID {
			return fmt.Errorf("share request: %w", ErrNotFound)
		}
		if r.Status != RequestApproved || len(r.Envelope) == 0 {
			r.Envelope = nil
			return nil
		}
		sh, err := getShare(tx, shareID)
		if err != nil {
			return err
		}
		now := s.Now().UTC()
		if _, err := tx.Exec(`UPDATE share_requests SET status = 'delivered', delivered_at = ?, envelope = NULL WHERE id = ?`, formatTime(now), r.ID); err != nil {
			return err
		}
		r.Status, r.DeliveredAt = RequestDelivered, &now
		return s.logShare(tx, ActionShareDeliver, sh, shareDetail(sh, fmt.Sprintf("request %s to %q", r.ID, r.Requester), "from "+r.ClientIP))
	})
	return r, err
}
