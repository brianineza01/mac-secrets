package store

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Sync meta keys. Connection settings live in meta too (see vaultsync); the
// secrets that open the bucket and the records live in the Keychain.
const (
	MetaDeviceID    = "device_id"
	MetaSyncEnabled = "sync_enabled"
	// MetaSyncDeviceName is this Mac's display name in other Macs' views.
	MetaSyncDeviceName = "sync_device_name"
	metaSyncSeq        = "sync_seq"
	metaSyncHash       = "sync_last_hash"
)

// Kinds of synced items.
const (
	SyncProject = "project"
	SyncEnv     = "env"
	SyncSecret  = "secret"
)

// ConflictRetention is how long a value that lost a concurrent edit is kept.
const ConflictRetention = 30 * 24 * time.Hour

// SyncItem is the full current state of one project, environment or secret,
// stamped with the version of its latest change. Keys are "project",
// "project/env" and "project/env/NAME". Ciphertext stays sealed with the
// master key; the sync layer never sees plaintext.
type SyncItem struct {
	Kind        string `json:"kind"`
	Key         string `json:"key"`
	Version     int64  `json:"v"`
	Device      string `json:"d"`
	BaseVersion int64  `json:"bv,omitempty"`
	BaseDevice  string `json:"bd,omitempty"`
	Deleted     bool   `json:"deleted,omitempty"`
	CreatedAt   string `json:"created,omitempty"`
	UpdatedAt   string `json:"updated,omitempty"`
	UnlockTTL   int    `json:"ttl,omitempty"`
	Ciphertext  []byte `json:"ct,omitempty"`
	Hint        string `json:"hint,omitempty"`
}

// SyncEvent is one local history event as uploaded.
type SyncEvent struct {
	ID         int64  `json:"id"`
	At         string `json:"at"`
	Action     string `json:"action"`
	Project    string `json:"project,omitempty"`
	Env        string `json:"env,omitempty"`
	Secret     string `json:"secret,omitempty"`
	Detail     string `json:"detail,omitempty"`
	Auth       string `json:"auth,omitempty"`
	Invocation *Audit `json:"inv,omitempty"`
}

// newer orders versions; the device ID breaks ties so every Mac picks the
// same winner.
func newer(v1 int64, d1 string, v2 int64, d2 string) bool {
	return v1 > v2 || (v1 == v2 && d1 > d2)
}

func kindRank(kind string) int {
	switch kind {
	case SyncProject:
		return 0
	case SyncEnv:
		return 1
	}
	return 2
}

// DeviceID is this database's random sync identity.
func (s *Store) DeviceID() (string, error) {
	id, ok, err := s.GetMeta(MetaDeviceID)
	if err == nil && !ok {
		err = errors.New("database has no device id")
	}
	return id, err
}

// SyncEnabled reports whether local changes are being recorded for upload.
func (s *Store) SyncEnabled() (bool, error) {
	_, ok, err := s.GetMeta(MetaSyncEnabled)
	return ok, err
}

const nowMicros = `CAST((julianday('now') - 2440587.5) * 86400000000.0 AS INTEGER)`

// EnableSync starts recording changes and queues everything this Mac has
// that no other Mac has told it about: every project, environment and active
// secret without a sync version, and every local history event. Joining
// calls it after applying the other Macs' logs, so only local-only items are
// stamped as new.
func (s *Store) EnableSync() error {
	return s.tx(func(tx *sql.Tx) error {
		if err := setMeta(tx, MetaSyncEnabled, "1"); err != nil {
			return err
		}
		stmts := []string{
			`UPDATE sync_clock SET v = MAX(v + 1, ` + nowMicros + `)`,
			`INSERT INTO sync_state (kind, key, version, device, pending)
			 SELECT 'project', name, (SELECT v FROM sync_clock), (SELECT value FROM meta WHERE key = 'device_id'), 1
			 FROM projects WHERE NOT EXISTS (SELECT 1 FROM sync_state WHERE kind = 'project' AND key = projects.name)`,
			`INSERT INTO sync_state (kind, key, version, device, pending)
			 SELECT 'env', k, (SELECT v FROM sync_clock), (SELECT value FROM meta WHERE key = 'device_id'), 1
			 FROM (SELECT p.name || '/' || e.name AS k FROM environments e JOIN projects p ON p.id = e.project_id)
			 WHERE NOT EXISTS (SELECT 1 FROM sync_state WHERE kind = 'env' AND key = k)`,
			`INSERT INTO sync_state (kind, key, version, device, pending)
			 SELECT 'secret', k, (SELECT v FROM sync_clock), (SELECT value FROM meta WHERE key = 'device_id'), 1
			 FROM (SELECT p.name || '/' || e.name || '/' || s.name AS k FROM secrets s
				JOIN environments e ON e.id = s.environment_id JOIN projects p ON p.id = e.project_id
				WHERE s.deleted_at IS NULL)
			 WHERE NOT EXISTS (SELECT 1 FROM sync_state WHERE kind = 'secret' AND key = k)`,
			`INSERT INTO sync_outbox_events (event_id) SELECT id FROM events WHERE origin IS NULL
			 ON CONFLICT (event_id) DO NOTHING`,
		}
		for _, q := range stmts {
			if _, err := tx.Exec(q); err != nil {
				return err
			}
		}
		return nil
	})
}

// DisableSync stops recording changes and forgets every sync cursor and
// pending upload. Conflicts are kept: they may hold the only copy of a value.
func (s *Store) DisableSync(metaKeys ...string) error {
	return s.tx(func(tx *sql.Tx) error {
		for _, q := range []string{
			`DELETE FROM sync_state`, `DELETE FROM sync_outbox_events`, `DELETE FROM sync_outgoing`, `DELETE FROM sync_peers`,
		} {
			if _, err := tx.Exec(q); err != nil {
				return err
			}
		}
		for _, k := range append([]string{MetaSyncEnabled, metaSyncSeq, metaSyncHash}, metaKeys...) {
			if _, err := tx.Exec(`DELETE FROM meta WHERE key = ?`, k); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- outgoing ----

// RecordBuilder seals the next record. prev is the hash of this Mac's
// previous record ("" for the first) and seen is how far this Mac has applied
// each other Mac's log; it returns the sealed bytes and their hash.
type RecordBuilder func(seq int64, prev string, seen map[string]int64, items []SyncItem, events []SyncEvent) (data []byte, hash string, err error)

// Outgoing is a sealed record waiting for upload.
type Outgoing struct {
	Seq  int64
	Data []byte
}

// StageOutgoing turns up to limit pending items and events into the next
// sealed record, atomically with clearing them, so a crash between sealing
// and uploading re-uploads the same bytes rather than losing changes. It
// reports false when nothing was pending.
func (s *Store) StageOutgoing(limit int, build RecordBuilder) (bool, error) {
	staged := false
	err := s.tx(func(tx *sql.Tx) error {
		items, err := pendingItems(tx, limit)
		if err != nil {
			return err
		}
		events, err := pendingEvents(tx, limit)
		if err != nil {
			return err
		}
		if len(items) == 0 && len(events) == 0 {
			return nil
		}
		var seqText, prev string
		tx.QueryRow(`SELECT value FROM meta WHERE key = ?`, metaSyncSeq).Scan(&seqText)
		tx.QueryRow(`SELECT value FROM meta WHERE key = ?`, metaSyncHash).Scan(&prev)
		var seq int64
		if seqText != "" {
			if _, err := fmt.Sscan(seqText, &seq); err != nil {
				return fmt.Errorf("sync sequence %q: %w", seqText, err)
			}
		}
		seq++
		seen, err := peerSeqs(tx)
		if err != nil {
			return err
		}
		data, hash, err := build(seq, prev, seen, items, events)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO sync_outgoing (seq, data) VALUES (?, ?)`, seq, data); err != nil {
			return err
		}
		if err := setMeta(tx, metaSyncSeq, fmt.Sprint(seq)); err != nil {
			return err
		}
		if err := setMeta(tx, metaSyncHash, hash); err != nil {
			return err
		}
		for _, it := range items {
			if _, err := tx.Exec(`UPDATE sync_state SET pending = 0, staged_seq = ? WHERE kind = ? AND key = ? AND version = ?`, seq, it.Kind, it.Key, it.Version); err != nil {
				return err
			}
		}
		for _, ev := range events {
			if _, err := tx.Exec(`DELETE FROM sync_outbox_events WHERE event_id = ?`, ev.ID); err != nil {
				return err
			}
		}
		staged = true
		return nil
	})
	return staged, err
}

func peerSeqs(q querier) (map[string]int64, error) {
	rows, err := q.Query(`SELECT device, seq FROM sync_peers WHERE seq > 0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]int64{}
	for rows.Next() {
		var d string
		var n int64
		if err := rows.Scan(&d, &n); err != nil {
			return nil, err
		}
		seen[d] = n
	}
	return seen, rows.Err()
}

// LocalSeq is the sequence number of this Mac's latest staged record.
func (s *Store) LocalSeq() (int64, error) {
	v, _, err := s.GetMeta(metaSyncSeq)
	if err != nil || v == "" {
		return 0, err
	}
	var n int64
	_, err = fmt.Sscan(v, &n)
	return n, err
}

// OutgoingRecords lists staged records, oldest first.
func (s *Store) OutgoingRecords() ([]Outgoing, error) {
	rows, err := s.db.Query(`SELECT seq, data FROM sync_outgoing ORDER BY seq`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Outgoing
	for rows.Next() {
		var o Outgoing
		if err := rows.Scan(&o.Seq, &o.Data); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// DropOutgoing forgets a record once it is uploaded.
func (s *Store) DropOutgoing(seq int64) error {
	_, err := s.db.Exec(`DELETE FROM sync_outgoing WHERE seq = ?`, seq)
	return err
}

// SyncPending counts what is waiting to be uploaded.
type SyncPending struct {
	Items   int `json:"items"`
	Events  int `json:"events"`
	Records int `json:"records"`
}

func (s *Store) SyncPending() (SyncPending, error) {
	var p SyncPending
	err := s.db.QueryRow(`SELECT (SELECT COUNT(*) FROM sync_state WHERE pending = 1),
		(SELECT COUNT(*) FROM sync_outbox_events), (SELECT COUNT(*) FROM sync_outgoing)`).Scan(&p.Items, &p.Events, &p.Records)
	return p, err
}

// Total is everything not yet uploaded.
func (p SyncPending) Total() int { return p.Items + p.Events + p.Records }

type rowQuerier interface {
	querier
	QueryRow(query string, args ...any) *sql.Row
}

func pendingItems(q rowQuerier, limit int) ([]SyncItem, error) {
	rows, err := q.Query(`SELECT kind, key, version, device, base_version, base_device FROM sync_state WHERE pending = 1
		ORDER BY CASE kind WHEN 'project' THEN 0 WHEN 'env' THEN 1 ELSE 2 END, key LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	var items []SyncItem
	for rows.Next() {
		var it SyncItem
		if err := rows.Scan(&it.Kind, &it.Key, &it.Version, &it.Device, &it.BaseVersion, &it.BaseDevice); err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, it)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	for i := range items {
		if err := readItemState(q, &items[i]); err != nil {
			return nil, err
		}
	}
	return items, nil
}

// splitKey splits an item key into exactly n names.
func splitKey(key string, n int) ([]string, bool) {
	parts := strings.Split(key, "/")
	return parts, len(parts) == n
}

// readItemState fills in an item's current local state; anything that no
// longer exists is a deletion.
func readItemState(q rowQuerier, it *SyncItem) error {
	var err error
	switch it.Kind {
	case SyncProject:
		err = q.QueryRow(`SELECT created_at FROM projects WHERE name = ?`, it.Key).Scan(&it.CreatedAt)
	case SyncEnv:
		parts, ok := splitKey(it.Key, 2)
		if !ok {
			return fmt.Errorf("malformed environment key %q", it.Key)
		}
		err = q.QueryRow(`SELECT e.created_at, e.unlock_ttl_seconds FROM environments e JOIN projects p ON p.id = e.project_id
			WHERE p.name = ? AND e.name = ?`, parts[0], parts[1]).Scan(&it.CreatedAt, &it.UnlockTTL)
	case SyncSecret:
		parts, ok := splitKey(it.Key, 3)
		if !ok {
			return fmt.Errorf("malformed secret key %q", it.Key)
		}
		err = q.QueryRow(`SELECT s.ciphertext, s.hint, s.created_at, s.updated_at FROM secrets s
			JOIN environments e ON e.id = s.environment_id JOIN projects p ON p.id = e.project_id
			WHERE p.name = ? AND e.name = ? AND s.name = ? AND s.deleted_at IS NULL`, parts[0], parts[1], parts[2]).
			Scan(&it.Ciphertext, &it.Hint, &it.CreatedAt, &it.UpdatedAt)
	default:
		return fmt.Errorf("unknown sync item kind %q", it.Kind)
	}
	if errors.Is(err, sql.ErrNoRows) {
		it.Deleted, it.CreatedAt, it.UpdatedAt, it.Ciphertext, it.Hint, it.UnlockTTL = true, "", "", nil, "", 0
		return nil
	}
	return err
}

func pendingEvents(q querier, limit int) ([]SyncEvent, error) {
	rows, err := q.Query(`SELECT ev.id, ev.at, ev.action, ev.project, ev.environment, ev.secret, ev.detail, ev.auth, `+invocationSelect+`
		FROM sync_outbox_events o JOIN events ev ON ev.id = o.event_id
		LEFT JOIN invocations i ON i.id = ev.invocation_id ORDER BY ev.id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SyncEvent
	for rows.Next() {
		var e SyncEvent
		var inv invocationCols
		if err := rows.Scan(append([]any{&e.ID, &e.At, &e.Action, &e.Project, &e.Env, &e.Secret, &e.Detail, &e.Auth}, inv.dest()...)...); err != nil {
			return nil, err
		}
		if i := inv.invocation(); i != nil {
			a := i.Audit
			e.Invocation = &a
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ---- applying records from other Macs ----

// PeerRecord is one decrypted record from another Mac's log.
type PeerRecord struct {
	Device string
	Name   string // the Mac's display name
	Seq    int64
	Hash   string           // of this record's sealed bytes
	Prev   string           // hash of the previous record, as the record claims
	At     string           // when it was staged
	Seen   map[string]int64 // how far the sender had applied each Mac's log
	Items  []SyncItem
	Events []SyncEvent
}

// ApplyResult summarizes ApplyRecord.
type ApplyResult struct {
	Skipped   bool // already applied
	Items     int  // items that changed this Mac
	Events    int
	Conflicts int
}

// ErrSyncGap means a record is missing from a Mac's log, or the log was
// rewritten: the record does not follow the last one applied here.
var ErrSyncGap = errors.New("sync log gap")

// ApplyRecord applies the next record from a peer's log in one transaction,
// together with advancing that peer's cursor, so a record is never applied
// twice or half applied. Records must arrive in sequence.
func (s *Store) ApplyRecord(r PeerRecord) (ApplyResult, error) {
	var res ApplyResult
	err := s.tx(func(tx *sql.Tx) error {
		var seq int64
		var hash string
		err := tx.QueryRow(`SELECT seq, hash FROM sync_peers WHERE device = ?`, r.Device).Scan(&seq, &hash)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if r.Seq <= seq {
			res.Skipped = true
			return nil
		}
		if r.Seq != seq+1 {
			return fmt.Errorf("%w: %s is at record %d, got %d", ErrSyncGap, r.Device, seq, r.Seq)
		}
		if r.Prev != hash {
			return fmt.Errorf("%w: record %d from %s does not follow record %d", ErrSyncGap, r.Seq, r.Device, seq)
		}
		if _, err := tx.Exec(`INSERT INTO sync_applying (id) VALUES (1)`); err != nil {
			return err
		}
		var maxV int64
		for _, it := range r.Items {
			maxV = max(maxV, it.Version)
		}
		if _, err := tx.Exec(`UPDATE sync_clock SET v = MAX(v, ?)`, maxV); err != nil {
			return err
		}
		items := slices.Clone(r.Items)
		// Create parents before children, remove children before parents.
		slices.SortStableFunc(items, func(a, b SyncItem) int {
			if a.Deleted != b.Deleted {
				if a.Deleted {
					return 1
				}
				return -1
			}
			if a.Deleted {
				return kindRank(b.Kind) - kindRank(a.Kind)
			}
			return kindRank(a.Kind) - kindRank(b.Kind)
		})
		a := applier{s: s, tx: tx, peer: r, res: &res, me: ""}
		if err := tx.QueryRow(`SELECT value FROM meta WHERE key = ?`, MetaDeviceID).Scan(&a.me); err != nil {
			return err
		}
		for _, it := range items {
			if err := a.item(it); err != nil {
				return fmt.Errorf("apply %s %q from %s: %w", it.Kind, it.Key, r.Device, err)
			}
		}
		for _, ev := range r.Events {
			if err := a.event(ev); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`DELETE FROM sync_conflicts WHERE recorded_at < ?`, formatTime(s.Now().Add(-ConflictRetention))); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO sync_peers (device, name, seq, hash, last_change) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (device) DO UPDATE SET name = excluded.name, seq = excluded.seq, hash = excluded.hash, last_change = excluded.last_change`,
			r.Device, r.Name, r.Seq, r.Hash, r.At); err != nil {
			return err
		}
		_, err = tx.Exec(`DELETE FROM sync_applying`)
		return err
	})
	if err != nil {
		return ApplyResult{}, err
	}
	return res, nil
}

type applier struct {
	s    *Store
	tx   *sql.Tx
	peer PeerRecord
	res  *ApplyResult
	me   string
}

type localState struct {
	version   int64
	device    string
	pending   bool
	stagedSeq int64
	ok        bool
}

func (a *applier) state(kind, key string) (localState, error) {
	var l localState
	err := a.tx.QueryRow(`SELECT version, device, pending, staged_seq FROM sync_state WHERE kind = ? AND key = ?`, kind, key).
		Scan(&l.version, &l.device, &l.pending, &l.stagedSeq)
	if errors.Is(err, sql.ErrNoRows) {
		return l, nil
	}
	l.ok = err == nil
	return l, err
}

func (a *applier) setState(it SyncItem) error {
	_, err := a.tx.Exec(`INSERT INTO sync_state (kind, key, version, device, base_version, base_device, pending) VALUES (?, ?, ?, ?, ?, ?, 0)
		ON CONFLICT (kind, key) DO UPDATE SET version = excluded.version, device = excluded.device,
			base_version = excluded.base_version, base_device = excluded.base_device, pending = 0`,
		it.Kind, it.Key, it.Version, it.Device, it.BaseVersion, it.BaseDevice)
	return err
}

func (a *applier) item(it SyncItem) error {
	local, err := a.state(it.Kind, it.Key)
	if err != nil {
		return err
	}
	if local.ok && local.version == it.Version && local.device == it.Device {
		return nil
	}
	remoteWins := !local.ok || newer(it.Version, it.Device, local.version, local.device)
	switch it.Kind {
	case SyncProject:
		if remoteWins {
			err = a.project(it)
		}
	case SyncEnv:
		if remoteWins {
			err = a.env(it)
		}
	case SyncSecret:
		err = a.secret(it, local, remoteWins)
	default:
		return fmt.Errorf("unknown kind %q", it.Kind)
	}
	if err != nil || !remoteWins {
		return err
	}
	return a.setState(it)
}

func (a *applier) project(it SyncItem) error {
	var id int64
	err := a.tx.QueryRow(`SELECT id FROM projects WHERE name = ?`, it.Key).Scan(&id)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if it.Deleted {
		if !exists {
			return nil
		}
		rows, err := a.tx.Query(`SELECT id, name FROM environments WHERE project_id = ?`, id)
		if err != nil {
			return err
		}
		type env struct {
			id   int64
			name string
		}
		var envs []env
		for rows.Next() {
			var e env
			rows.Scan(&e.id, &e.name)
			envs = append(envs, e)
		}
		rows.Close()
		for _, e := range envs {
			if err := a.keepNewerSecrets(e.id, it.Key, e.name, it); err != nil {
				return err
			}
		}
		_, err = a.tx.Exec(`DELETE FROM projects WHERE id = ?`, id)
		a.res.Items++
		return err
	}
	if exists {
		return nil
	}
	_, err = a.tx.Exec(`INSERT INTO projects (name, created_at) VALUES (?, ?)`, it.Key, orNow(it.CreatedAt, a.s))
	a.res.Items++
	return err
}

func (a *applier) env(it SyncItem) error {
	parts, ok := splitKey(it.Key, 2)
	if !ok {
		return fmt.Errorf("malformed key")
	}
	var envID, ttl int64
	err := a.tx.QueryRow(`SELECT e.id, e.unlock_ttl_seconds FROM environments e JOIN projects p ON p.id = e.project_id
		WHERE p.name = ? AND e.name = ?`, parts[0], parts[1]).Scan(&envID, &ttl)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if it.Deleted {
		if !exists {
			return nil
		}
		if err := a.keepNewerSecrets(envID, parts[0], parts[1], it); err != nil {
			return err
		}
		_, err := a.tx.Exec(`DELETE FROM environments WHERE id = ?`, envID)
		a.res.Items++
		return err
	}
	if exists {
		if ttl == int64(it.UnlockTTL) {
			return nil
		}
		if _, err := a.tx.Exec(`UPDATE environments SET unlock_ttl_seconds = ? WHERE id = ?`, it.UnlockTTL, envID); err != nil {
			return err
		}
		// A policy change always revokes this Mac's grants, as a local one does.
		_, err := a.tx.Exec(`UPDATE unlocks SET revoked_at = ? WHERE environment_id = ? AND revoked_at IS NULL`, a.s.now(), envID)
		a.res.Items++
		return err
	}
	var projectID int64
	err = a.tx.QueryRow(`SELECT id FROM projects WHERE name = ?`, parts[0]).Scan(&projectID)
	if errors.Is(err, sql.ErrNoRows) {
		// The project was removed here: removal wins over a concurrent add.
		return nil
	}
	if err != nil {
		return err
	}
	_, err = a.tx.Exec(`INSERT INTO environments (project_id, name, created_at, unlock_ttl_seconds) VALUES (?, ?, ?, ?)`,
		projectID, parts[1], orNow(it.CreatedAt, a.s), it.UnlockTTL)
	a.res.Items++
	return err
}

// keepNewerSecrets saves, as conflicts, the active secrets of an
// environment that the remote Mac removed without having seen them: never
// synced, not uploaded yet, uploaded in a record the remote had not applied
// when it sent the removal, or (for values from a third Mac) newer than it.
func (a *applier) keepNewerSecrets(envID int64, project, env string, removal SyncItem) error {
	rows, err := a.tx.Query(`SELECT name, ciphertext, hint, updated_at FROM secrets WHERE environment_id = ? AND deleted_at IS NULL`, envID)
	if err != nil {
		return err
	}
	type sec struct {
		name, hint, updated string
		ct                  []byte
	}
	var secs []sec
	for rows.Next() {
		var s sec
		if err := rows.Scan(&s.name, &s.ct, &s.hint, &s.updated); err != nil {
			rows.Close()
			return err
		}
		secs = append(secs, s)
	}
	rows.Close()
	for _, s := range secs {
		st, err := a.state(SyncSecret, project+"/"+env+"/"+s.name)
		if err != nil {
			return err
		}
		unseen := !st.ok || st.pending
		switch {
		case unseen:
		case st.device == a.me:
			unseen = st.stagedSeq > a.peer.Seen[a.me]
		case st.device == a.peer.Device:
		default:
			unseen = newer(st.version, st.device, removal.Version, removal.Device)
		}
		if !unseen {
			continue
		}
		dev := st.device
		if dev == "" {
			dev = a.me
		}
		if err := a.conflict(project, env, s.name, s.ct, s.hint, dev, st.version, s.updated, "removed with its "+removalNoun(removal.Kind)+" on "+a.peerName()); err != nil {
			return err
		}
	}
	return nil
}

func removalNoun(kind string) string {
	if kind == SyncProject {
		return "project"
	}
	return "environment"
}

func (a *applier) peerName() string {
	if a.peer.Name != "" {
		return a.peer.Name
	}
	return a.peer.Device
}

func (a *applier) secret(it SyncItem, local localState, remoteWins bool) error {
	parts, ok := splitKey(it.Key, 3)
	if !ok {
		return fmt.Errorf("malformed key")
	}
	project, env, name := parts[0], parts[1], parts[2]
	var envID int64
	err := a.tx.QueryRow(`SELECT e.id FROM environments e JOIN projects p ON p.id = e.project_id WHERE p.name = ? AND e.name = ?`, project, env).Scan(&envID)
	envExists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var curID int64
	var curCT []byte
	var curHint, curUpdated string
	curExists := false
	if envExists {
		err := a.tx.QueryRow(`SELECT id, ciphertext, hint, updated_at FROM secrets WHERE environment_id = ? AND name = ? AND deleted_at IS NULL`, envID, name).
			Scan(&curID, &curCT, &curHint, &curUpdated)
		curExists = err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	remoteValue := !it.Deleted && it.Ciphertext != nil

	if !remoteWins {
		// This Mac's change is newer and was made without seeing the remote
		// one: keep the remote value as a conflict.
		if remoteValue && (!curExists || !bytes.Equal(curCT, it.Ciphertext)) {
			return a.conflict(project, env, name, it.Ciphertext, it.Hint, it.Device, it.Version, it.UpdatedAt, "older than this Mac's change")
		}
		return nil
	}

	sequential := local.ok && it.BaseVersion == local.version && it.BaseDevice == local.device
	if curExists && !sequential && !(remoteValue && bytes.Equal(curCT, it.Ciphertext)) {
		dev := local.device
		if dev == "" {
			dev = a.me
		}
		verb := "replaced"
		if it.Deleted {
			verb = "removed"
		}
		if err := a.conflict(project, env, name, curCT, curHint, dev, local.version, curUpdated, verb+" by a newer change on "+a.peerName()); err != nil {
			return err
		}
	}
	switch {
	case it.Deleted:
		if curExists {
			at := orNow(it.UpdatedAt, a.s)
			if _, err := a.tx.Exec(`UPDATE secrets SET ciphertext = NULL, hint = '', updated_at = ?, deleted_at = ? WHERE id = ?`, at, at, curID); err != nil {
				return err
			}
			a.res.Items++
		}
	case !envExists:
		if remoteValue {
			if err := a.conflict(project, env, name, it.Ciphertext, it.Hint, it.Device, it.Version, it.UpdatedAt, "its environment was removed on this Mac"); err != nil {
				return err
			}
		}
	case curExists:
		if bytes.Equal(curCT, it.Ciphertext) && curHint == it.Hint {
			return nil
		}
		if _, err := a.tx.Exec(`UPDATE secrets SET ciphertext = ?, hint = ?, updated_at = ? WHERE id = ?`, it.Ciphertext, it.Hint, orNow(it.UpdatedAt, a.s), curID); err != nil {
			return err
		}
		a.res.Items++
	default:
		created, updated := orNow(it.CreatedAt, a.s), orNow(it.UpdatedAt, a.s)
		if _, err := a.tx.Exec(`INSERT INTO secrets (environment_id, name, ciphertext, hint, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`,
			envID, name, it.Ciphertext, it.Hint, created, updated); err != nil {
			return err
		}
		a.res.Items++
	}
	return nil
}

func orNow(t string, s *Store) string {
	if t == "" {
		return s.now()
	}
	return t
}

func (a *applier) conflict(project, env, name string, ct []byte, hint, device string, version int64, updated, reason string) error {
	a.res.Conflicts++
	_, err := a.tx.Exec(`INSERT INTO sync_conflicts (project, environment, secret, ciphertext, hint, device, version, updated_at, reason, recorded_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, project, env, name, ct, hint, device, version, updated, reason, a.s.now())
	return err
}

func (a *applier) event(ev SyncEvent) error {
	origin := fmt.Sprintf("%s:%d", a.peer.Device, ev.ID)
	var n int
	if err := a.tx.QueryRow(`SELECT COUNT(*) FROM events WHERE origin = ?`, origin).Scan(&n); err != nil || n > 0 {
		return err
	}
	var inv any
	if i := ev.Invocation; i != nil {
		res, err := a.tx.Exec(`INSERT INTO invocations (at, channel, os_user, uid, host, command, flags, exec_path, exec_argv,
			input, output, cwd, pid, ppid, parents, tty, ssh_client, executable, version, endpoint, user_agent, web_session)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			ev.At, i.Channel, i.User, i.UID, i.Host, i.Command, i.Flags, i.ExecPath, jsonText(i.ExecArgv),
			i.Input, i.Output, i.Cwd, i.PID, i.PPID, jsonText(i.Parents), i.TTY, i.SSHClient, i.Executable, i.Version,
			i.Endpoint, i.UserAgent, i.WebSession)
		if err != nil {
			return err
		}
		inv, _ = res.LastInsertId()
	}
	_, err := a.tx.Exec(`INSERT INTO events (at, action, project, environment, secret, detail, invocation_id, auth, origin) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.At, ev.Action, ev.Project, ev.Env, ev.Secret, ev.Detail, inv, ev.Auth, origin)
	a.res.Events++
	return err
}

// ---- peers ----

// Peer is another Mac whose log this one reads.
type Peer struct {
	Device     string
	Name       string
	Seq        int64
	LastChange time.Time
	HeadETag   string
}

func (s *Store) Peers() ([]Peer, error) {
	rows, err := s.db.Query(`SELECT device, name, seq, last_change, head_etag FROM sync_peers ORDER BY name, device`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Peer
	for rows.Next() {
		var p Peer
		var at string
		if err := rows.Scan(&p.Device, &p.Name, &p.Seq, &at, &p.HeadETag); err != nil {
			return nil, err
		}
		p.LastChange = parseTime(at)
		out = append(out, p)
	}
	return out, rows.Err()
}

// SetPeerHead remembers a peer's name and the ETag of the head object last
// read, so an unchanged head costs a 304.
func (s *Store) SetPeerHead(device, name, etag string) error {
	_, err := s.db.Exec(`INSERT INTO sync_peers (device, name, head_etag) VALUES (?, ?, ?)
		ON CONFLICT (device) DO UPDATE SET name = CASE WHEN excluded.name = '' THEN name ELSE excluded.name END, head_etag = excluded.head_etag`,
		device, name, etag)
	return err
}

// ---- conflicts ----

// Conflict is a value that lost a concurrent edit, kept for
// ConflictRetention so it can be restored.
type Conflict struct {
	ID         int64     `json:"id"`
	Project    string    `json:"project"`
	Env        string    `json:"env"`
	Secret     string    `json:"secret"`
	Ciphertext []byte    `json:"-"`
	Hint       string    `json:"hint"`
	Device     string    `json:"device"`      // Mac that wrote the value
	DeviceName string    `json:"device_name"` // its name, when known
	UpdatedAt  time.Time `json:"updated_at,omitzero"`
	Reason     string    `json:"reason"`
	RecordedAt time.Time `json:"recorded_at"`
	Removed    bool      `json:"removed"` // the conflict is a removal, with no value
}

const conflictSelect = `SELECT c.id, c.project, c.environment, c.secret, c.ciphertext, c.hint, c.device,
	COALESCE((SELECT value FROM meta WHERE key = 'sync_device_name' AND c.device = (SELECT value FROM meta WHERE key = 'device_id')),
		(SELECT name FROM sync_peers WHERE device = c.device), ''),
	c.updated_at, c.reason, c.recorded_at FROM sync_conflicts c`

func scanConflict(sc interface{ Scan(...any) error }) (Conflict, error) {
	var c Conflict
	var updated, recorded string
	err := sc.Scan(&c.ID, &c.Project, &c.Env, &c.Secret, &c.Ciphertext, &c.Hint, &c.Device, &c.DeviceName, &updated, &c.Reason, &recorded)
	c.UpdatedAt, c.RecordedAt = parseTime(updated), parseTime(recorded)
	c.Removed = c.Ciphertext == nil
	return c, err
}

// ListConflicts returns kept values, newest first, within the retention period.
func (s *Store) ListConflicts() ([]Conflict, error) {
	rows, err := s.db.Query(conflictSelect+` WHERE c.recorded_at >= ? ORDER BY c.id DESC`, formatTime(s.Now().Add(-ConflictRetention)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Conflict
	for rows.Next() {
		c, err := scanConflict(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetConflict(id int64) (Conflict, error) {
	c, err := scanConflict(s.db.QueryRow(conflictSelect+` WHERE c.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return c, fmt.Errorf("conflict %d: %w", id, ErrNotFound)
	}
	return c, err
}

// DismissConflict deletes a kept value.
func (s *Store) DismissConflict(id int64) error {
	res, err := s.db.Exec(`DELETE FROM sync_conflicts WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("conflict %d: %w", id, ErrNotFound)
	}
	return nil
}

// RestoreConflict makes a kept value current again in env, adding the secret
// if it is gone, and deletes the conflict. The restore is a normal change,
// so it syncs to the other Macs.
func (s *Store) RestoreConflict(id int64, env Env) error {
	return s.tx(func(tx *sql.Tx) error {
		c, err := scanConflict(tx.QueryRow(conflictSelect+` WHERE c.id = ?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("conflict %d: %w", id, ErrNotFound)
		}
		if err != nil {
			return err
		}
		if c.Removed {
			return fmt.Errorf("conflict %d is a removal and has no value to restore", id)
		}
		if err := checkEnv(tx, env); err != nil {
			return err
		}
		if env.Project != c.Project || env.Name != c.Env {
			return fmt.Errorf("conflict %d belongs to %s/%s", id, c.Project, c.Env)
		}
		now := s.now()
		res, err := tx.Exec(`UPDATE secrets SET ciphertext = ?, hint = ?, updated_at = ? WHERE environment_id = ? AND name = ? AND deleted_at IS NULL`,
			c.Ciphertext, c.Hint, now, env.ID, c.Secret)
		if err != nil {
			return err
		}
		action := ActionSecretUpdate
		if n, _ := res.RowsAffected(); n == 0 {
			action = ActionSecretAdd
			if _, err := tx.Exec(`INSERT INTO secrets (environment_id, name, ciphertext, hint, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`,
				env.ID, c.Secret, c.Ciphertext, c.Hint, now, now); err != nil {
				return err
			}
		}
		from := c.DeviceName
		if from == "" {
			from = c.Device
		}
		if err := s.logEvent(tx, action, env.Project, env.Name, c.Secret, "restored the value from "+from+" (sync conflict)"); err != nil {
			return err
		}
		_, err = tx.Exec(`DELETE FROM sync_conflicts WHERE id = ?`, id)
		return err
	})
}

// ---- re-encryption ----

// SealedSecret is an active secret's ciphertext, for re-encryption.
type SealedSecret struct {
	ID         int64
	Env        Env
	Name       string
	Ciphertext []byte
}

// ActiveSealed lists every active secret's ciphertext.
func (s *Store) ActiveSealed() ([]SealedSecret, error) {
	rows, err := s.db.Query(`SELECT s.id, e.id, e.project_id, p.name, e.name, e.created_at, s.name, s.ciphertext FROM secrets s
		JOIN environments e ON e.id = s.environment_id JOIN projects p ON p.id = e.project_id
		WHERE s.deleted_at IS NULL ORDER BY s.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SealedSecret
	for rows.Next() {
		var r SealedSecret
		var created string
		if err := rows.Scan(&r.ID, &r.Env.ID, &r.Env.ProjectID, &r.Env.Project, &r.Env.Name, &created, &r.Name, &r.Ciphertext); err != nil {
			return nil, err
		}
		r.Env.CreatedAt = parseTime(created)
		out = append(out, r)
	}
	return out, rows.Err()
}

// ReplaceCiphertexts swaps ciphertexts (same values, new key or binding) and
// sets meta keys in one transaction. Rows that changed since they were read
// fail the whole batch.
func (s *Store) ReplaceCiphertexts(old, replacement []SealedSecret, meta map[string]string) error {
	if len(old) != len(replacement) {
		return errors.New("replacement count mismatch")
	}
	return s.tx(func(tx *sql.Tx) error {
		for i, r := range replacement {
			res, err := tx.Exec(`UPDATE secrets SET ciphertext = ? WHERE id = ? AND deleted_at IS NULL AND ciphertext = ?`, r.Ciphertext, r.ID, old[i].Ciphertext)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return errors.New("secrets changed during re-encryption; retry")
			}
		}
		for k, v := range meta {
			if err := setMeta(tx, k, v); err != nil {
				return err
			}
		}
		return nil
	})
}
