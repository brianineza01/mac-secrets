package store

import (
	"crypto/hmac"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/brianineza/mac-secrets/internal/crypto"
)

// RemoteAuth holds the remote-access HMAC subkey (crypto.RemoteKey), never
// the encryption key.
type RemoteAuth struct {
	KeyID string
	Key   []byte
}

func (a RemoteAuth) ok() bool { return len(a.Key) == 32 && a.KeyID != "" }

func (a RemoteAuth) mac(table string, fields ...string) []byte {
	return crypto.UnlockMAC(a.Key, append([]string{table, a.KeyID}, fields...)...)
}

var errRemoteAuth = errors.New("remote access needs the master key; store a secret first")

// ErrInvalid marks a row whose MAC, expiry or state makes it unusable.
var ErrInvalid = errors.New("invalid or expired")

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// EnvRef identifies an environment across deletes and re-creates.
type EnvRef struct {
	ID        int64     `json:"id"`
	Project   string    `json:"project"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

func RefOf(e Env) EnvRef {
	return EnvRef{ID: e.ID, Project: e.Project, Name: e.Name, CreatedAt: e.CreatedAt}
}

func (r EnvRef) Path() string { return r.Project + "/" + r.Name }

// Matches reports whether e is still the environment r was taken from.
func (r EnvRef) Matches(e Env) bool {
	return r.ID == e.ID && r.Project == e.Project && r.Name == e.Name && r.CreatedAt.Equal(e.CreatedAt)
}

func encodeScopes(scopes []EnvRef) string {
	if scopes == nil {
		scopes = []EnvRef{}
	}
	out := make([]map[string]any, len(scopes))
	for i, r := range scopes {
		out[i] = map[string]any{"id": r.ID, "project": r.Project, "name": r.Name, "created_at": formatTime(r.CreatedAt)}
	}
	b, _ := json.Marshal(out)
	return string(b)
}

func decodeScopes(s string) ([]EnvRef, error) {
	var refs []EnvRef
	if err := json.Unmarshal([]byte(s), &refs); err != nil {
		return nil, err
	}
	return refs, nil
}

// ---- remote-enabled environments ----

func remoteEnvMAC(a RemoteAuth, e Env, enabled string) []byte {
	return a.mac("remote_env", strconv.FormatInt(e.ID, 10), e.Project, e.Name, formatTime(e.CreatedAt), enabled)
}

// SetRemoteAccess turns remote access for one environment on or off.
// Turning it off needs no key, so it works even without the Keychain.
func (s *Store) SetRemoteAccess(e Env, a RemoteAuth, enabled bool) error {
	return s.tx(func(tx *sql.Tx) error {
		if err := checkEnv(tx, e); err != nil {
			return err
		}
		res, err := tx.Exec(`DELETE FROM remote_envs WHERE environment_id=?`, e.ID)
		if err != nil {
			return err
		}
		if !enabled {
			if n, _ := res.RowsAffected(); n == 0 {
				return nil
			}
			return s.logEvent(tx, ActionRemoteDisable, e.Project, e.Name, "", "")
		}
		if !a.ok() {
			return errRemoteAuth
		}
		at := s.now()
		if _, err := tx.Exec(`INSERT INTO remote_envs(environment_id, enabled_at, mac) VALUES (?, ?, ?)`, e.ID, at, remoteEnvMAC(a, e, at)); err != nil {
			return err
		}
		return s.logEvent(tx, ActionRemoteEnable, e.Project, e.Name, "", "")
	})
}

// RemoteEnabled reports whether e has a valid remote-access row.
func (s *Store) RemoteEnabled(e Env, a RemoteAuth) (bool, error) {
	var at string
	var mac []byte
	err := s.db.QueryRow(`SELECT enabled_at, mac FROM remote_envs WHERE environment_id=?`, e.ID).Scan(&at, &mac)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return a.ok() && hmac.Equal(mac, remoteEnvMAC(a, e, at)), nil
}

// ---- enrollment links ----

const (
	EnrollPasskey = "passkey"
	EnrollDevice  = "device"
)

type Enrollment struct {
	ID               int64
	Kind             string
	Name             string
	Scopes           []EnvRef // device enrollments only
	DeviceTTLSeconds int
	CreatedAt        time.Time
	ExpiresAt        time.Time
}

type enrollmentRow struct {
	id                 int64
	kind, name, scopes string
	ttl                int
	tokenHash          []byte
	created, expires   string
	used               sql.NullString
	mac                []byte
}

func (r enrollmentRow) macFields(a RemoteAuth) []byte {
	return a.mac("enrollment", strconv.FormatInt(r.id, 10), r.kind, b64(r.tokenHash), r.name, r.scopes, strconv.Itoa(r.ttl), r.created, r.expires)
}

// CreateEnrollment stores a one-time link (only its SHA-256 hash).
func (s *Store) CreateEnrollment(a RemoteAuth, kind, name string, scopes []EnvRef, deviceTTL int, tokenHash []byte, valid time.Duration) (Enrollment, error) {
	if !a.ok() {
		return Enrollment{}, errRemoteAuth
	}
	if kind != EnrollPasskey && kind != EnrollDevice {
		return Enrollment{}, fmt.Errorf("unknown enrollment kind %q", kind)
	}
	start := parseTime(s.now())
	r := enrollmentRow{kind: kind, name: name, scopes: encodeScopes(scopes), ttl: deviceTTL, tokenHash: tokenHash, created: formatTime(start), expires: formatTime(start.Add(valid))}
	err := s.tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`INSERT INTO enrollments(kind, token_hash, name, scopes, device_ttl_seconds, created_at, expires_at, mac) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			r.kind, r.tokenHash, r.name, r.scopes, r.ttl, r.created, r.expires, []byte{})
		if err != nil {
			return err
		}
		if r.id, err = res.LastInsertId(); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE enrollments SET mac=? WHERE id=?`, r.macFields(a), r.id); err != nil {
			return err
		}
		action, detail := ActionPasskeyInvite, name
		if kind == EnrollDevice {
			action = ActionDeviceInvite
			detail = fmt.Sprintf("%s for %s", name, scopePaths(scopes))
		}
		return s.logEvent(tx, action, "", "", "", detail)
	})
	return r.enrollment(), err
}

func scopePaths(scopes []EnvRef) string {
	out := ""
	for i, r := range scopes {
		if i > 0 {
			out += ", "
		}
		out += r.Path()
	}
	return out
}

func (r enrollmentRow) enrollment() Enrollment {
	scopes, _ := decodeScopes(r.scopes)
	return Enrollment{ID: r.id, Kind: r.kind, Name: r.name, Scopes: scopes, DeviceTTLSeconds: r.ttl, CreatedAt: parseTime(r.created), ExpiresAt: parseTime(r.expires)}
}

func (s *Store) enrollment(q interface {
	QueryRow(string, ...any) *sql.Row
}, a RemoteAuth, kind string, tokenHash []byte) (enrollmentRow, error) {
	var r enrollmentRow
	err := q.QueryRow(`SELECT id, kind, token_hash, name, scopes, device_ttl_seconds, created_at, expires_at, used_at, mac FROM enrollments WHERE token_hash=?`, tokenHash).
		Scan(&r.id, &r.kind, &r.tokenHash, &r.name, &r.scopes, &r.ttl, &r.created, &r.expires, &r.used, &r.mac)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrInvalid
	}
	if err != nil {
		return r, err
	}
	now := s.Now()
	if !a.ok() || r.kind != kind || r.used.Valid || !now.Before(parseTime(r.expires)) || now.Before(parseTime(r.created)) || !hmac.Equal(r.mac, r.macFields(a)) {
		return r, ErrInvalid
	}
	return r, nil
}

// PeekEnrollment validates an unused, unexpired link without spending it.
func (s *Store) PeekEnrollment(a RemoteAuth, kind string, tokenHash []byte) (Enrollment, error) {
	r, err := s.enrollment(s.db, a, kind, tokenHash)
	return r.enrollment(), err
}

// spend marks the link used inside tx; a second use fails.
func (s *Store) spend(tx *sql.Tx, a RemoteAuth, kind string, tokenHash []byte) (enrollmentRow, error) {
	r, err := s.enrollment(tx, a, kind, tokenHash)
	if err != nil {
		return r, err
	}
	res, err := tx.Exec(`UPDATE enrollments SET used_at=? WHERE id=? AND used_at IS NULL`, s.now(), r.id)
	if err != nil {
		return r, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return r, ErrInvalid
	}
	return r, nil
}

// ---- passkeys ----

type Passkey struct {
	ID           int64
	CredentialID []byte
	Name         string
	RPID         string
	PublicKey    []byte // COSE key, covered by the MAC
	Credential   string // library JSON (flags, transports, sign count); not authoritative for the key
	PRF          bool   // the authenticator reported WebAuthn PRF support at registration
	CreatedAt    time.Time
	LastUsedAt   *time.Time
	RevokedAt    *time.Time
	Valid        bool // MAC verified and not revoked
}

const passkeySelect = `SELECT id, credential_id, name, rp_id, public_key, credential, prf, created_at, last_used_at, revoked_at, mac FROM passkeys`

func passkeyMAC(a RemoteAuth, p Passkey, created string) []byte {
	prf := "0"
	if p.PRF {
		prf = "1"
	}
	return a.mac("passkey", strconv.FormatInt(p.ID, 10), b64(p.CredentialID), p.Name, p.RPID, b64(p.PublicKey), prf, created)
}

func scanPasskey(sc interface{ Scan(...any) error }, a RemoteAuth) (Passkey, error) {
	var p Passkey
	var created string
	var used, revoked sql.NullString
	var mac []byte
	if err := sc.Scan(&p.ID, &p.CredentialID, &p.Name, &p.RPID, &p.PublicKey, &p.Credential, &p.PRF, &created, &used, &revoked, &mac); err != nil {
		return p, err
	}
	p.CreatedAt = parseTime(created)
	if used.Valid {
		t := parseTime(used.String)
		p.LastUsedAt = &t
	}
	if revoked.Valid {
		t := parseTime(revoked.String)
		p.RevokedAt = &t
	}
	p.Valid = a.ok() && !revoked.Valid && hmac.Equal(mac, passkeyMAC(a, p, created))
	return p, nil
}

// AddPasskey spends a passkey enrollment link and stores the credential in
// one transaction; the passkey takes the link's name.
func (s *Store) AddPasskey(a RemoteAuth, tokenHash []byte, p Passkey) (Passkey, error) {
	err := s.tx(func(tx *sql.Tx) error {
		r, err := s.spend(tx, a, EnrollPasskey, tokenHash)
		if err != nil {
			return err
		}
		p.Name = r.name
		created := s.now()
		res, err := tx.Exec(`INSERT INTO passkeys(credential_id, name, rp_id, public_key, credential, prf, created_at, mac) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			p.CredentialID, p.Name, p.RPID, p.PublicKey, p.Credential, p.PRF, created, []byte{})
		if err != nil {
			return fmt.Errorf("store passkey: %w", err)
		}
		if p.ID, err = res.LastInsertId(); err != nil {
			return err
		}
		p.CreatedAt = parseTime(created)
		p.Valid = true
		if _, err := tx.Exec(`UPDATE passkeys SET mac=? WHERE id=?`, passkeyMAC(a, p, created), p.ID); err != nil {
			return err
		}
		return s.logEvent(tx, ActionPasskeyAdd, "", "", "", p.Name)
	})
	return p, err
}

func (s *Store) ListPasskeys(a RemoteAuth) ([]Passkey, error) {
	rows, err := s.db.Query(passkeySelect + ` ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Passkey
	for rows.Next() {
		p, err := scanPasskey(rows, a)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// PasskeyByCredential returns a valid passkey or ErrInvalid.
func (s *Store) PasskeyByCredential(a RemoteAuth, credentialID []byte) (Passkey, error) {
	p, err := scanPasskey(s.db.QueryRow(passkeySelect+` WHERE credential_id=?`, credentialID), a)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !p.Valid {
		return p, ErrInvalid
	}
	return p, err
}

// GetPasskey returns a valid passkey by row id or ErrInvalid.
func (s *Store) GetPasskey(a RemoteAuth, id int64) (Passkey, error) {
	p, err := scanPasskey(s.db.QueryRow(passkeySelect+` WHERE id=?`, id), a)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !p.Valid {
		return p, ErrInvalid
	}
	return p, err
}

// TouchPasskey records a successful assertion (sign count lives in credential).
func (s *Store) TouchPasskey(id int64, credential string, login bool) error {
	return s.tx(func(tx *sql.Tx) error {
		var name string
		if err := tx.QueryRow(`SELECT name FROM passkeys WHERE id=?`, id).Scan(&name); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE passkeys SET credential=?, last_used_at=? WHERE id=?`, credential, s.now(), id); err != nil {
			return err
		}
		if login {
			return s.logEvent(tx, ActionRemoteLogin, "", "", "", "passkey "+name)
		}
		return nil
	})
}

// RevokePasskey needs no key: removing access is always allowed.
func (s *Store) RevokePasskey(id int64) error {
	return s.tx(func(tx *sql.Tx) error {
		var name string
		if err := tx.QueryRow(`SELECT name FROM passkeys WHERE id=? AND revoked_at IS NULL`, id).Scan(&name); errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("passkey %d: %w", id, ErrNotFound)
		} else if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE passkeys SET revoked_at=? WHERE id=?`, s.now(), id); err != nil {
			return err
		}
		return s.logEvent(tx, ActionPasskeyRevoke, "", "", "", name)
	})
}

// ---- devices ----

type Device struct {
	ID         int64
	Name       string
	PublicKey  []byte // ECDSA P-256 request-signing key, uncompressed point
	EncKey     []byte // ECDH P-256 key values are sealed to, uncompressed point
	Scopes     []EnvRef
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
	Valid      bool // MAC verified, not revoked, not expired
}

const deviceSelect = `SELECT id, name, public_key, enc_key, scopes, created_at, expires_at, last_used_at, revoked_at, mac FROM devices`

func deviceMAC(a RemoteAuth, id int64, name string, pub, enc []byte, scopes, created, expires string) []byte {
	return a.mac("device", strconv.FormatInt(id, 10), name, b64(pub), b64(enc), scopes, created, expires)
}

func (s *Store) scanDevice(sc interface{ Scan(...any) error }, a RemoteAuth) (Device, error) {
	var d Device
	var scopes, created, expires string
	var used, revoked sql.NullString
	var mac []byte
	if err := sc.Scan(&d.ID, &d.Name, &d.PublicKey, &d.EncKey, &scopes, &created, &expires, &used, &revoked, &mac); err != nil {
		return d, err
	}
	d.Scopes, _ = decodeScopes(scopes)
	d.CreatedAt, d.ExpiresAt = parseTime(created), parseTime(expires)
	if used.Valid {
		t := parseTime(used.String)
		d.LastUsedAt = &t
	}
	if revoked.Valid {
		t := parseTime(revoked.String)
		d.RevokedAt = &t
	}
	now := s.Now()
	d.Valid = a.ok() && !revoked.Valid && now.Before(d.ExpiresAt) && !now.Before(d.CreatedAt) && hmac.Equal(mac, deviceMAC(a, d.ID, d.Name, d.PublicKey, d.EncKey, scopes, created, expires))
	return d, nil
}

// AddDevice spends a device enrollment link and binds its public key. The
// scopes and lifetime come from the link, never from the device.
func (s *Store) AddDevice(a RemoteAuth, tokenHash, publicKey, encKey []byte) (Device, error) {
	var d Device
	err := s.tx(func(tx *sql.Tx) error {
		r, err := s.spend(tx, a, EnrollDevice, tokenHash)
		if err != nil {
			return err
		}
		start := parseTime(s.now())
		created, expires := formatTime(start), formatTime(start.Add(time.Duration(r.ttl)*time.Second))
		res, err := tx.Exec(`INSERT INTO devices(name, public_key, enc_key, scopes, created_at, expires_at, mac) VALUES (?, ?, ?, ?, ?, ?, ?)`, r.name, publicKey, encKey, r.scopes, created, expires, []byte{})
		if err != nil {
			return fmt.Errorf("store device: %w", err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE devices SET mac=? WHERE id=?`, deviceMAC(a, id, r.name, publicKey, encKey, r.scopes, created, expires), id); err != nil {
			return err
		}
		scopes, _ := decodeScopes(r.scopes)
		d = Device{ID: id, Name: r.name, PublicKey: publicKey, EncKey: encKey, Scopes: scopes, CreatedAt: parseTime(created), ExpiresAt: parseTime(expires), Valid: true}
		return s.logEvent(tx, ActionDeviceAdd, "", "", "", fmt.Sprintf("%s (#%d) for %s", r.name, id, scopePaths(scopes)))
	})
	return d, err
}

// GetDevice returns a valid device or ErrInvalid.
func (s *Store) GetDevice(a RemoteAuth, id int64) (Device, error) {
	d, err := s.scanDevice(s.db.QueryRow(deviceSelect+` WHERE id=?`, id), a)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !d.Valid {
		return d, ErrInvalid
	}
	return d, err
}

func (s *Store) ListDevices(a RemoteAuth) ([]Device, error) {
	rows, err := s.db.Query(deviceSelect + ` ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		d, err := s.scanDevice(rows, a)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) TouchDevice(id int64) error {
	_, err := s.db.Exec(`UPDATE devices SET last_used_at=? WHERE id=?`, s.now(), id)
	return err
}

func (s *Store) RevokeDevice(id int64) error {
	return s.tx(func(tx *sql.Tx) error {
		var name string
		if err := tx.QueryRow(`SELECT name FROM devices WHERE id=? AND revoked_at IS NULL`, id).Scan(&name); errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("device %d: %w", id, ErrNotFound)
		} else if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE devices SET revoked_at=? WHERE id=?`, s.now(), id); err != nil {
			return err
		}
		return s.logEvent(tx, ActionDeviceRevoke, "", "", "", name)
	})
}
