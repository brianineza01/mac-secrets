// Package vaultsync keeps one vault in step across Macs through an object
// store (Cloudflare R2 or any S3 API). Each Mac appends encrypted records to
// its own folder in the bucket and applies the other Macs' records to its
// local database. Records are sealed with a sync key that never leaves the
// Macs except inside a connection code; secret values inside them stay
// sealed with the master key, which is never uploaded at all.
package vaultsync

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/brianineza/mac-secrets/internal/crypto"
	"github.com/brianineza/mac-secrets/internal/keychain"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
)

// Format is the record format this build writes and reads.
const Format = 1

// Meta keys holding the non-secret half of the connection.
const (
	metaVaultID     = "sync_vault_id"
	metaEndpoint    = "sync_endpoint"
	metaBucket      = "sync_bucket"
	metaAccessKeyID = "sync_access_key_id"
	metaLastCheck   = "sync_last_check"
	metaLastError   = "sync_last_error"
	metaLastPush    = "sync_last_push"
)

var configMeta = []string{metaVaultID, metaEndpoint, metaBucket, metaAccessKeyID, metaLastCheck, metaLastError, metaLastPush, store.MetaSyncDeviceName}

// batchSize caps the items or events in one record.
const batchSize = 500

// padTo rounds sealed records up so their size says little about content.
const padTo = 4096

// ErrNotConfigured means sync has not been set up on this Mac.
var ErrNotConfigured = errors.New(`sync is not set up on this Mac: run "mac-secrets sync setup" or "mac-secrets sync join"`)

// ErrBusy means another mac-secrets process is syncing this vault.
var ErrBusy = errors.New("another mac-secrets process is syncing this vault")

// Engine syncs one vault.
type Engine struct {
	Vault *vault.Vault
	// NewBucket opens storage for a connection; NewS3 when nil.
	NewBucket func(Connection) (Bucket, error)
	// LockPath, when set, is a file locked while syncing so the agent and a
	// command never sync the same vault at once.
	LockPath string

	conn   *Connection
	bucket Bucket
}

func (e *Engine) store() *store.Store { return e.Vault.Store }

func (e *Engine) service() string {
	if e.Vault.Service != "" {
		return e.Vault.Service
	}
	return vault.DefaultService
}

func syncKeyAccount(vaultID string) string { return "sync-key-" + vaultID }
func secretAccount(vaultID string) string  { return "sync-storage-secret-" + vaultID }

// Enabled reports whether sync is set up.
func (e *Engine) Enabled() (bool, error) { return e.store().SyncEnabled() }

// Connection loads the saved connection, secrets included.
func (e *Engine) Connection() (Connection, error) {
	if e.conn != nil {
		return *e.conn, nil
	}
	on, err := e.Enabled()
	if err != nil {
		return Connection{}, err
	}
	if !on {
		return Connection{}, ErrNotConfigured
	}
	var c Connection
	for k, dst := range map[string]*string{metaVaultID: &c.VaultID, metaEndpoint: &c.Endpoint, metaBucket: &c.Bucket, metaAccessKeyID: &c.AccessKeyID} {
		if *dst, _, err = e.store().GetMeta(k); err != nil {
			return Connection{}, err
		}
	}
	key, err := e.Vault.Keys.Get(e.service(), syncKeyAccount(c.VaultID))
	if err != nil {
		return Connection{}, fmt.Errorf("read the sync key from the Keychain: %w", err)
	}
	secret, err := e.Vault.Keys.Get(e.service(), secretAccount(c.VaultID))
	if err != nil {
		return Connection{}, fmt.Errorf("read the storage secret from the Keychain: %w", err)
	}
	if len(key) != crypto.KeySize {
		return Connection{}, errors.New("the sync key in the Keychain is malformed")
	}
	c.SyncKey, c.SecretAccessKey = key, string(secret)
	e.conn = &c
	return c, nil
}

func (e *Engine) open(c Connection) (Bucket, error) {
	if e.bucket != nil {
		return e.bucket, nil
	}
	newBucket := e.NewBucket
	if newBucket == nil {
		newBucket = NewS3
	}
	b, err := newBucket(c)
	if err != nil {
		return nil, err
	}
	e.bucket = b
	return b, nil
}

// lock takes the sync lock without waiting.
func (e *Engine) lock() (func(), error) {
	if e.LockPath == "" {
		return func() {}, nil
	}
	f, err := os.OpenFile(e.LockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, err
	}
	return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}

// ---- keys, names and sealing ----

type keys struct {
	vaultID string
	sealKey []byte
	prefix  string
}

func deriveKeys(c Connection) (keys, error) {
	if len(c.SyncKey) != crypto.KeySize || len(c.VaultID) != 32 {
		return keys{}, errors.New("malformed sync key or vault id")
	}
	rk, err := hkdf.Key(sha256.New, c.SyncKey, nil, "mac-secrets:sync:records:v1", crypto.KeySize)
	if err != nil {
		return keys{}, err
	}
	m := hmac.New(sha256.New, c.SyncKey)
	m.Write([]byte("mac-secrets:sync:prefix:v1|" + c.VaultID))
	return keys{vaultID: c.VaultID, sealKey: rk, prefix: "mac-secrets/" + hex.EncodeToString(m.Sum(nil))[:32] + "/"}, nil
}

func (k keys) header() string         { return k.prefix + "header" }
func (k keys) devices() string        { return k.prefix + "d/" }
func (k keys) head(dev string) string { return k.prefix + "d/" + dev + "/head" }
func (k keys) recordAt(dev string, seq int64) string {
	return fmt.Sprintf("%sd/%s/r/%012d", k.prefix, dev, seq)
}

func (k keys) aad(kind, dev string, seq int64) []byte {
	return fmt.Appendf(nil, "mac-secrets-sync:v1|vault:%s|device:%s|kind:%s|seq:%d", k.vaultID, dev, kind, seq)
}

// seal pads JSON with trailing spaces (still valid JSON) to a multiple of
// padTo and encrypts it bound to its place in the bucket.
func (k keys) seal(v any, kind, dev string, seq int64) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if n := (len(b) + padTo - 1) / padTo * padTo; n > len(b) {
		b = append(b, []byte(strings.Repeat(" ", n-len(b)))...)
	}
	return crypto.Seal(k.sealKey, b, k.aad(kind, dev, seq))
}

func (k keys) open(sealed []byte, v any, kind, dev string, seq int64) error {
	pt, err := crypto.Open(k.sealKey, sealed, k.aad(kind, dev, seq))
	if err != nil {
		return fmt.Errorf("%s of %s cannot be opened with this sync key (wrong code, or the object was tampered with)", kind, dev)
	}
	return json.Unmarshal(pt, v)
}

func hashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type header struct {
	Format    int    `json:"format"`
	VaultID   string `json:"vault_id"`
	KeyID     string `json:"key_id"`
	KeyCheck  string `json:"key_check"`
	CreatedAt string `json:"created_at"`
	CreatedBy string `json:"created_by"`
}

type head struct {
	Format int    `json:"format"`
	Device string `json:"device"`
	Name   string `json:"name"`
	Seq    int64  `json:"seq"`
	At     string `json:"at"`
}

type record struct {
	Format int               `json:"format"`
	Vault  string            `json:"vault"`
	Device string            `json:"device"`
	Name   string            `json:"name"`
	Seq    int64             `json:"seq"`
	Prev   string            `json:"prev"`
	At     string            `json:"at"`
	Seen   map[string]int64  `json:"seen,omitempty"`
	Items  []store.SyncItem  `json:"items,omitempty"`
	Events []store.SyncEvent `json:"events,omitempty"`
}

func now() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// ---- setup, join, leave ----

// SetupOptions describe the storage for a new synced vault.
type SetupOptions struct {
	Endpoint        string
	Bucket          string
	AccessKeyID     string
	SecretAccessKey string
	DeviceName      string
}

// Setup makes this Mac the first in a synced vault: it creates the master
// key if needed, uploads everything and returns the connection for the
// other Mac.
func (e *Engine) Setup(ctx context.Context, o SetupOptions) (Connection, error) {
	if on, err := e.Enabled(); err != nil || on {
		if err == nil {
			err = errors.New(`sync is already set up on this Mac: "mac-secrets sync code" prints the connection code, "mac-secrets sync leave" stops syncing`)
		}
		return Connection{}, err
	}
	mk, err := e.Vault.LoadMasterKey(true)
	if err != nil {
		return Connection{}, err
	}
	if _, err := e.Vault.UpgradeCiphertexts(); err != nil {
		return Connection{}, err
	}
	syncKey, err := crypto.NewKey()
	if err != nil {
		return Connection{}, err
	}
	c := Connection{VaultID: randomHex(16), SyncKey: syncKey, Endpoint: o.Endpoint, Bucket: o.Bucket,
		AccessKeyID: o.AccessKeyID, SecretAccessKey: o.SecretAccessKey}
	if err := e.start(ctx, c, mk, o.DeviceName); err != nil {
		return Connection{}, err
	}
	return c, nil
}

// start writes the header and saves the connection, then uploads.
func (e *Engine) start(ctx context.Context, c Connection, mk vault.MasterKey, name string) error {
	k, err := deriveKeys(c)
	if err != nil {
		return err
	}
	b, err := e.open(c)
	if err != nil {
		return err
	}
	dev, err := e.store().DeviceID()
	if err != nil {
		return err
	}
	sealed, err := k.seal(header{Format: Format, VaultID: c.VaultID, KeyID: mk.ID, KeyCheck: mk.Check, CreatedAt: now(), CreatedBy: dev}, "header", "", 0)
	if err != nil {
		return err
	}
	if err := b.Put(ctx, k.header(), sealed); err != nil {
		return err
	}
	if err := e.save(c, name); err != nil {
		return err
	}
	if err := e.store().EnableSync(); err != nil {
		return err
	}
	_, err = e.Push(ctx)
	return err
}

// save stores the connection: secrets in the Keychain, the rest in meta.
func (e *Engine) save(c Connection, name string) error {
	keys := e.Vault.Keys
	for _, item := range []struct {
		account, label string
		data           []byte
	}{
		{syncKeyAccount(c.VaultID), "mac-secrets sync key", c.SyncKey},
		{secretAccount(c.VaultID), "mac-secrets sync storage secret", []byte(c.SecretAccessKey)},
	} {
		keys.Delete(e.service(), item.account)
		if err := keys.Add(e.service(), item.account, item.label, item.data); err != nil {
			return fmt.Errorf("store %s in the Keychain: %w", item.label, err)
		}
	}
	if err := e.store().SetMetas(map[string]string{
		metaVaultID: c.VaultID, metaEndpoint: c.Endpoint, metaBucket: c.Bucket, metaAccessKeyID: c.AccessKeyID,
		store.MetaSyncDeviceName: name,
	}); err != nil {
		return err
	}
	e.conn = &c
	return nil
}

// JoinResult reports what Join did.
type JoinResult struct {
	Pulled       PullResult
	Reencrypted  int  // local values re-encrypted with the shared master key
	NeedsKey     bool // values can't be read here until the master key is imported
	LocalSecrets int  // secrets this Mac had before joining
}

// Join connects this Mac to a vault set up elsewhere. mk is the other Mac's
// master key, or nil to add it later; it is required when this Mac already
// holds secrets, because they must be re-encrypted with the shared key
// before they can be uploaded.
func (e *Engine) Join(ctx context.Context, c Connection, mk *vault.MasterKey, name string) (JoinResult, error) {
	var res JoinResult
	k, err := deriveKeys(c)
	if err != nil {
		return res, err
	}
	b, err := e.open(c)
	if err != nil {
		return res, err
	}
	data, _, err := b.Get(ctx, k.header(), "")
	if errors.Is(err, ErrNotFound) {
		return res, errors.New("no synced vault found in the bucket for this connection code")
	}
	if err != nil {
		return res, err
	}
	var h header
	if err := k.open(data, &h, "header", "", 0); err != nil {
		return res, errors.New("the connection code does not open this vault: copy the code again")
	}
	if h.Format > Format {
		return res, fmt.Errorf("the vault uses sync format %d: update mac-secrets", h.Format)
	}
	if on, err := e.Enabled(); err != nil {
		return res, err
	} else if on {
		if err := e.Leave(); err != nil {
			return res, err
		}
		e.bucket = b
	}

	if res.LocalSecrets, err = e.store().CountSecrets(); err != nil {
		return res, err
	}
	current, err := e.Vault.KeyID()
	if err != nil {
		return res, err
	}
	switch {
	case mk != nil:
		if mk.ID != h.KeyID {
			return res, errors.New("that master key belongs to a different vault")
		}
		shared := vault.MasterKey{ID: mk.ID, Key: mk.Key, Check: h.KeyCheck}
		if res.Reencrypted, err = e.Vault.AdoptMasterKey(shared); err != nil {
			return res, err
		}
	case current == h.KeyID:
		// Already sharing the key (a rejoin).
	case res.LocalSecrets > 0:
		noun := "secrets"
		if res.LocalSecrets == 1 {
			noun = "secret"
		}
		return res, fmt.Errorf("this Mac has %d %s sealed with its own master key: pass the other Mac's master key (\"mac-secrets key export\" there) so they can be re-encrypted before upload", res.LocalSecrets, noun)
	default:
		if err := e.Vault.AdoptMasterKeyID(h.KeyID, h.KeyCheck); err != nil {
			return res, err
		}
	}
	if _, err := e.Vault.Keys.Get(e.service(), h.KeyID); err != nil {
		res.NeedsKey = true
	} else if _, err := e.Vault.UpgradeCiphertexts(); err != nil {
		return res, err
	}

	if err := e.save(c, name); err != nil {
		return res, err
	}
	// Apply the other Macs' logs before stamping anything of ours, so only
	// what this Mac alone has is uploaded as new.
	if res.Pulled, err = e.pull(ctx, c); err != nil {
		e.store().DisableSync(configMeta...)
		return res, err
	}
	if err := e.store().EnableSync(); err != nil {
		return res, err
	}
	_, err = e.Push(ctx)
	return res, err
}

// Leave stops syncing on this Mac. The local vault stays as it is.
func (e *Engine) Leave() error {
	id, _, err := e.store().GetMeta(metaVaultID)
	if err != nil {
		return err
	}
	if err := e.store().DisableSync(configMeta...); err != nil {
		return err
	}
	if id != "" {
		e.Vault.Keys.Delete(e.service(), syncKeyAccount(id))
		e.Vault.Keys.Delete(e.service(), secretAccount(id))
	}
	e.conn, e.bucket = nil, nil
	return nil
}

// Rotate moves the vault to a new sync key and bucket prefix, optionally
// with new storage credentials, and deletes the old prefix. Every other Mac
// has to join again with the new code.
func (e *Engine) Rotate(ctx context.Context, newSecret, newAccessKeyID string) (Connection, error) {
	old, err := e.Connection()
	if err != nil {
		return Connection{}, err
	}
	name, _, _ := e.store().GetMeta(store.MetaSyncDeviceName)
	oldKeys, _ := deriveKeys(old)
	oldBucket, err := e.open(old)
	if err != nil {
		return Connection{}, err
	}
	o := SetupOptions{Endpoint: old.Endpoint, Bucket: old.Bucket, AccessKeyID: old.AccessKeyID, SecretAccessKey: old.SecretAccessKey, DeviceName: name}
	if newSecret != "" {
		o.SecretAccessKey = newSecret
	}
	if newAccessKeyID != "" {
		o.AccessKeyID = newAccessKeyID
	}
	if err := e.Leave(); err != nil {
		return Connection{}, err
	}
	c, err := e.Setup(ctx, o)
	if err != nil {
		return Connection{}, err
	}
	// Best effort: the old prefix only holds records sealed with the old key.
	if keys, err := oldBucket.Keys(ctx, oldKeys.prefix); err == nil {
		for _, key := range keys {
			oldBucket.Delete(ctx, key)
		}
	}
	return c, nil
}

// ---- push and pull ----

// Push uploads everything changed on this Mac and returns how many records
// it uploaded.
func (e *Engine) Push(ctx context.Context) (int, error) {
	c, err := e.Connection()
	if err != nil {
		return 0, err
	}
	unlock, err := e.lock()
	if err != nil {
		return 0, err
	}
	defer unlock()
	n, err := e.push(ctx, c)
	e.record(err)
	return n, err
}

func (e *Engine) push(ctx context.Context, c Connection) (int, error) {
	k, err := deriveKeys(c)
	if err != nil {
		return 0, err
	}
	b, err := e.open(c)
	if err != nil {
		return 0, err
	}
	s := e.store()
	dev, err := s.DeviceID()
	if err != nil {
		return 0, err
	}
	name, _, _ := s.GetMeta(store.MetaSyncDeviceName)
	for {
		staged, err := s.StageOutgoing(batchSize, func(seq int64, prev string, seen map[string]int64, items []store.SyncItem, events []store.SyncEvent) ([]byte, string, error) {
			sealed, err := k.seal(record{Format: Format, Vault: c.VaultID, Device: dev, Name: name, Seq: seq, Prev: prev, At: now(),
				Seen: seen, Items: items, Events: events}, "record", dev, seq)
			if err != nil {
				return nil, "", err
			}
			return sealed, hashOf(sealed), nil
		})
		if err != nil {
			return 0, err
		}
		if !staged {
			break
		}
	}
	out, err := s.OutgoingRecords()
	if err != nil || len(out) == 0 {
		return 0, err
	}
	for _, o := range out {
		if err := b.Put(ctx, k.recordAt(dev, o.Seq), o.Data); err != nil {
			return 0, err
		}
		if err := s.DropOutgoing(o.Seq); err != nil {
			return 0, err
		}
	}
	seq, err := s.LocalSeq()
	if err != nil {
		return 0, err
	}
	sealed, err := k.seal(head{Format: Format, Device: dev, Name: name, Seq: seq, At: now()}, "head", dev, 0)
	if err != nil {
		return 0, err
	}
	if err := b.Put(ctx, k.head(dev), sealed); err != nil {
		return 0, err
	}
	s.SetMeta(metaLastPush, now())
	return len(out), nil
}

// PullResult sums what Pull applied.
type PullResult struct {
	Records   int `json:"records"`
	Items     int `json:"items"`
	Events    int `json:"events"`
	Conflicts int `json:"conflicts"`
}

// Pull applies new records from every other Mac.
func (e *Engine) Pull(ctx context.Context) (PullResult, error) {
	c, err := e.Connection()
	if err != nil {
		return PullResult{}, err
	}
	unlock, err := e.lock()
	if err != nil {
		return PullResult{}, err
	}
	defer unlock()
	res, err := e.pull(ctx, c)
	e.record(err)
	return res, err
}

// record keeps the outcome of the latest network round for status.
func (e *Engine) record(err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	e.store().SetMetas(map[string]string{metaLastError: msg, metaLastCheck: now()})
}

func (e *Engine) pull(ctx context.Context, c Connection) (PullResult, error) {
	var res PullResult
	k, err := deriveKeys(c)
	if err != nil {
		return res, err
	}
	b, err := e.open(c)
	if err != nil {
		return res, err
	}
	s := e.store()
	me, err := s.DeviceID()
	if err != nil {
		return res, err
	}
	devices, err := b.Dirs(ctx, k.devices())
	if err != nil {
		return res, err
	}
	peers, err := s.Peers()
	if err != nil {
		return res, err
	}
	known := map[string]store.Peer{}
	for _, p := range peers {
		known[p.Device] = p
	}
	for _, dev := range devices {
		if dev == me {
			continue
		}
		p := known[dev]
		data, etag, err := b.Get(ctx, k.head(dev), p.HeadETag)
		if errors.Is(err, ErrNotModified) || errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return res, err
		}
		var h head
		if err := k.open(data, &h, "head", dev, 0); err != nil {
			return res, err
		}
		if h.Format > Format {
			return res, fmt.Errorf("%s uses sync format %d: update mac-secrets on this Mac", h.Name, h.Format)
		}
		for seq := p.Seq + 1; seq <= h.Seq; seq++ {
			sealed, _, err := b.Get(ctx, k.recordAt(dev, seq), "")
			if errors.Is(err, ErrNotFound) {
				return res, fmt.Errorf("%w: record %d from %s is missing from the bucket", store.ErrSyncGap, seq, h.Name)
			}
			if err != nil {
				return res, err
			}
			var r record
			if err := k.open(sealed, &r, "record", dev, seq); err != nil {
				return res, err
			}
			if r.Format > Format {
				return res, fmt.Errorf("%s uses sync format %d: update mac-secrets on this Mac", r.Name, r.Format)
			}
			if r.Vault != c.VaultID || r.Device != dev || r.Seq != seq {
				return res, fmt.Errorf("record %d from %s is not where it claims to be", seq, dev)
			}
			ar, err := s.ApplyRecord(store.PeerRecord{Device: dev, Name: r.Name, Seq: seq, Hash: hashOf(sealed), Prev: r.Prev,
				At: r.At, Seen: r.Seen, Items: r.Items, Events: r.Events})
			if err != nil {
				return res, err
			}
			if !ar.Skipped {
				res.Records++
				res.Items += ar.Items
				res.Events += ar.Events
				res.Conflicts += ar.Conflicts
			}
		}
		if err := s.SetPeerHead(dev, h.Name, etag); err != nil {
			return res, err
		}
	}
	return res, nil
}

// SyncResult is one round of Sync.
type SyncResult struct {
	Pushed int        `json:"pushed"`
	Pulled PullResult `json:"pulled"`
}

// Sync uploads local changes, then applies other Macs' changes, and records
// the outcome for status.
func (e *Engine) Sync(ctx context.Context) (SyncResult, error) {
	var res SyncResult
	c, err := e.Connection()
	if err != nil {
		return res, err
	}
	unlock, err := e.lock()
	if err != nil {
		return res, err
	}
	defer unlock()
	res.Pushed, err = e.push(ctx, c)
	if err == nil {
		res.Pulled, err = e.pull(ctx, c)
	}
	e.record(err)
	return res, err
}

// ---- status ----

// Device is one Mac in the synced vault.
type Device struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	This       bool      `json:"this"`
	LastChange time.Time `json:"last_change,omitzero"` // other Macs: their newest record applied here
}

// Status describes sync on this Mac.
type Status struct {
	Enabled    bool              `json:"enabled"`
	Endpoint   string            `json:"endpoint,omitempty"`
	Bucket     string            `json:"bucket,omitempty"`
	VaultID    string            `json:"vault_id,omitempty"`
	Devices    []Device          `json:"devices"`
	Pending    store.SyncPending `json:"pending"`
	Conflicts  int               `json:"conflicts"`
	LastCheck  time.Time         `json:"last_check,omitzero"`
	LastPush   time.Time         `json:"last_push,omitzero"`
	LastError  string            `json:"last_error,omitempty"`
	HasKey     bool              `json:"has_master_key"`
	DeviceID   string            `json:"device_id"`
	DeviceName string            `json:"device_name,omitempty"`
}

// Status reads sync state without touching the network.
func (e *Engine) Status() (Status, error) {
	s := e.store()
	var st Status
	var err error
	if st.Enabled, err = e.Enabled(); err != nil {
		return st, err
	}
	if st.DeviceID, err = s.DeviceID(); err != nil {
		return st, err
	}
	meta := func(k string) string { v, _, _ := s.GetMeta(k); return v }
	parse := func(v string) time.Time { t, _ := time.Parse(time.RFC3339Nano, v); return t }
	st.DeviceName = meta(store.MetaSyncDeviceName)
	if !st.Enabled {
		return st, nil
	}
	st.Endpoint, st.Bucket, st.VaultID = meta(metaEndpoint), meta(metaBucket), meta(metaVaultID)
	st.LastCheck, st.LastPush, st.LastError = parse(meta(metaLastCheck)), parse(meta(metaLastPush)), meta(metaLastError)
	if st.Pending, err = s.SyncPending(); err != nil {
		return st, err
	}
	cs, err := s.ListConflicts()
	if err != nil {
		return st, err
	}
	st.Conflicts = len(cs)
	if id, _ := e.Vault.KeyID(); id != "" {
		_, kerr := e.Vault.Keys.Get(e.service(), id)
		st.HasKey = kerr == nil
	} else {
		st.HasKey = true // nothing stored yet; a key is created on first add
	}
	st.Devices = append(st.Devices, Device{ID: st.DeviceID, Name: st.DeviceName, This: true, LastChange: st.LastPush})
	peers, err := s.Peers()
	if err != nil {
		return st, err
	}
	for _, p := range peers {
		st.Devices = append(st.Devices, Device{ID: p.Device, Name: p.Name, LastChange: p.LastChange})
	}
	return st, nil
}

// IsKeychainMissing reports a Keychain lookup that found nothing.
func IsKeychainMissing(err error) bool { return errors.Is(err, keychain.ErrNotFound) }
