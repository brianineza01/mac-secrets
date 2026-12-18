package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

// syncPair moves records between stores the way the sync engine does, with
// JSON standing in for the sealed bytes.
type syncPair struct {
	t *testing.T
}

func openSync(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

type wire struct {
	Prev   string
	Seen   map[string]int64
	Items  []SyncItem
	Events []SyncEvent
}

// push stages everything pending on from and returns its records.
func push(t *testing.T, from *Store) []PeerRecord {
	t.Helper()
	dev, _ := from.DeviceID()
	for {
		ok, err := from.StageOutgoing(100, func(seq int64, prev string, seen map[string]int64, items []SyncItem, events []SyncEvent) ([]byte, string, error) {
			b, err := json.Marshal(wire{prev, seen, items, events})
			sum := sha256.Sum256(b)
			return b, hex.EncodeToString(sum[:]), err
		})
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			break
		}
	}
	out, err := from.OutgoingRecords()
	if err != nil {
		t.Fatal(err)
	}
	var recs []PeerRecord
	for _, o := range out {
		var w wire
		json.Unmarshal(o.Data, &w)
		sum := sha256.Sum256(o.Data)
		recs = append(recs, PeerRecord{Device: dev, Name: "mac-" + dev[:4], Seq: o.Seq, Hash: hex.EncodeToString(sum[:]), Prev: w.Prev, Seen: w.Seen, Items: w.Items, Events: w.Events})
		from.DropOutgoing(o.Seq)
	}
	return recs
}

func apply(t *testing.T, to *Store, recs []PeerRecord) ApplyResult {
	t.Helper()
	var total ApplyResult
	for _, r := range recs {
		res, err := to.ApplyRecord(r)
		if err != nil {
			t.Fatal(err)
		}
		total.Items += res.Items
		total.Events += res.Events
		total.Conflicts += res.Conflicts
	}
	return total
}

func activeValues(t *testing.T, s *Store, project, env string) map[string]string {
	t.Helper()
	e, err := s.GetEnv(project, env)
	if err != nil {
		t.Fatal(err)
	}
	secs, err := s.ListSecrets(e, false)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, sec := range secs {
		out[sec.Name] = string(sec.Ciphertext)
	}
	return out
}

func TestSyncConvergesAndKeepsConflicts(t *testing.T) {
	a, b := openSync(t), openSync(t)
	if err := a.EnableSync(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.CreateProject("app", []string{"dev", "prod"}); err != nil {
		t.Fatal(err)
	}
	dev, _ := a.GetEnv("app", "dev")
	a.InsertSecret(dev, "API_KEY", []byte("ct-a1"), "sk-")
	a.InsertSecret(dev, "OLD", []byte("ct-old"), "")
	prod, _ := a.GetEnv("app", "prod")
	if err := a.SetUnlockPolicy(prod, 3600); err != nil {
		t.Fatal(err)
	}

	// b joins: applies a's log first, then enables sync for its own items.
	bdef, _ := b.GetEnv("default", "default")
	b.InsertSecret(bdef, "LOCAL_ONLY", []byte("ct-b"), "")
	res := apply(t, b, push(t, a))
	if res.Conflicts != 0 {
		t.Fatalf("conflicts on join = %d", res.Conflicts)
	}
	if err := b.EnableSync(); err != nil {
		t.Fatal(err)
	}
	if got := activeValues(t, b, "app", "dev"); got["API_KEY"] != "ct-a1" || got["OLD"] != "ct-old" {
		t.Fatalf("b app/dev = %v", got)
	}
	if e, _ := b.GetEnv("app", "prod"); e.UnlockTTLSeconds != 3600 {
		t.Fatalf("policy not synced: %d", e.UnlockTTLSeconds)
	}
	apply(t, a, push(t, b))
	if got := activeValues(t, a, "default", "default"); got["LOCAL_ONLY"] != "ct-b" {
		t.Fatalf("a did not get b's secret: %v", got)
	}

	// Sequential edit: b updates on top of a's value, no conflict.
	bdev, _ := b.GetEnv("app", "dev")
	b.UpdateSecret(bdev, "API_KEY", []byte("ct-b2"), "sk-")
	if r := apply(t, a, push(t, b)); r.Conflicts != 0 {
		t.Fatalf("sequential edit made %d conflicts", r.Conflicts)
	}
	if got := activeValues(t, a, "app", "dev"); got["API_KEY"] != "ct-b2" {
		t.Fatalf("a API_KEY = %q", got["API_KEY"])
	}

	// Concurrent edits: both change API_KEY; the later (b) wins everywhere and
	// both Macs keep a's value as a conflict. Rename and removal ride along.
	a.UpdateSecret(dev, "API_KEY", []byte("ct-a3"), "sk-")
	time.Sleep(3 * time.Millisecond) // versions have millisecond resolution
	b.UpdateSecret(bdev, "API_KEY", []byte("ct-b3"), "sk-")
	a.RenameSecret(dev, "OLD", "NEW", func(ct []byte) ([]byte, error) { return []byte("ct-new"), nil })
	fromA, fromB := push(t, a), push(t, b)
	ra, rb := apply(t, a, fromB), apply(t, b, fromA)
	for _, s := range []*Store{a, b} {
		got := activeValues(t, s, "app", "dev")
		if got["API_KEY"] != "ct-b3" || got["NEW"] != "ct-new" || got["OLD"] != "" {
			t.Fatalf("diverged: %v", got)
		}
		cs, _ := s.ListConflicts()
		if len(cs) != 1 || string(cs[0].Ciphertext) != "ct-a3" {
			t.Fatalf("conflicts = %+v", cs)
		}
	}
	if ra.Conflicts != 1 || rb.Conflicts != 1 {
		t.Fatalf("conflict counts a=%d b=%d", ra.Conflicts, rb.Conflicts)
	}
	// Applying produced nothing to upload: no echo.
	if p, _ := a.SyncPending(); p.Items != 0 {
		t.Fatalf("apply queued %d items", p.Items)
	}

	// History travels with the device that wrote it.
	evs, _ := a.ListEvents(EventFilter{Project: "default", Secret: "LOCAL_ONLY"})
	if len(evs) == 0 || evs[0].Device == "" {
		t.Fatalf("events from b = %+v", evs)
	}

	// Environment removed on a while b adds to it: removal wins, b's new
	// secret is kept as a conflict on both.
	b.InsertSecret(bdev, "LATE", []byte("ct-late"), "")
	if err := a.DeleteEnv("app", "dev"); err != nil {
		t.Fatal(err)
	}
	fromA, fromB = push(t, a), push(t, b)
	apply(t, a, fromB)
	apply(t, b, fromA)
	for _, s := range []*Store{a, b} {
		if _, err := s.GetEnv("app", "dev"); err == nil {
			t.Fatal("env should be gone")
		}
		cs, _ := s.ListConflicts()
		found := false
		for _, c := range cs {
			found = found || (c.Secret == "LATE" && string(c.Ciphertext) == "ct-late")
		}
		if !found {
			t.Fatalf("LATE not kept on %p: %+v", s, cs)
		}
	}
}

func TestApplyRecordRejectsGaps(t *testing.T) {
	a, b := openSync(t), openSync(t)
	a.EnableSync()
	a.CreateProject("one", nil)
	r1 := push(t, a)
	a.CreateProject("two", nil)
	r2 := push(t, a)
	if _, err := b.ApplyRecord(r2[0]); err == nil {
		t.Fatal("applied record 2 before 1")
	}
	apply(t, b, r1)
	tampered := r2[0]
	tampered.Prev = "bogus"
	if _, err := b.ApplyRecord(tampered); err == nil {
		t.Fatal("accepted a broken chain")
	}
	apply(t, b, r2)
	if res, err := b.ApplyRecord(r2[0]); err != nil || !res.Skipped {
		t.Fatalf("replay: %+v %v", res, err)
	}
}
