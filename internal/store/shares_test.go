package store

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

type shareFixture struct {
	s   *Store
	env Env
	now time.Time
}

func newShareFixture(t *testing.T) *shareFixture {
	t.Helper()
	f := &shareFixture{s: openTest(t), now: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)}
	f.s.Now = func() time.Time { return f.now }
	if _, err := f.s.CreateProject("app", []string{"prod"}); err != nil {
		t.Fatal(err)
	}
	var err error
	if f.env, err = f.s.GetEnv("app", "prod"); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"API_KEY", "DB_URL"} {
		if err := f.s.InsertSecret(f.env, n, []byte{1, 2, 3}, ""); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *shareFixture) share(t *testing.T, id string, names []string, uses int) Share {
	t.Helper()
	sh := Share{ID: id, Names: names, WholeEnv: len(names) == 0, Label: "alice", Origin: "https://s.example", ExpiresAt: f.now.Add(24 * time.Hour), MaxUses: uses, KeyID: "k", KeySealed: []byte("sealed")}
	if err := f.s.CreateShare(f.env, sh); err != nil {
		t.Fatal(err)
	}
	got, err := f.s.GetShare(id)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func (f *shareFixture) request(t *testing.T, shareID, id string) ShareRequest {
	t.Helper()
	r, err := f.s.CreateShareRequest(ShareRequest{ID: id, ShareID: shareID, Requester: "Alice", ClientIP: "203.0.113.7", PublicKey: []byte("pub-" + id), Code: "123 456"})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestShareLifecycle(t *testing.T) {
	f := newShareFixture(t)
	sh := f.share(t, "share-one", []string{"API_KEY"}, 1)
	if sh.Env.ID != f.env.ID || !slices.Equal(sh.Names, []string{"API_KEY"}) || sh.WholeEnv || sh.State(f.now) != ShareActive {
		t.Fatalf("share = %+v", sh)
	}
	r := f.request(t, sh.ID, "req-1")
	if r.Status != RequestPending || !r.ExpiresAt.Equal(f.now.Add(ShareRequestTTL)) {
		t.Fatalf("request = %+v", r)
	}
	// Nothing to collect before approval.
	got, err := f.s.CollectShareDelivery(sh.ID, r.ID)
	if err != nil || got.Status != RequestPending || got.Envelope != nil {
		t.Fatalf("collect before approval = %+v, %v", got, err)
	}
	other := f.request(t, sh.ID, "req-2")
	if err := f.s.ApproveShareRequest(r.ID, f.env, []string{"API_KEY"}, []byte("envelope")); err != nil {
		t.Fatal(err)
	}
	// The last use cancels the other waiter and stops new requests.
	if o, _ := f.s.GetShareRequest(other.ID); o.Status != RequestCanceled {
		t.Fatalf("other request = %s", o.Status)
	}
	if _, err := f.s.CreateShareRequest(ShareRequest{ID: "req-3", ShareID: sh.ID, PublicKey: []byte("p"), Code: "1"}); !errors.Is(err, ErrShareInactive) {
		t.Fatalf("request on used share: %v", err)
	}
	if err := f.s.ApproveShareRequest(r.ID, f.env, []string{"API_KEY"}, []byte("again")); !errors.Is(err, ErrRequestClosed) {
		t.Fatalf("second approval: %v", err)
	}
	// Delivered exactly once, and the envelope is gone afterwards.
	got, err = f.s.CollectShareDelivery(sh.ID, r.ID)
	if err != nil || got.Status != RequestDelivered || string(got.Envelope) != "envelope" {
		t.Fatalf("collect = %+v, %v", got, err)
	}
	got, err = f.s.CollectShareDelivery(sh.ID, r.ID)
	if err != nil || got.Status != RequestDelivered || got.Envelope != nil {
		t.Fatalf("second collect = %+v, %v", got, err)
	}
	var stored int
	if err := f.s.db.QueryRow(`SELECT COUNT(*) FROM share_requests WHERE envelope IS NOT NULL`).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("envelopes left: %d %v", stored, err)
	}
	if _, err := f.s.CollectShareDelivery("someone-else", r.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("collect under another share: %v", err)
	}
	if sh, _ = f.s.GetShare(sh.ID); sh.State(f.now) != ShareUsed || sh.Uses != 1 {
		t.Fatalf("share after use = %+v", sh)
	}
	want := []string{"share.create", "share.request", "share.request", "share.approve", "secret.reveal:API_KEY", "share.deliver"}
	if got := actions(t, f.s, EventFilter{Actions: append([]string{ActionSecretReveal}, shareActions...)}); !slices.Equal(got, want) {
		t.Fatalf("history = %v, want %v", got, want)
	}
	evs, _ := f.s.ListEvents(EventFilter{Actions: []string{ActionSecretReveal}})
	if len(evs) != 1 || !strings.Contains(evs[0].Detail, "share share-one (alice)") || !strings.Contains(evs[0].Detail, `"Alice"`) {
		t.Fatalf("reveal detail = %+v", evs)
	}
}

var shareActions = []string{ActionShareCreate, ActionShareRequest, ActionShareFail, ActionShareApprove, ActionShareDeny, ActionShareDeliver, ActionShareRevoke}

func TestShareRequestsExpire(t *testing.T) {
	f := newShareFixture(t)
	sh := f.share(t, "share-two", nil, 2)
	if !sh.WholeEnv || sh.Names != nil {
		t.Fatalf("whole env share = %+v", sh)
	}
	r := f.request(t, sh.ID, "req-a")
	f.now = f.now.Add(ShareRequestTTL)
	if got, _ := f.s.GetShareRequest(r.ID); got.Status != RequestExpired {
		t.Fatalf("status = %s", got.Status)
	}
	if err := f.s.ApproveShareRequest(r.ID, f.env, []string{"API_KEY"}, []byte("e")); !errors.Is(err, ErrRequestClosed) {
		t.Fatalf("approve expired: %v", err)
	}
	// An approved but uncollected delivery is wiped when its window ends.
	r = f.request(t, sh.ID, "req-b")
	if err := f.s.ApproveShareRequest(r.ID, f.env, []string{"API_KEY", "DB_URL"}, []byte("e")); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(ShareRequestTTL)
	got, err := f.s.CollectShareDelivery(sh.ID, r.ID)
	if err != nil || got.Status != RequestExpired || got.Envelope != nil {
		t.Fatalf("collect late = %+v, %v", got, err)
	}
	// The share itself expires.
	f.now = sh.ExpiresAt
	if _, err := f.s.CreateShareRequest(ShareRequest{ID: "req-c", ShareID: sh.ID, PublicKey: []byte("p"), Code: "1"}); !errors.Is(err, ErrShareInactive) {
		t.Fatalf("request on expired share: %v", err)
	}
	if list, _ := f.s.ListShares(false); len(list) != 0 {
		t.Fatalf("active shares = %+v", list)
	}
	if list, _ := f.s.ListShares(true); len(list) != 1 || list[0].State(f.now) != ShareExpired {
		t.Fatalf("all shares = %+v", list)
	}
}

func TestShareLimits(t *testing.T) {
	f := newShareFixture(t)
	sh := f.share(t, "share-three", []string{"DB_URL"}, 1)
	for i := range MaxPendingShareRequests {
		f.request(t, sh.ID, fmt.Sprintf("req-%d", i))
	}
	if _, err := f.s.CreateShareRequest(ShareRequest{ID: "req-x", ShareID: sh.ID, PublicKey: []byte("p"), Code: "1"}); !errors.Is(err, ErrShareBusy) {
		t.Fatalf("over the pending limit: %v", err)
	}
	if err := f.s.DenyShareRequest("req-0"); err != nil {
		t.Fatal(err)
	}
	if err := f.s.DenyShareRequest("req-0"); !errors.Is(err, ErrRequestClosed) {
		t.Fatalf("deny twice: %v", err)
	}
	f.request(t, sh.ID, "req-y")
	for i := 1; i < MaxShareFailures; i++ {
		if burned, err := f.s.RecordShareFailure(sh.ID, "198.51.100.1"); err != nil || burned {
			t.Fatalf("failure %d: burned=%v %v", i, burned, err)
		}
	}
	if burned, err := f.s.RecordShareFailure(sh.ID, "198.51.100.1"); err != nil || !burned {
		t.Fatalf("last failure: burned=%v %v", burned, err)
	}
	sh, _ = f.s.GetShare(sh.ID)
	if sh.State(f.now) != ShareRevoked || sh.RevokeReason != "too many wrong passwords" || sh.Pending != 0 {
		t.Fatalf("burned share = %+v", sh)
	}
	if _, err := f.s.RecordShareFailure(sh.ID, "x"); !errors.Is(err, ErrShareInactive) {
		t.Fatalf("failure on revoked share: %v", err)
	}
}

func TestShareRevokeAndEnvChecks(t *testing.T) {
	f := newShareFixture(t)
	if err := f.s.CreateShare(f.env, Share{ID: "bad", Names: []string{"MISSING"}, Origin: "o", ExpiresAt: f.now.Add(time.Hour), MaxUses: 1, KeyID: "k", KeySealed: []byte("x")}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("share of a missing secret: %v", err)
	}
	sh := f.share(t, "share-four", []string{"API_KEY"}, 3)
	r := f.request(t, sh.ID, "req-r")
	if err := f.s.ApproveShareRequest(r.ID, f.env, []string{"API_KEY"}, []byte("e")); err != nil {
		t.Fatal(err)
	}
	waiting := f.request(t, sh.ID, "req-w")
	if _, err := f.s.RevokeShare(sh.ID, "revoked by owner"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{r.ID, waiting.ID} {
		if got, _ := f.s.GetShareRequest(id); got.Status != RequestCanceled || got.Envelope != nil {
			t.Fatalf("%s after revoke = %+v", id, got)
		}
	}
	// Prefix lookup.
	if got, err := f.s.FindShare("share-f"); err != nil || got.ID != sh.ID {
		t.Fatalf("find share: %+v %v", got, err)
	}
	f.share(t, "share-five", []string{"API_KEY"}, 1)
	if _, err := f.s.FindShare("share-"); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("ambiguous prefix: %v", err)
	}
	if _, err := f.s.FindShareRequest("req"); err == nil {
		t.Fatal("short prefix accepted")
	}
	// Removing the environment removes its shares and requests.
	other := f.share(t, "share-six", nil, 1)
	f.request(t, other.ID, "req-z")
	if err := f.s.DeleteEnv("app", "prod"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.GetShare(other.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("share after env removal: %v", err)
	}
	if _, err := f.s.GetShareRequest("req-z"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("request after env removal: %v", err)
	}
}
