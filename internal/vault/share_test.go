package vault

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/crypto"
	"github.com/brianineza/mac-secrets/internal/store"
)

const testOrigin = "https://secrets.example.com"

// recipient plays the browser: it splits the link, derives the share key
// from the fragment and password, and proves it for a fresh key pair.
type recipient struct {
	priv    *ecdh.PrivateKey
	shareID string
	key     []byte
}

func newRecipient(t *testing.T, link ShareLink, password string) (*recipient, ShareRequestInput) {
	t.Helper()
	rest, ok := strings.CutPrefix(link.URL, testOrigin+"/s/")
	id, secret, found := strings.Cut(rest, "#")
	if !ok || !found {
		t.Fatalf("link %q is not origin/s/<id>#<secret>", link.URL)
	}
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	key, err := crypto.ShareKey(id, secret, password)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	proof, _ := crypto.ShareProof(key, id, pub)
	return &recipient{priv, id, key}, ShareRequestInput{ShareID: id, Origin: testOrigin, PublicKey: pub, Proof: proof, Requester: "  Alice\x1b[31m  B. ", ClientIP: "203.0.113.9"}
}

func (rc *recipient) open(t *testing.T, r store.ShareRequest) SharePayload {
	t.Helper()
	var e crypto.Envelope
	if err := json.Unmarshal(r.Envelope, &e); err != nil {
		t.Fatal(err)
	}
	pt, err := crypto.OpenEnvelope(rc.priv, e, crypto.ShareInfo(rc.shareID, r.ID), rc.key)
	if err != nil {
		t.Fatal(err)
	}
	var p SharePayload
	if err := json.Unmarshal(pt, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestShareEndToEnd(t *testing.T) {
	v, fake, _, now, e := unlockTest(t)
	// Even an unlocked timed environment must ask for Touch ID to share.
	e = policy(t, v, e, "1h")
	if _, err := v.Unlock(e, ""); err != nil {
		t.Fatal(err)
	}
	link, err := v.CreateShare(e, ShareOptions{Names: []string{"B", "A", "A"}, Label: "for alice", Origin: testOrigin + "/"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(link.Share.Names, []string{"A", "B"}) || link.Share.MaxUses != 1 || !link.Share.ExpiresAt.Equal(now.Add(DefaultShareTTL)) {
		t.Fatalf("share = %+v", link.Share)
	}
	prompts := len(fake.Reasons)
	rc, in := newRecipient(t, link, strings.ToLower(link.Password))
	r, _, err := v.RequestShare(in)
	if err != nil {
		t.Fatal(err)
	}
	if r.Requester != "Alice[31m B." || r.Code != crypto.ShareCode(rc.shareID, in.PublicKey) || len(fake.Reasons) != prompts {
		t.Fatalf("request = %+v; prompts %d -> %d", r, prompts, len(fake.Reasons))
	}

	// A canceled Touch ID sheet delivers nothing and leaves the request waiting.
	fake.Err = auth.ErrCanceled
	if _, err := v.ApproveShareRequest(r.ID); !errors.Is(err, auth.ErrCanceled) {
		t.Fatalf("approve canceled: %v", err)
	}
	if got, _ := v.Store.GetShareRequest(r.ID); got.Status != store.RequestPending || got.Envelope != nil {
		t.Fatalf("after cancel = %+v", got)
	}
	fake.Err = nil
	approved, err := v.ApproveShareRequest(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := `share 2 secrets from default/default with "Alice[31m B." (code ` + r.Code + `)`
	if got := fake.Reasons[len(fake.Reasons)-1]; got != want {
		t.Fatalf("reason = %q, want %q", got, want)
	}
	if approved.Status != store.RequestApproved {
		t.Fatalf("approved = %+v", approved)
	}
	got, err := v.Store.CollectShareDelivery(rc.shareID, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	p := rc.open(t, got)
	if p.Project != "default" || p.Env != "default" || p.Label != "for alice" || len(p.Secrets) != 2 ||
		p.Secrets[0] != (SharedValue{"A", "value-A", "utf8"}) || p.Secrets[1] != (SharedValue{"B", "value-B", "utf8"}) {
		t.Fatalf("payload = %+v", p)
	}
	// A second recipient cannot reuse a one-use link.
	_, in2 := newRecipient(t, link, link.Password)
	if _, _, err := v.RequestShare(in2); !errors.Is(err, store.ErrShareInactive) {
		t.Fatalf("second request: %v", err)
	}
}

func TestShareWholeEnvResolvesAtApproval(t *testing.T) {
	v, _, _, _, e := unlockTest(t)
	link, err := v.CreateShare(e, ShareOptions{WholeEnv: true, Origin: testOrigin, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	rc, in := newRecipient(t, link, link.Password)
	r, _, err := v.RequestShare(in)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Add(e, "C", []byte{0xff, 0x00}, Options{}); err != nil {
		t.Fatal(err)
	}
	if err := v.Remove(e, "A"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.ApproveShareRequest(r.ID); err != nil {
		t.Fatal(err)
	}
	got, _ := v.Store.CollectShareDelivery(rc.shareID, r.ID)
	p := rc.open(t, got)
	if len(p.Secrets) != 2 || p.Secrets[0].Name != "B" || p.Secrets[1] != (SharedValue{"C", "/wA=", "base64"}) {
		t.Fatalf("payload = %+v", p.Secrets)
	}
	if !slices.Equal(got.Names, []string{"B", "C"}) {
		t.Fatalf("names = %v", got.Names)
	}
}

func TestShareRejections(t *testing.T) {
	v, fake, _, _, e := unlockTest(t)
	for _, opt := range []ShareOptions{
		{Names: []string{"A"}, Origin: "http://example.com"},
		{Names: []string{"A"}, Origin: testOrigin + "/path"},
		{Names: []string{"A"}, Origin: testOrigin, TTL: 8 * 24 * time.Hour},
		{Names: []string{"A"}, Origin: testOrigin, MaxUses: 11},
		{Names: []string{"A"}, WholeEnv: true, Origin: testOrigin},
		{Origin: testOrigin},
		{Names: []string{"MISSING"}, Origin: testOrigin},
	} {
		if _, err := v.CreateShare(e, opt); err == nil {
			t.Errorf("CreateShare(%+v) succeeded", opt)
		}
	}
	link, err := v.CreateShare(e, ShareOptions{Names: []string{"A"}, Origin: testOrigin})
	if err != nil {
		t.Fatal(err)
	}
	// The wrong origin looks like an unknown link.
	_, in := newRecipient(t, link, link.Password)
	in.Origin = "https://other.example.com"
	if _, _, err := v.RequestShare(in); !errors.Is(err, store.ErrShareInactive) {
		t.Fatalf("other origin: %v", err)
	}
	_, in = newRecipient(t, link, link.Password)
	in.Requester = " \t "
	if _, _, err := v.RequestShare(in); err == nil {
		t.Fatal("empty name accepted")
	}
	for i := 1; i <= store.MaxShareFailures; i++ {
		_, in := newRecipient(t, link, "WRONG-PASS-WORD")
		_, _, err := v.RequestShare(in)
		want := ErrWrongSharePassword
		if i == store.MaxShareFailures {
			want = ErrShareBurned
		}
		if !errors.Is(err, want) {
			t.Fatalf("attempt %d: %v, want %v", i, err, want)
		}
	}
	_, in = newRecipient(t, link, link.Password)
	if _, _, err := v.RequestShare(in); !errors.Is(err, store.ErrShareInactive) {
		t.Fatalf("after burning: %v", err)
	}
	if len(fake.Reasons) != 0 {
		t.Fatalf("public requests prompted: %v", fake.Reasons)
	}
}

func TestShareDenyAndRevokeNeedNoAuth(t *testing.T) {
	v, fake, _, _, e := unlockTest(t)
	link, _ := v.CreateShare(e, ShareOptions{Names: []string{"A"}, Origin: testOrigin, MaxUses: 2})
	_, in := newRecipient(t, link, link.Password)
	r, _, err := v.RequestShare(in)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.DenyShareRequest(r.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := v.ApproveShareRequest(r.ID); !errors.Is(err, store.ErrRequestClosed) {
		t.Fatalf("approve denied: %v", err)
	}
	if _, err := v.RevokeShare(link.Share.ID); err != nil {
		t.Fatal(err)
	}
	_, in = newRecipient(t, link, link.Password)
	if _, _, err := v.RequestShare(in); !errors.Is(err, store.ErrShareInactive) {
		t.Fatalf("revoked: %v", err)
	}
	if len(fake.Reasons) != 0 {
		t.Fatalf("prompts: %v", fake.Reasons)
	}
}
