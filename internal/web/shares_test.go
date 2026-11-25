package web

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/crypto"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
)

type shareList struct {
	Origin  string             `json:"origin"`
	Shares  []shareInfo        `json:"shares"`
	Pending []shareRequestInfo `json:"pending"`
	Recent  []shareRequestInfo `json:"recent"`
}

func (h *harness) shareRequest(url, password, name string) store.ShareRequest {
	h.t.Helper()
	rest := url[strings.Index(url, "/s/")+3:]
	id, secret, _ := strings.Cut(rest, "#")
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	key, err := crypto.ShareKey(id, secret, password)
	if err != nil {
		h.t.Fatal(err)
	}
	proof, _ := crypto.ShareProof(key, id, priv.PublicKey().Bytes())
	r, _, err := h.v.RequestShare(vault.ShareRequestInput{ShareID: id, Origin: url[:strings.Index(url, "/s/")], PublicKey: priv.PublicKey().Bytes(), Proof: proof, Requester: name})
	if err != nil {
		h.t.Fatal(err)
	}
	return r
}

func TestShareEndpoints(t *testing.T) {
	h := newHarness(t)
	h.add("API_KEY", "sk-abcdefgh")
	h.add("OTHER", "value-12345")
	if res := h.request("POST", "/api/shares", `{"names":["API_KEY"]}`, true, nil); res.Code != 400 || !strings.Contains(res.Body.String(), "no public URL yet") {
		t.Fatalf("no origin: %d %s", res.Code, res.Body)
	}
	if err := h.v.Store.SetMeta(store.MetaShareOrigin, "https://s.example.com"); err != nil {
		t.Fatal(err)
	}
	var created struct {
		URL      string    `json:"url"`
		Password string    `json:"password"`
		Share    shareInfo `json:"share"`
	}
	res := h.ok("POST", "/api/shares", `{"names":["API_KEY"],"label":"alice","expires":"2h"}`)
	json.Unmarshal(res.Body.Bytes(), &created)
	if !strings.HasPrefix(created.URL, "https://s.example.com/s/"+created.Share.ID+"#") || created.Password == "" || created.Share.State != store.ShareActive {
		t.Fatalf("created = %+v", created)
	}
	r := h.shareRequest(created.URL, created.Password, "Alice")
	var list shareList
	h.get("/api/shares", &list)
	if list.Origin != "https://s.example.com" || len(list.Shares) != 1 || len(list.Pending) != 1 || list.Pending[0].Code != r.Code ||
		list.Pending[0].Share == nil || list.Pending[0].Share.Label != "alice" || len(list.Pending[0].Names) != 1 {
		t.Fatalf("list = %+v", list)
	}
	if len(h.auth.Reasons) != 0 {
		t.Fatalf("create/list prompted: %v", h.auth.Reasons)
	}
	// A canceled sheet is a 403 and the request keeps waiting.
	h.auth.Err = auth.ErrCanceled
	if res := h.request("POST", "/api/shares/approve", `{"request_id":"`+r.ID+`"}`, true, nil); res.Code != 403 {
		t.Fatalf("canceled approve: %d %s", res.Code, res.Body)
	}
	h.auth.Err = nil
	var approved shareRequestInfo
	json.Unmarshal(h.ok("POST", "/api/shares/approve", `{"request_id":"`+r.ID+`"}`).Body.Bytes(), &approved)
	if approved.Status != store.RequestApproved || len(approved.Names) != 1 || len(h.auth.Reasons) != 2 || !strings.Contains(h.auth.Reasons[1], `with "Alice"`) {
		t.Fatalf("approved = %+v, reasons %v", approved, h.auth.Reasons)
	}
	if res := h.request("POST", "/api/shares/approve", `{"request_id":"`+r.ID+`"}`, true, nil); res.Code != 409 {
		t.Fatalf("approve twice: %d %s", res.Code, res.Body)
	}
	h.get("/api/shares?all=1", &list)
	if len(list.Pending) != 0 || len(list.Recent) != 1 || list.Shares[0].State != store.ShareUsed {
		t.Fatalf("after approval = %+v", list)
	}

	// Whole environment: deny and revoke without prompting.
	json.Unmarshal(h.ok("POST", "/api/shares", `{"all":true,"uses":2,"public_url":"https://other.example.com"}`).Body.Bytes(), &created)
	if !strings.HasPrefix(created.URL, "https://other.example.com/s/") || !created.Share.WholeEnv {
		t.Fatalf("whole env = %+v", created)
	}
	r = h.shareRequest(created.URL, created.Password, "Bob")
	h.get("/api/shares", &list)
	if len(list.Pending) != 1 || strings.Join(list.Pending[0].Names, ",") != "API_KEY,OTHER" {
		t.Fatalf("pending names = %+v", list.Pending)
	}
	h.ok("POST", "/api/shares/deny", `{"request_id":"`+r.ID+`"}`)
	h.ok("POST", "/api/shares/revoke", `{"id":"`+created.Share.ID+`"}`)
	if len(h.auth.Reasons) != 2 {
		t.Fatalf("deny/revoke prompted: %v", h.auth.Reasons)
	}
	h.get("/api/shares", &list)
	if len(list.Shares) != 0 {
		t.Fatalf("revoked share still active: %+v", list.Shares)
	}
	for _, body := range []string{`{"names":["API_KEY"],"expires":"soon"}`, `{"names":["NOPE"]}`, `{}`} {
		if res := h.request("POST", "/api/shares", body, true, nil); res.Code < 400 {
			t.Errorf("%s accepted: %d", body, res.Code)
		}
	}
}
