package oneshot

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestBundleSealOpen(t *testing.T) {
	items := []SecretItem{{Name: "API_KEY", Value: []byte("clé 日本語")}, {Name: "BINARY", Value: []byte{0, 0xff, 0x10}}}
	for _, password := range []bool{false, true} {
		for _, title := range []string{"", "default/prod"} {
			t.Run(fmt.Sprintf("password=%t/title=%s", password, title), func(t *testing.T) {
				input := Payload{Secrets: items, Title: title, Note: "Use once — 本番"}
				s, err := Seal(input, password)
				if err != nil {
					t.Fatal(err)
				}
				p, err := Open(s.ID, s.Key, s.Password, s.Blob)
				if err != nil {
					t.Fatal(err)
				}
				defer p.Clear()
				input.V = 2
				if !reflect.DeepEqual(p, input) || !p.IsBundle() || !reflect.DeepEqual(p.Items(), items) {
					t.Fatalf("bundle did not round-trip: %+v", p)
				}
			})
		}
	}
}

func TestBundleNormalization(t *testing.T) {
	key, nonce := bytes.Repeat([]byte{0x42}, keyBytes), bytes.Repeat([]byte{0x90}, 12)
	id := b64.EncodeToString(bytes.Repeat([]byte{1}, idBytes))
	legacy := Payload{Name: "API_KEY", Value: []byte("value"), Note: "note"}
	single, err := sealWith(legacy, id, key, "", nonce)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := sealWith(Payload{V: 2, Secrets: legacy.Items(), Note: legacy.Note}, id, key, "", nonce)
	if err != nil || !bytes.Equal(single.Blob, bundle.Blob) {
		t.Fatal("untitled single-item bundle changed the v1 ciphertext", err)
	}
	p, err := Open(id, bundle.Key, "", bundle.Blob)
	if err != nil || p.V != 1 || p.IsBundle() || p.Name != legacy.Name || len(p.Secrets) != 0 {
		t.Fatalf("single-item normalization = %+v, %v", p, err)
	}
	// An explicit title preserves bundle semantics even for one secret.
	s, err := Seal(Payload{Secrets: legacy.Items(), Title: "default/prod", Name: "ignored", Value: []byte("ignored")}, false)
	if err != nil {
		t.Fatal(err)
	}
	p, err = Open(s.ID, s.Key, "", s.Blob)
	if err != nil || p.V != 2 || !p.IsBundle() || p.Name != "" || p.Value != nil || len(p.Secrets) != 1 {
		t.Fatalf("titled single-item bundle = %+v, %v", p, err)
	}
	wire, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(wire, &fields); err != nil {
		t.Fatal(err)
	}
	if _, exists := fields["name"]; exists {
		t.Fatal("v2 duplicates the single-secret name")
	}
	if _, exists := fields["value"]; exists {
		t.Fatal("v2 duplicates the single-secret value")
	}
}

func TestPayloadItemsAndClear(t *testing.T) {
	p := Payload{Name: "ONE", Value: []byte("legacy"), Secrets: []SecretItem{{Name: "TWO", Value: []byte("bundle")}}}
	legacy, bundle := p.Value, p.Items()[0].Value
	p.Clear()
	if !bytes.Equal(legacy, make([]byte, len(legacy))) || !bytes.Equal(bundle, make([]byte, len(bundle))) {
		t.Fatal("Clear retained plaintext")
	}
	if (Payload{}).Items() != nil || (Payload{}).IsBundle() || !(Payload{V: 2}).IsBundle() || !(Payload{Secrets: make([]SecretItem, 2)}).IsBundle() {
		t.Fatal("incorrect payload helper semantics")
	}
	if got := (Payload{Name: "EMPTY"}).Items(); len(got) != 1 || got[0].Name != "EMPTY" || got[0].Value != nil {
		t.Fatal("empty single-secret value lost", got)
	}
}

func TestBundleValidation(t *testing.T) {
	tooMany := make([]SecretItem, MaxBundleSecrets+1)
	for i := range tooMany {
		tooMany[i].Name = fmt.Sprintf("KEY_%d", i)
	}
	large := make([]byte, MaxSecretSize)
	overTotal := []SecretItem{{Name: "A", Value: large}, {Name: "B", Value: large}, {Name: "C", Value: large}, {Name: "D", Value: large}, {Name: "E", Value: []byte{1}}}
	for _, tc := range []struct {
		name string
		p    Payload
	}{
		{"empty", Payload{}},
		{"empty-bundle", Payload{Secrets: []SecretItem{}, Title: "prod"}},
		{"empty-name", Payload{Secrets: []SecretItem{{Value: []byte("v")}}}},
		{"duplicate-name", Payload{Secrets: []SecretItem{{Name: "A"}, {Name: "A"}}}},
		{"too-many", Payload{Secrets: tooMany}},
		{"item-too-large", Payload{Secrets: []SecretItem{{Name: "A", Value: make([]byte, MaxSecretSize+1)}}}},
		{"total-too-large", Payload{Secrets: overTotal}},
		{"note-too-long", Payload{Name: "A", Note: strings.Repeat("界", MaxNoteRunes+1)}},
		{"title-too-long", Payload{Secrets: []SecretItem{{Name: "A"}}, Title: strings.Repeat("界", MaxTitleRunes+1)}},
		{"legacy-title-too-long", Payload{Name: "A", Title: strings.Repeat("x", MaxTitleRunes+1)}},
		{"invalid-note-utf8", Payload{Name: "A", Note: string([]byte{0xff})}},
		{"invalid-title-utf8", Payload{Secrets: []SecretItem{{Name: "A"}}, Title: string([]byte{0xff})}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Seal(tc.p, false); err == nil {
				t.Fatal("invalid share accepted")
			}
		})
	}
	for _, input := range []Payload{
		{Name: "EMPTY"},
		{Secrets: tooMany[:MaxBundleSecrets]},
		{Secrets: overTotal[:4], Note: strings.Repeat("界", MaxNoteRunes), Title: strings.Repeat("界", MaxTitleRunes)},
	} {
		s, err := Seal(input, false)
		if err != nil {
			t.Fatal("valid boundary rejected", err)
		}
		p, err := Open(s.ID, s.Key, "", s.Blob)
		if err != nil || len(p.Items()) != len(input.Items()) {
			t.Fatal("valid boundary failed to open", err)
		}
		p.Clear()
	}
}

// Encrypt malformed wire payloads directly so Open validation is tested
// independently of Seal's normalization and validation.
func TestOpenRejectsInvalidPayload(t *testing.T) {
	id := b64.EncodeToString(make([]byte, idBytes))
	key := make([]byte, keyBytes)
	enc, claim, err := keys(id, key, "")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(enc)
	defer clear(claim)
	gcm, err := newGCM(enc)
	if err != nil {
		t.Fatal(err)
	}
	tooMany := make([]SecretItem, MaxBundleSecrets+1)
	for i := range tooMany {
		tooMany[i].Name = fmt.Sprintf("K_%d", i)
	}
	large := make([]byte, MaxSecretSize)
	for _, p := range []Payload{
		{V: 3, Name: "A"},
		{V: 1},
		{V: 1, Name: "A", Secrets: []SecretItem{{Name: "B"}}},
		{V: 1, Name: "A", Value: make([]byte, MaxSecretSize+1)},
		{V: 2},
		{V: 2, Secrets: []SecretItem{{Name: ""}}},
		{V: 2, Secrets: []SecretItem{{Name: "A"}, {Name: "A"}}},
		{V: 2, Secrets: tooMany},
		{V: 2, Secrets: []SecretItem{{Name: "A", Value: make([]byte, MaxSecretSize+1)}}},
		{V: 2, Secrets: []SecretItem{{Name: "A", Value: large}, {Name: "B", Value: large}, {Name: "C", Value: large}, {Name: "D", Value: large}, {Name: "E", Value: []byte{1}}}},
		{V: 2, Name: "duplicate", Secrets: []SecretItem{{Name: "A"}}},
		{V: 2, Value: []byte("duplicate"), Secrets: []SecretItem{{Name: "A"}}},
		{V: 2, Secrets: []SecretItem{{Name: "A"}}, Title: strings.Repeat("é", MaxTitleRunes+1)},
		{V: 2, Secrets: []SecretItem{{Name: "A"}}, Note: strings.Repeat("é", MaxNoteRunes+1)},
	} {
		pt, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		nonce := make([]byte, gcm.NonceSize())
		blob := gcm.Seal(append([]byte(nil), nonce...), nonce, pt, aad(id))
		clear(pt)
		if opened, err := Open(id, b64.EncodeToString(key), "", blob); err == nil || !reflect.DeepEqual(opened, Payload{}) {
			t.Fatalf("invalid payload returned plaintext or no error: %v", err)
		}
	}
}

func TestBundleClaimReleaseAck(t *testing.T) {
	// The largest allowed combined value exercises both nested base64 layers
	// and the receiver's HTTP body cap, which is larger than its metadata cap.
	items := make([]SecretItem, 4)
	for i := range items {
		items[i] = SecretItem{Name: fmt.Sprintf("KEY_%d", i), Value: bytes.Repeat([]byte{byte(i)}, MaxSecretSize)}
	}
	s, err := Seal(Payload{Secrets: items, Title: "default/prod", Note: "all secrets"}, true)
	if err != nil {
		t.Fatal(err)
	}
	sh, err := Start(context.Background(), s, Options{Page: testPage})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { sh.Revoke(); <-sh.Done() }()
	r := Receiver{AllowLoopback: true}
	for i := range 2 {
		c, err := r.Claim(context.Background(), sh.URL, s.Password)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(c.Payload.Items(), items) || c.Payload.Title != "default/prod" || c.Payload.Note != "all secrets" {
			t.Fatal("bundle claim lost data")
		}
		c.Payload.Clear()
		if i == 0 {
			if err := c.Release(context.Background()); err != nil {
				t.Fatal(err)
			}
		} else if err := c.Ack(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if reason := waitDone(t, sh); reason != ReasonDelivered {
		t.Fatal(reason)
	}
}

func TestManagerBundleLabels(t *testing.T) {
	for _, tc := range []struct {
		label Label
		name  string
		count int
	}{
		{Label{Name: "LEGACY", Project: "default", Env: "prod"}, "LEGACY", 1},
		{Label{Names: []string{"ONE"}}, "ONE", 1},
		{Label{Names: []string{"ONE", "TWO"}}, "2 secrets", 2},
		{Label{Names: []string{"ONE"}, AllEnv: true}, "All secrets (1)", 1},
		{Label{Names: []string{"ONE", "TWO"}, AllEnv: true}, "All secrets (2)", 2},
		{Label{Name: "Explicit", Names: []string{"ONE"}, Count: 3, AllEnv: true}, "Explicit", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := make(chan Label, 10)
			m := &Manager{Options: Options{Page: testPage}, OnEvent: func(label Label, _ Event) { events <- label }}
			defer m.Close()
			s, err := Seal(Payload{Name: "TEST"}, false)
			if err != nil {
				t.Fatal(err)
			}
			expectedNames := append([]string(nil), tc.label.Names...)
			if _, err := m.Launch(s, tc.label, 0, 0); err != nil {
				t.Fatal(err)
			}
			if len(tc.label.Names) > 0 {
				tc.label.Names[0] = "mutated caller"
			}
			status := m.List()[0]
			if status.Name != tc.name || status.Count != tc.count || status.AllEnv != tc.label.AllEnv || !reflect.DeepEqual(status.Names, expectedNames) || status.Project != tc.label.Project || status.Env != tc.label.Env {
				t.Fatalf("status = %+v", status)
			}
			if len(status.Names) > 0 {
				status.Names[0] = "mutated list"
				if !reflect.DeepEqual(m.List()[0].Names, expectedNames) {
					t.Fatal("List exposed manager names")
				}
			}
			label := <-events
			if label.Name != tc.name || label.Count != tc.count || label.AllEnv != tc.label.AllEnv || !reflect.DeepEqual(label.Names, expectedNames) {
				t.Fatalf("event label = %+v", label)
			}
			if len(label.Names) > 0 {
				label.Names[0] = "mutated event"
				if !reflect.DeepEqual(m.List()[0].Names, expectedNames) {
					t.Fatal("event exposed manager names")
				}
			}
		})
	}
}
