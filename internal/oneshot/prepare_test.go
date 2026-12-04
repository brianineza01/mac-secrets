package oneshot

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func assertValuesCleared(t *testing.T, values map[string][]byte) {
	t.Helper()
	for name, value := range values {
		if !bytes.Equal(value, make([]byte, len(value))) {
			t.Fatalf("plaintext retained for %q", name)
		}
	}
}

func TestPrepareSharePayload(t *testing.T) {
	for _, tc := range []struct {
		name  string
		names []string
		all   bool
		pass  bool
	}{
		{"single", []string{"A"}, false, false},
		{"single-password", []string{"A"}, false, true},
		{"selected-bundle", []string{"B", "A"}, false, false},
		{"all", nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := map[string][]byte{"A": []byte("secret"), "B": {0, 0xff, 0x10}}
			original := map[string][]byte{"A": bytes.Clone(values["A"]), "B": bytes.Clone(values["B"])}
			namesBefore := append([]string(nil), tc.names...)
			title := strings.Repeat("界", MaxTitleRunes+20)
			prepared, err := PrepareSharePayload(tc.names, values, PrepareShareOptions{All: tc.all, Title: title, Note: "use once", WithPassword: tc.pass})
			if err != nil {
				t.Fatal(err)
			}
			assertValuesCleared(t, values) // includes the unselected B value
			if !reflect.DeepEqual(tc.names, namesBefore) || (prepared.Sealed.Password != "") != tc.pass {
				t.Fatal("mutated input names or lost password policy")
			}
			wantNames := namesBefore
			if tc.all {
				wantNames = []string{"A", "B"}
			}
			if !reflect.DeepEqual(prepared.Names, wantNames) {
				t.Fatal("wrong name order", prepared.Names)
			}
			payload, err := Open(prepared.Sealed.ID, prepared.Sealed.Key, prepared.Sealed.Password, prepared.Sealed.Blob)
			if err != nil {
				t.Fatal(err)
			}
			defer payload.Clear()
			if payload.Note != "use once" || payload.IsBundle() != (tc.all || len(wantNames) > 1) {
				t.Fatal("wrong note or format", payload.V)
			}
			for i, item := range payload.Items() {
				if item.Name != wantNames[i] || !bytes.Equal(item.Value, original[item.Name]) {
					t.Fatal("sealed payload lost a name or value")
				}
			}
			if tc.all {
				if payload.Title != TruncateTitle(title) || utf8.RuneCountInString(payload.Title) != MaxTitleRunes {
					t.Fatal("environment title was not truncated")
				}
			} else if payload.Title != "" {
				t.Fatal("selected share retained an environment title")
			}
			if len(tc.names) > 0 {
				prepared.Names[0] = "mutated"
				if !reflect.DeepEqual(tc.names, namesBefore) {
					t.Fatal("returned names alias the caller's slice")
				}
			}
		})
	}
}

func TestPrepareWholeEnvironmentSingleEmptyValue(t *testing.T) {
	prepared, err := PrepareSharePayload(nil, map[string][]byte{"EMPTY": nil}, PrepareShareOptions{All: true, Title: "project/prod"})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := Open(prepared.Sealed.ID, prepared.Sealed.Key, "", prepared.Sealed.Blob)
	if err != nil {
		t.Fatal(err)
	}
	defer payload.Clear()
	if payload.V != 2 || !payload.IsBundle() || len(payload.Items()) != 1 || payload.Items()[0].Name != "EMPTY" || len(payload.Items()[0].Value) != 0 {
		t.Fatal("single-secret environment lost bundle semantics or empty value")
	}
}

func TestPrepareSharePayloadValidationAndClearing(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind PrepareErrorKind
		key  string
	}{
		{"empty-selected", PrepareEmpty, ""},
		{"empty-all", PrepareEmpty, ""},
		{"too-many-selected", PrepareTooMany, ""},
		{"too-many-all", PrepareTooMany, ""},
		{"duplicate", PrepareDuplicateName, "A"},
		{"missing", PrepareMissingValue, "MISSING"},
		{"secret-size", PrepareSecretTooLarge, "A"},
		{"bundle-size", PrepareBundleTooLarge, ""},
		{"invalid-name", "", ""},
		{"invalid-note", "", ""},
		{"invalid-title", "", ""},
		{"missing-title", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			names := []string{"A"}
			values := map[string][]byte{"A": []byte("secret"), "UNSELECTED": []byte("also secret")}
			opt := PrepareShareOptions{}
			switch tc.name {
			case "empty-selected":
				names = nil
			case "empty-all":
				values = nil
				opt.All = true
			case "too-many-selected", "too-many-all":
				names = nil
				values = make(map[string][]byte)
				for i := 0; i <= MaxBundleSecrets; i++ {
					name := fmt.Sprintf("K_%d", i)
					names = append(names, name)
					values[name] = []byte("secret")
				}
				opt.All = tc.name == "too-many-all"
			case "duplicate":
				names = []string{"A", "A"}
			case "missing":
				names = []string{"MISSING"}
			case "secret-size":
				values["A"] = bytes.Repeat([]byte{1}, MaxSecretSize+1)
			case "bundle-size":
				names = []string{"A", "B", "C", "D", "E"}
				for _, name := range names[:4] {
					values[name] = bytes.Repeat([]byte{1}, MaxSecretSize)
				}
				values["E"] = []byte{1}
			case "invalid-name":
				names = []string{"bad\nname"}
				values[names[0]] = []byte("secret")
			case "invalid-note":
				opt.Note = strings.Repeat("界", MaxNoteRunes+1)
			case "invalid-title":
				opt.All, opt.Title = true, string([]byte{0xff})
			case "missing-title":
				opt.All = true
			}
			prepared, err := PrepareSharePayload(names, values, opt)
			if err == nil || !reflect.DeepEqual(prepared, PreparedShare{}) {
				t.Fatal("invalid share returned ciphertext or no error", err)
			}
			assertValuesCleared(t, values)
			if tc.kind != "" {
				var pe *PrepareError
				if !errors.As(err, &pe) || pe.Kind != tc.kind || pe.Name != tc.key {
					t.Fatalf("unclassifiable preparation error: %v", err)
				}
			}
		})
	}
}

func TestPrepareSharePayloadBoundaries(t *testing.T) {
	for _, count := range []int{4, MaxBundleSecrets} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			values := make(map[string][]byte, count)
			for i := range count {
				value := []byte("v")
				if count == 4 {
					value = bytes.Repeat([]byte{1}, MaxSecretSize)
				}
				values[fmt.Sprintf("K_%d", i)] = value
			}
			prepared, err := PrepareSharePayload(nil, values, PrepareShareOptions{All: true, Title: "project/prod"})
			if err != nil {
				t.Fatal("valid boundary rejected", err)
			}
			assertValuesCleared(t, values)
			p, err := Open(prepared.Sealed.ID, prepared.Sealed.Key, "", prepared.Sealed.Blob)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Clear()
			if len(p.Items()) != count || len(prepared.Names) != count {
				t.Fatal("valid boundary lost secrets")
			}
		})
	}
}
