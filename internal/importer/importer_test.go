package importer

import (
	"reflect"
	"strings"
	"testing"

	"github.com/brianineza/mac-secrets/internal/vault"
)

func names(es []vault.ImportEntry) []string {
	out := []string{}
	for _, e := range es {
		out = append(out, e.Name+"="+string(e.Value))
	}
	return out
}

func TestResolveFormat(t *testing.T) {
	for _, c := range []struct{ f, name, want string }{
		{"", "", "env"}, {"auto", "a.json", "json"}, {"auto", "A.TFVARS", "tfvars"},
		{"auto", ".env", "env"}, {"dotenv", "a.json", "dotenv"}, {"tfvars-json", "", "tfvars-json"},
	} {
		got, err := ResolveFormat(c.f, c.name)
		if err != nil || got != c.want {
			t.Errorf("%q %q: %q %v", c.f, c.name, got, err)
		}
	}
	if _, err := ResolveFormat("yaml", ""); err == nil {
		t.Fatal("unknown format accepted")
	}
}

func TestPrepareAWSPastes(t *testing.T) {
	text := "[default]\naws_access_key_id = AKIA123\nexport REGION=eu\nset TOKEN=abc\n$Env:PS=\"p s\"\nset -gx FISH fish\nsetx X 'é'\n"
	plan, err := Prepare([]byte(text), Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"aws_access_key_id=AKIA123", "REGION=eu", "TOKEN=abc", "PS=p s", "FISH=fish", "X=é"}
	if got := names(plan.Entries); !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
	if plan.Format != "env" || plan.Errors != 0 || len(plan.Rows) != 6 || plan.Rows[5].Length != 1 || plan.Rows[0].Status != "new" {
		t.Fatalf("%+v", plan)
	}
}

func TestPrepareErrorRows(t *testing.T) {
	plan, err := Prepare([]byte("A=1\nbad key=2\nB=3\n"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Errors != 1 || len(plan.Entries) != 2 || len(plan.Rows) != 3 {
		t.Fatalf("%+v", plan)
	}
	r := plan.Rows[1]
	if r.Status != "error" || r.Line != 2 || r.Key != "" || !strings.HasPrefix(r.Error, "can't parse: ") || strings.Contains(r.Error, "2") && strings.Contains(r.Error, "bad key=2") {
		t.Fatalf("%+v", r)
	}
	plan, err = Prepare([]byte("A=1\nbad key=2\n"), Options{SkipInvalid: true})
	if err != nil || plan.Errors != 0 || len(plan.Warnings) != 1 || len(plan.Entries) != 1 {
		t.Fatalf("%+v %v", plan, err)
	}
	// invalid name produced by the prefix
	plan, err = Prepare([]byte("A=1\n"), Options{Prefix: "a b"})
	if err != nil || plan.Errors != 1 || len(plan.Entries) != 0 {
		t.Fatalf("%+v %v", plan, err)
	}
}

func TestPrepareStrictAndOtherFormats(t *testing.T) {
	if _, err := Prepare([]byte("bad key=value"), Options{Format: "dotenv"}); err == nil {
		t.Fatal("strict dotenv should be fatal")
	}
	if _, err := Prepare([]byte("{}"), Options{Format: "json", Expand: true}); err == nil {
		t.Fatal("expand on json")
	}
	if _, err := Prepare([]byte("A=1"), Options{Format: "nope"}); err == nil {
		t.Fatal("unknown format")
	}
	plan, err := Prepare([]byte(`{"A":"x","B":"y"}`), Options{Format: "json"})
	if err != nil || !reflect.DeepEqual(names(plan.Entries), []string{"A=x", "B=y"}) {
		t.Fatalf("%+v %v", plan, err)
	}
	plan, err = Prepare([]byte(`T = "v"`), Options{Filename: "x.tfvars"})
	if err != nil || plan.Format != "tfvars" || !reflect.DeepEqual(names(plan.Entries), []string{"T=v"}) {
		t.Fatalf("%+v %v", plan, err)
	}
	if _, err := Prepare([]byte(`{"bad key":"x"}`), Options{Format: "json"}); err == nil {
		t.Fatal("invalid json name should be fatal")
	}
}

func TestPrepareDuplicatesAndUppercase(t *testing.T) {
	plan, err := Prepare([]byte("dup=1\nDUP=2\nk=3\n"), Options{Uppercase: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := names(plan.Entries); !reflect.DeepEqual(got, []string{"DUP=2", "K=3"}) {
		t.Fatalf("%v", got)
	}
	if plan.Rows[0].Status != "duplicate" || plan.Rows[0].Written != "dup" || plan.Rows[0].Key != "DUP" || plan.Rows[1].Status != "new" {
		t.Fatalf("%+v", plan.Rows)
	}
	if len(plan.Warnings) != 1 || plan.Warnings[0] != `"DUP" defined again; using the later value` {
		t.Fatalf("%v", plan.Warnings)
	}
	// per-key uppercase creating a collision only for the listed key
	plan, _ = Prepare([]byte("a=1\nA=2\nb=3\n"), Options{UppercaseKeys: []string{"a"}})
	if plan.Rows[0].Status != "duplicate" || plan.Rows[2].Key != "b" {
		t.Fatalf("%+v", plan.Rows)
	}
	plan, _ = Prepare([]byte("a=1\nA=2\n"), Options{})
	if plan.Rows[0].Status != "new" || len(plan.Entries) != 2 {
		t.Fatalf("%+v", plan.Rows)
	}
}

func TestPrepareStripPrefixAndUppercase(t *testing.T) {
	plan, err := Prepare([]byte("TF_VAR_region=eu\n"), Options{StripPrefix: "TF_VAR_", Prefix: "app_", Uppercase: true})
	if err != nil {
		t.Fatal(err)
	}
	r := plan.Rows[0]
	if r.Written != "app_region" || r.Key != "APP_REGION" || r.Length != 2 {
		t.Fatalf("%+v", r)
	}
	plan, _ = Prepare([]byte("TF_VAR_region=eu\n"), Options{StripPrefix: "TF_VAR_", Prefix: "app_", UppercaseKeys: []string{"app_region"}})
	if plan.Rows[0].Key != "APP_REGION" {
		t.Fatalf("%+v", plan.Rows)
	}
}

func TestApply(t *testing.T) {
	plan, _ := Prepare([]byte("N=1\nU=2\nS=3\nQ=4\nU2=5\nN=9\nbad key=1\n"), Options{})
	plan.Apply(vault.ImportResult{Added: []string{"N"}, Updated: []string{"U"}, Skipped: []string{"S"}, Undecided: []string{"Q"}})
	got := map[string]string{}
	for _, r := range plan.Rows {
		got[r.Key+r.Status] = r.Decision
	}
	want := map[string]string{"Nduplicate": "", "Nnew": "", "Uupdate": "update", "Supdate": "skip", "Qupdate": "", "U2new": "", "error": ""}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
}
