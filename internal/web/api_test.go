package web

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/brianineza/mac-secrets/internal/auth"
)

func TestProjectsEnvironmentsContextAndStatus(t *testing.T) {
	h := newHarness(t)
	var status struct {
		DBPath   string    `json:"db_path"`
		Saved    selection `json:"saved_context"`
		Selected selection `json:"selection"`
		Master   bool      `json:"master_key_present"`
	}
	h.get("/api/status", &status)
	if status.DBPath != h.server.config.DBPath || status.Saved != (selection{"default", "default"}) || status.Master {
		t.Fatalf("initial status: %+v", status)
	}
	h.ok("POST", "/api/projects", `{"name":"app","environments":["dev","prod"]}`)
	h.ok("POST", "/api/environments", `{"project":"app","name":"qa"}`)
	var ps []projectInfo
	h.get("/api/projects", &ps)
	if len(ps) != 2 || ps[0].Name != "app" || len(ps[0].Environments) != 3 || ps[0].CreatedAt.IsZero() {
		t.Fatalf("projects: %+v", ps)
	}
	var es []envInfo
	h.get("/api/environments?project=app", &es)
	if len(es) != 3 || es[0].Name != "dev" || es[0].CreatedAt.IsZero() {
		t.Fatalf("environments: %+v", es)
	}
	h.ok("POST", "/api/context", `{"project":"app","env":"prod"}`)
	h.get("/api/status", &status)
	if status.Saved != (selection{"app", "prod"}) || status.Selected != status.Saved {
		t.Fatalf("saved context: %+v", status)
	}
	h.ok("POST", "/api/secrets", `{"project":"app","env":"dev","name":"K","value":"secret-12345"}`)
	h.get("/api/projects", &ps)
	if ps[0].SecretCount != 1 || ps[0].Environments[0].SecretCount != 1 {
		t.Fatalf("counts: %+v", ps[0])
	}
	for _, test := range []struct{ path, body string }{
		{"/api/environments", `{"project":"app","env":"dev"}`},
		{"/api/projects", `{"name":"app"}`},
	} {
		if res := h.request("DELETE", test.path, test.body, true, nil); res.Code != 409 {
			t.Fatalf("missing force: %d %s", res.Code, res.Body)
		}
	}
	if len(h.auth.Reasons) != 0 {
		t.Fatal("listing, creating, use or missing force prompted")
	}
	h.ok("DELETE", "/api/environments", `{"project":"app","env":"qa"}`)
	h.ok("DELETE", "/api/projects", `{"name":"default"}`)
	if len(h.auth.Reasons) != 0 {
		t.Fatal("empty removal prompted")
	}
	h.ok("DELETE", "/api/projects", `{"name":"app","force":true}`)
	if len(h.auth.Reasons) != 1 {
		t.Fatal(h.auth.Reasons)
	}
	h.get("/api/status", &status)
	if status.Saved.Project != "" {
		t.Fatal("removed saved context not cleared")
	}
	h.ok("POST", "/api/init", `{}`)
	h.get("/api/status", &status)
	if !status.Master {
		t.Fatal("master key missing after init")
	}
}

func TestSecretLifecycleAndGeneration(t *testing.T) {
	h := newHarness(t)
	h.ok("POST", "/api/secrets", `{"name":"A","value":"abcdefghijkl"}`)
	h.ok("POST", "/api/secrets/set", `{"name":"B","value":"hidden-hint-value","no_hint":true}`)
	h.ok("POST", "/api/secrets", `{"name":"GEN","generate":true,"charset":"numeric","length":20}`)
	var secrets []secretInfo
	h.get("/api/secrets", &secrets)
	if len(secrets) != 3 || secrets[0].Hint != "abc" || secrets[0].CreatedAt.IsZero() || secrets[0].UpdatedAt.IsZero() || secrets[0].RemovedAt != nil || secrets[1].Hint != "" || secrets[2].Hint != "" {
		t.Fatalf("metadata (generated GEN must have no hint): %+v", secrets)
	}
	if len(h.auth.Reasons) != 0 {
		t.Fatal("new keys prompted")
	}
	res := h.ok("POST", "/api/reveal", `{"names":["GEN"]}`)
	var vals map[string]string
	json.Unmarshal(res.Body.Bytes(), &vals)
	if len(vals["GEN"]) != 20 || strings.Trim(vals["GEN"], "0123456789") != "" {
		t.Fatal(vals)
	}
	h.ok("PUT", "/api/secrets", `{"name":"A","value":"updated-value"}`)
	h.ok("POST", "/api/secrets/set", `{"name":"A","value":"last-value"}`)
	h.ok("POST", "/api/secrets/rename", `{"name":"A","new_name":"C"}`)
	res = h.ok("POST", "/api/reveal", `{"names":["C"]}`)
	assertJSON(t, res.Body.String(), `{"C":"last-value"}`)
	h.ok("POST", "/api/secrets/remove", `{"names":["B","C"]}`)
	h.get("/api/secrets", &secrets)
	if len(secrets) != 1 || secrets[0].Name != "GEN" {
		t.Fatal(secrets)
	}
	h.get("/api/secrets?removed=true", &secrets)
	if len(secrets) != 3 || secrets[0].RemovedAt == nil || secrets[1].RemovedAt == nil {
		t.Fatalf("removed metadata: %+v", secrets)
	}
	before := h.snapshot()
	for _, charset := range []string{"alnum", "ascii", "numeric", "hex", "base64"} {
		body := fmt.Sprintf(`{"length":24,"charset":%q}`, charset)
		res = h.ok("POST", "/api/generate", body)
		var gen map[string]string
		json.Unmarshal(res.Body.Bytes(), &gen)
		expected := 24
		if charset == "hex" {
			expected = 48
		}
		if charset == "base64" {
			expected = 32
		}
		if len(gen["value"]) != expected {
			t.Fatalf("%s: %q", charset, gen)
		}
	}
	if h.snapshot() != before {
		t.Fatal("generator stored data or history")
	}
	for _, body := range []string{`{"length":-1}`, `{"length":4097}`, `{"charset":"missing"}`} {
		if res := h.request("POST", "/api/generate", body, true, nil); res.Code != 400 {
			t.Fatal(res.Code)
		}
	}
}

func TestBulkFormatsRoundTrip(t *testing.T) {
	h := newHarness(t)
	values := map[string]string{"A": "value with 'quotes' $HOME `tick`\nline2", "B": "", "DB": "db-123456789"}
	for k, v := range values {
		h.add(k, v)
	}
	for _, format := range []string{"dotenv", "json", "shell", "tfvars", "tfvars-json"} {
		t.Run(format, func(t *testing.T) {
			res := h.ok("POST", "/api/export", fmt.Sprintf(`{"format":%q}`, format))
			var exported struct {
				Text     string   `json:"text"`
				Warnings []string `json:"warnings"`
			}
			json.Unmarshal(res.Body.Bytes(), &exported)
			if exported.Text == "" || len(exported.Warnings) != 0 {
				t.Fatalf("export: %+v", exported)
			}
			if format == "shell" {
				if !strings.Contains(exported.Text, `'\''`) {
					t.Fatal("shell quote escaping missing")
				}
				return
			}
			env := "rt" + strings.ReplaceAll(format, "-", "")
			h.ok("POST", "/api/environments", fmt.Sprintf(`{"project":"default","name":%q}`, env))
			body, _ := json.Marshal(map[string]any{"env": env, "format": format, "text": exported.Text})
			h.ok("POST", "/api/import", string(body))
			res = h.ok("POST", "/api/reveal", fmt.Sprintf(`{"env":%q}`, env))
			want, _ := json.Marshal(values)
			assertJSON(t, res.Body.String(), string(want))
		})
	}
	h.add("bad.key", "dotted-value")
	res := h.ok("POST", "/api/export", `{"format":"shell","prefix":"APP_","lowercase":true,"tf":true}`)
	var out struct {
		Text     string   `json:"text"`
		Warnings []string `json:"warnings"`
	}
	json.Unmarshal(res.Body.Bytes(), &out)
	if !strings.Contains(out.Text, "APP_db=") || !strings.Contains(out.Text, "TF_VAR_db=") || len(out.Warnings) != 2 {
		t.Fatalf("mapped export: %+v", out)
	}
	h.add("a", "collision")
	res = h.request("POST", "/api/export", `{"format":"json","lowercase":true}`, true, nil)
	if res.Code != 400 || !strings.Contains(res.Body.String(), "both map") {
		t.Fatal(res.Code, res.Body)
	}
}

func TestImportPlanningOptionsAndValidation(t *testing.T) {
	h := newHarness(t)
	h.add("KEEP", "old-value-1234")
	res := h.ok("POST", "/api/import", `{"text":"KEEP=replacement\nNEW=first\nNEW=last\n","overwrite":true,"dry_run":true}`)
	assertJSON(t, res.Body.String(), `{"added":["NEW"],"updated":["KEEP"],"skipped":[],"warnings":["\"NEW\" defined again; using the later value"],"dry_run":true}`)
	var secrets []secretInfo
	h.get("/api/secrets", &secrets)
	if len(secrets) != 1 || len(h.auth.Reasons) != 0 {
		t.Fatal("dry-run modified or prompted")
	}
	before := h.snapshot()
	res = h.request("POST", "/api/import", `{"text":"KEEP=x\nNEW=y"}`, true, nil)
	if res.Code != 400 || !strings.Contains(res.Body.String(), "KEEP") || h.snapshot() != before {
		t.Fatal("conflict was not atomic")
	}
	h.ok("POST", "/api/import", `{"text":"KEEP=x\nNEW=y","skip_existing":true}`)
	if len(h.auth.Reasons) != 0 {
		t.Fatal("skip-existing prompted")
	}
	h.ok("POST", "/api/import", `{"text":"TF_VAR_A=$EXTERNAL\nTF_VAR_B='literal'\n","strip_prefix":"TF_VAR_","prefix":"APP_","expand":true,"no_hint":true}`)
	res = h.ok("POST", "/api/reveal", `{"names":["KEEP","APP_A","APP_B"]}`)
	assertJSON(t, res.Body.String(), `{"KEEP":"old-value-1234","APP_A":"expanded","APP_B":"literal"}`)
	for _, test := range []struct{ filename, text string }{
		{"values.tfvars", `TF = "terraform"`},
		{"values.tfvars.json", `{"JSON":"json-value"}`},
		{".env", "DOTENV=dotenv-value"},
	} {
		body, _ := json.Marshal(map[string]string{"filename": test.filename, "text": test.text, "format": "auto"})
		h.ok("POST", "/api/import", string(body))
	}
	res = h.ok("POST", "/api/import", `{"format":"json","text":"{\"GOOD\":\"good\",\"bad key\":\"bad\",\"COUNT\":1}","skip_invalid":true}`)
	if !strings.Contains(res.Body.String(), "skipping") || !strings.Contains(res.Body.String(), "GOOD") {
		t.Fatal(res.Body)
	}
	for _, body := range []string{
		`{"format":"tfvars","text":"bad = 1"}`,
		`{"format":"json","text":"{}","expand":true}`,
		`{"format":"tfvars","text":"resource \"x\" \"y\" {}","skip_invalid":true}`,
		`{"format":"dotenv","text":"bad key=value"}`,
		`{"format":"unknown","text":"A=1"}`,
		`{"text":"A=1","overwrite":true,"skip_existing":true}`,
	} {
		before := h.snapshot()
		res = h.request("POST", "/api/import", body, true, nil)
		if res.Code != 400 || h.snapshot() != before {
			t.Fatalf("invalid import: %s: %d %s", body, res.Code, res.Body)
		}
	}
}

func TestHistoryFiltersAndLimit(t *testing.T) {
	h := newHarness(t)
	h.ok("POST", "/api/projects", `{"name":"app","environments":["dev"]}`)
	h.add("A", "value-12345678")
	h.add("B", "value-12345678")
	h.ok("POST", "/api/reveal", `{"names":["A"]}`)
	h.ok("POST", "/api/secrets", `{"project":"app","env":"dev","name":"OTHER","value":"x"}`)
	var events []map[string]any
	h.get("/api/history?project=default&env=default&secret=A&action=add,reveal&limit=0", &events)
	if len(events) != 2 || events[0]["action"] != "secret.add" || events[1]["detail"] != "ui-show" {
		t.Fatal(events)
	}
	h.get("/api/history?all=true&limit=1", &events)
	if len(events) != 1 || events[0]["secret"] != "OTHER" {
		t.Fatal(events)
	}
	h.get("/api/history?all=true&limit=0", &events)
	if len(events) < 7 {
		t.Fatal(events)
	}
	h.get("/api/history?all=true&project=app&action=env.create", &events)
	if len(events) != 1 || events[0]["env"] != "dev" {
		t.Fatal(events)
	}
	if res := h.request("GET", "/api/history?limit=-1", "", true, nil); res.Code != 400 {
		t.Fatal(res.Code)
	}
}

func TestWrappedAuthCancellationNormalized(t *testing.T) {
	h := newHarness(t)
	h.add("A", "value-12345678")
	h.auth.Err = fmt.Errorf("%w: native macOS description", auth.ErrCanceled)
	res := h.request("POST", "/api/reveal", `{"names":["A"]}`, true, nil)
	if res.Code != 403 || strings.TrimSpace(res.Body.String()) != `{"error":"authentication canceled"}` {
		t.Fatal(res.Code, res.Body)
	}
}

func TestConfigInitialSelection(t *testing.T) {
	h := newHarness(t)
	h.ok("POST", "/api/projects", `{"name":"app","environments":["dev","prod"]}`)
	h.server.config.Project = "app"
	h.server.config.Env = "prod"
	h.add("A", "selected-value")
	var status struct {
		Saved    selection `json:"saved_context"`
		Selected selection `json:"selection"`
	}
	h.get("/api/status", &status)
	if status.Saved != (selection{"default", "default"}) || status.Selected != (selection{"app", "prod"}) {
		t.Fatal(status)
	}
	var secrets []secretInfo
	h.get("/api/secrets?project=app&env=prod", &secrets)
	if len(secrets) != 1 {
		t.Fatal(secrets)
	}
	h.get("/api/secrets?project=default&env=default", &secrets)
	if len(secrets) != 0 {
		t.Fatal("wrote wrong context")
	}
}

func TestCopyDelayOverride(t *testing.T) {
	h := newHarness(t)
	h.add("A", "value-12345678")
	h.ok("POST", "/api/copy", `{"name":"A","clear_after":"2m"}`)
	if h.delay != 2*time.Minute || h.clears != 1 {
		t.Fatal("override ignored")
	}
	h.ok("POST", "/api/copy", `{"name":"A","clear_after":"0"}`)
	if h.clears != 1 {
		t.Fatal("zero launched clear helper")
	}
}
