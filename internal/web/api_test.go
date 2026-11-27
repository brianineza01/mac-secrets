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
		Selected selection `json:"selection"`
		Master   bool      `json:"master_key_present"`
	}
	h.get("/api/status", &status)
	if status.DBPath != h.server.config.DBPath || status.Selected != (selection{}) || status.Master {
		t.Fatalf("initial status: %+v", status)
	}
	if res := h.request("POST", "/api/projects", `{"name":"bare"}`, true, nil); res.Code != 400 || !strings.Contains(res.Body.String(), "at least one environment") {
		t.Fatalf("project without environments: %d %s", res.Code, res.Body)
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
	if res := h.request("POST", "/api/context", `{"project":"app","env":"prod"}`, true, nil); res.Code != 405 {
		t.Fatalf("saving a default context is gone: %d %s", res.Code, res.Body)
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
	h.ok("POST", "/api/init", `{}`)
	h.get("/api/status", &status)
	if !status.Master {
		t.Fatal("master key missing after init")
	}
}

func TestSecretLifecycleAndGeneration(t *testing.T) {
	h := newHarness(t)
	h.ok("POST", "/api/secrets", `{"project":"default","env":"default","name":"A","value":"abcdefghijkl"}`)
	h.ok("POST", "/api/secrets/set", `{"project":"default","env":"default","name":"B","value":"hidden-hint-value","no_hint":true}`)
	h.ok("POST", "/api/secrets", `{"project":"default","env":"default","name":"GEN","generate":true,"charset":"numeric","length":20}`)
	var secrets []secretInfo
	h.get("/api/secrets?project=default&env=default", &secrets)
	if len(secrets) != 3 || secrets[0].Hint != "abc" || secrets[0].CreatedAt.IsZero() || secrets[0].UpdatedAt.IsZero() || secrets[0].RemovedAt != nil || secrets[1].Hint != "" || secrets[2].Hint != "" {
		t.Fatalf("metadata (generated GEN must have no hint): %+v", secrets)
	}
	if len(h.auth.Reasons) != 0 {
		t.Fatal("new keys prompted")
	}
	res := h.ok("POST", "/api/reveal", `{"project":"default","env":"default","names":["GEN"]}`)
	var vals map[string]string
	json.Unmarshal(res.Body.Bytes(), &vals)
	if len(vals["GEN"]) != 20 || strings.Trim(vals["GEN"], "0123456789") != "" {
		t.Fatal(vals)
	}
	h.ok("PUT", "/api/secrets", `{"project":"default","env":"default","name":"A","value":"updated-value"}`)
	h.ok("POST", "/api/secrets/set", `{"project":"default","env":"default","name":"A","value":"last-value"}`)
	h.ok("POST", "/api/secrets/rename", `{"project":"default","env":"default","name":"A","new_name":"C"}`)
	res = h.ok("POST", "/api/reveal", `{"project":"default","env":"default","names":["C"]}`)
	assertJSON(t, res.Body.String(), `{"C":"last-value"}`)
	h.ok("POST", "/api/secrets/remove", `{"project":"default","env":"default","names":["B","C"]}`)
	h.get("/api/secrets?project=default&env=default", &secrets)
	if len(secrets) != 1 || secrets[0].Name != "GEN" {
		t.Fatal(secrets)
	}
	h.get("/api/secrets?project=default&env=default&removed=true", &secrets)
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
			res := h.ok("POST", "/api/export", fmt.Sprintf(`{"project":"default","env":"default","format":%q}`, format))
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
			body, _ := json.Marshal(map[string]any{"project": "default", "env": env, "format": format, "text": exported.Text})
			h.ok("POST", "/api/import", string(body))
			res = h.ok("POST", "/api/reveal", fmt.Sprintf(`{"project":"default","env":%q}`, env))
			want, _ := json.Marshal(values)
			assertJSON(t, res.Body.String(), string(want))
		})
	}
	h.add("bad.key", "dotted-value")
	res := h.ok("POST", "/api/export", `{"project":"default","env":"default","format":"shell","prefix":"APP_","lowercase":true,"tf":true}`)
	var out struct {
		Text     string   `json:"text"`
		Warnings []string `json:"warnings"`
	}
	json.Unmarshal(res.Body.Bytes(), &out)
	if !strings.Contains(out.Text, "APP_db=") || !strings.Contains(out.Text, "TF_VAR_db=") || len(out.Warnings) != 2 {
		t.Fatalf("mapped export: %+v", out)
	}
	h.add("a", "collision")
	res = h.request("POST", "/api/export", `{"project":"default","env":"default","format":"json","lowercase":true}`, true, nil)
	if res.Code != 400 || !strings.Contains(res.Body.String(), "both map") {
		t.Fatal(res.Code, res.Body)
	}
}

func TestImportPlanningOptionsAndValidation(t *testing.T) {
	h := newHarness(t)
	h.add("KEEP", "old-value-1234")
	res := h.ok("POST", "/api/import", `{"project":"default","env":"default","text":"KEEP=replacement\nNEW=first\nNEW=last\n","overwrite":true,"dry_run":true}`)
	assertJSON(t, res.Body.String(), `{"added":["NEW"],"updated":["KEEP"],"skipped":[],"undecided":[],"warnings":["\"NEW\" defined again; using the later value"],"dry_run":true,"rows":[{"line":1,"key":"KEEP","written":"KEEP","status":"update","length":11,"decision":"update"},{"line":2,"key":"NEW","written":"NEW","status":"duplicate","length":5,"decision":""},{"line":3,"key":"NEW","written":"NEW","status":"new","length":4,"decision":""}]}`)
	var secrets []secretInfo
	h.get("/api/secrets?project=default&env=default", &secrets)
	if len(secrets) != 1 || len(h.auth.Reasons) != 0 {
		t.Fatal("dry-run modified or prompted")
	}
	before := h.snapshot()
	res = h.request("POST", "/api/import", `{"project":"default","env":"default","text":"KEEP=x\nNEW=y"}`, true, nil)
	if res.Code != 400 || !strings.Contains(res.Body.String(), "KEEP") || h.snapshot() != before {
		t.Fatal("conflict was not atomic")
	}
	h.ok("POST", "/api/import", `{"project":"default","env":"default","text":"KEEP=x\nNEW=y","skip_existing":true}`)
	if len(h.auth.Reasons) != 0 {
		t.Fatal("skip-existing prompted")
	}
	h.ok("POST", "/api/import", `{"project":"default","env":"default","text":"TF_VAR_A=$EXTERNAL\nTF_VAR_B='literal'\n","strip_prefix":"TF_VAR_","prefix":"APP_","expand":true,"no_hint":true}`)
	res = h.ok("POST", "/api/reveal", `{"project":"default","env":"default","names":["KEEP","APP_A","APP_B"]}`)
	assertJSON(t, res.Body.String(), `{"KEEP":"old-value-1234","APP_A":"expanded","APP_B":"literal"}`)
	for _, test := range []struct{ filename, text string }{
		{"values.tfvars", `TF = "terraform"`},
		{"values.tfvars.json", `{"JSON":"json-value"}`},
		{".env", "DOTENV=dotenv-value"},
	} {
		body, _ := json.Marshal(map[string]string{"project": "default", "env": "default", "filename": test.filename, "text": test.text, "format": "auto"})
		h.ok("POST", "/api/import", string(body))
	}
	res = h.ok("POST", "/api/import", `{"project":"default","env":"default","format":"json","text":"{\"GOOD\":\"good\",\"bad key\":\"bad\",\"COUNT\":1}","skip_invalid":true}`)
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
	h.ok("POST", "/api/reveal", `{"project":"default","env":"default","names":["A"]}`)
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
	if res := h.request("GET", "/api/history?project=default&env=default&limit=-1", "", true, nil); res.Code != 400 {
		t.Fatal(res.Code)
	}
}

func TestWrappedAuthCancellationNormalized(t *testing.T) {
	h := newHarness(t)
	h.add("A", "value-12345678")
	h.auth.Err = fmt.Errorf("%w: native macOS description", auth.ErrCanceled)
	res := h.request("POST", "/api/reveal", `{"project":"default","env":"default","names":["A"]}`, true, nil)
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
		Selected selection `json:"selection"`
		Error    string    `json:"selection_error"`
	}
	h.get("/api/status", &status)
	if status.Selected != (selection{"app", "prod"}) || status.Error != "" {
		t.Fatal(status)
	}
	var secrets []secretInfo
	h.get("/api/secrets?project=default&env=default", &secrets)
	if len(secrets) != 1 {
		t.Fatal("add without the launch context in the body must use the named one", secrets)
	}
	h.get("/api/secrets?project=app&env=prod", &secrets)
	if len(secrets) != 0 {
		t.Fatal("launch context leaked into a request that named another environment")
	}
	h.server.config.Env = "gone"
	h.get("/api/status", &status)
	if status.Selected != (selection{"app", ""}) || status.Error == "" {
		t.Fatal("missing launch env", status)
	}
}

func TestEnvironmentIsAlwaysRequired(t *testing.T) {
	h := newHarness(t)
	h.server.config.Project = "default"
	h.server.config.Env = "default"
	for _, test := range []struct{ method, path, body string }{
		{"GET", "/api/secrets", ""},
		{"GET", "/api/secrets?project=default", ""},
		{"GET", "/api/history", ""},
		{"POST", "/api/secrets", `{"name":"A","value":"value-12345"}`},
		{"POST", "/api/secrets", `{"project":"default","name":"A","value":"value-12345"}`},
		{"POST", "/api/reveal", `{"names":["A"]}`},
		{"POST", "/api/export", `{"env":"default","format":"json"}`},
		{"POST", "/api/import", `{"project":"default","text":"A=1"}`},
		{"POST", "/api/environments/unlock", `{}`},
		{"POST", "/api/environments/lock", `{"project":"default"}`},
		{"DELETE", "/api/environments", `{"project":"default"}`},
	} {
		res := h.request(test.method, test.path, test.body, true, nil)
		if res.Code != 400 || !strings.Contains(res.Body.String(), "project and env are required") {
			t.Fatalf("%s %s %s: %d %s", test.method, test.path, test.body, res.Code, res.Body)
		}
	}
	if len(h.auth.Reasons) != 0 {
		t.Fatal("a rejected request prompted", h.auth.Reasons)
	}
}

func TestCopyDelayOverride(t *testing.T) {
	h := newHarness(t)
	h.add("A", "value-12345678")
	h.ok("POST", "/api/copy", `{"project":"default","env":"default","name":"A","clear_after":"2m"}`)
	if h.delay != 2*time.Minute || h.clears != 1 {
		t.Fatal("override ignored")
	}
	h.ok("POST", "/api/copy", `{"project":"default","env":"default","name":"A","clear_after":"0"}`)
	if h.clears != 1 {
		t.Fatal("zero launched clear helper")
	}
}

func (h *harness) importRows(body string, code int) (out struct {
	Added, Updated, Skipped, Undecided []string
	Warnings                           []string
	DryRun                             bool `json:"dry_run"`
	Rows                               []struct {
		Line     int
		Key      string
		Written  string
		Status   string
		Length   int
		Error    string
		Decision string
	}
}, raw string) {
	h.t.Helper()
	res := h.request("POST", "/api/import", body, true, nil)
	if res.Code != code {
		h.t.Fatalf("%s: %d %s", body, res.Code, res.Body)
	}
	raw = res.Body.String()
	json.Unmarshal(res.Body.Bytes(), &out)
	return
}

func TestImportPasteRowsAndDecisions(t *testing.T) {
	h := newHarness(t)
	h.add("KEEP", "old-value-1234")
	h.add("CHANGE", "old-value-5678")
	text := "export KEEP=a\nset CHANGE=b\n$Env:FRESH=\"c\"\n[default]\naws_x = d\n"
	body := func(extra string) string {
		b, _ := json.Marshal(text)
		return `{"project":"default","env":"default","format":"env","source":"paste","text":` + string(b) + extra + `}`
	}
	out, raw := h.importRows(body(`,"dry_run":true`), 200)
	if len(out.Undecided) != 2 || len(out.Rows) != 4 || out.Rows[2].Key != "FRESH" || out.Rows[2].Status != "new" || out.Rows[0].Status != "update" || out.Rows[0].Decision != "" {
		t.Fatal(raw)
	}
	if strings.Contains(raw, `"a"`) || len(h.auth.Reasons) != 0 {
		t.Fatal("value leaked or dry run prompted")
	}
	// real run with undecided keys keeps the abort error
	before := h.snapshot()
	if res := h.request("POST", "/api/import", body(``), true, nil); res.Code != 400 || !strings.Contains(res.Body.String(), "existing keys would be overwritten") || h.snapshot() != before {
		t.Fatalf("%d %s", res.Code, res.Body)
	}
	// per-key decisions
	out, raw = h.importRows(body(`,"dry_run":true,"update":["CHANGE"],"skip":["KEEP"]`), 200)
	if len(out.Undecided) != 0 || out.Rows[0].Decision != "skip" || out.Rows[1].Decision != "update" {
		t.Fatal(raw)
	}
	out, raw = h.importRows(body(`,"update":["CHANGE"],"skip":["KEEP"]`), 200)
	if strings.Join(out.Added, ",") != "FRESH,aws_x" || strings.Join(out.Updated, ",") != "CHANGE" || strings.Join(out.Skipped, ",") != "KEEP" || len(h.auth.Reasons) != 1 {
		t.Fatal(raw, h.auth.Reasons)
	}
	res := h.ok("POST", "/api/reveal", `{"project":"default","env":"default","names":["KEEP","CHANGE","aws_x"]}`)
	assertJSON(t, res.Body.String(), `{"KEEP":"old-value-1234","CHANGE":"b","aws_x":"d"}`)
	var events []struct{ Action, Secret, Detail string }
	h.get("/api/history?project=default&env=default&action=add,update", &events)
	via := map[string]string{}
	for _, e := range events {
		via[e.Action+" "+e.Secret] = e.Detail
	}
	if via["secret.add FRESH"] != "via paste" || via["secret.update CHANGE"] != "via paste" {
		t.Fatalf("%v", via)
	}
	// all-new batch: no prompt; default source is "import"
	h.importRows(`{"project":"default","env":"default","text":"ONE=1\nTWO=2"}`, 200)
	if len(h.auth.Reasons) != 2 {
		t.Fatal("all-new batch prompted", h.auth.Reasons)
	}
	h.get("/api/history?project=default&env=default&secret=ONE", &events)
	if len(events) == 0 || events[0].Detail != "via import" {
		t.Fatalf("%v", events)
	}
}

func TestImportErrorRowsSourceAndUppercase(t *testing.T) {
	h := newHarness(t)
	out, raw := h.importRows(`{"project":"default","env":"default","format":"env","text":"A=1\nbad key=2\nC=3\nD=\"open","dry_run":true}`, 200)
	if len(out.Rows) != 4 || out.Rows[1].Status != "error" || !strings.HasPrefix(out.Rows[1].Error, "can't parse: ") || out.Rows[3].Status != "error" || strings.Contains(raw, "open") {
		t.Fatal(raw)
	}
	before := h.snapshot()
	res := h.request("POST", "/api/import", `{"project":"default","env":"default","format":"env","text":"A=1\nbad key=2\nC=3\nD=\"open"}`, true, nil)
	if res.Code != 400 || !strings.Contains(res.Body.String(), "2 lines can't be parsed") || h.snapshot() != before {
		t.Fatalf("%d %s", res.Code, res.Body)
	}
	res = h.request("POST", "/api/import", `{"project":"default","env":"default","text":"A=1\nbad key=2"}`, true, nil)
	if res.Code != 400 || !strings.Contains(res.Body.String(), "1 line can't be parsed") {
		t.Fatalf("%d %s", res.Code, res.Body)
	}
	if res := h.request("POST", "/api/import", `{"project":"default","env":"default","text":"A=1","source":"cli"}`, true, nil); res.Code != 400 || !strings.Contains(res.Body.String(), "source") {
		t.Fatalf("%d %s", res.Code, res.Body)
	}
	out, raw = h.importRows(`{"project":"default","env":"default","text":"a=1\nA=2\nb=3","uppercase_keys":["a"],"dry_run":true}`, 200)
	if out.Rows[0].Status != "duplicate" || out.Rows[0].Key != "A" || out.Rows[0].Written != "a" || out.Rows[2].Key != "b" {
		t.Fatal(raw)
	}
	out, raw = h.importRows(`{"project":"default","env":"default","text":"a=1\nb=3","uppercase":true}`, 200)
	if strings.Join(out.Added, ",") != "A,B" {
		t.Fatal(raw)
	}
}
