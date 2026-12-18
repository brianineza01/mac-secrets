package vault

import (
	"errors"
	"strings"
	"testing"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/store"
)

func listEvents(t *testing.T, v *Vault, f store.EventFilter) []store.Event {
	t.Helper()
	events, err := v.Store.ListEvents(f)
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func TestRefusedRevealIsRecorded(t *testing.T) {
	v, a, _ := newTest(t)
	env, _ := v.Resolve("", "")
	if err := v.Add(env, "API_KEY", []byte("sk-live-123456"), Options{}); err != nil {
		t.Fatal(err)
	}
	v.Store.SetAudit(&store.Audit{Channel: "cli", Command: "show"})
	a.Err = auth.ErrFailed
	if _, err := v.Reveal(env, []string{"API_KEY"}, "show"); !errors.Is(err, auth.ErrFailed) {
		t.Fatalf("reveal: %v", err)
	}
	denied := listEvents(t, v, store.EventFilter{Actions: []string{store.ActionAuthDenied}})
	if len(denied) != 1 {
		t.Fatalf("denied events %+v", denied)
	}
	d := denied[0]
	if d.Project != env.Project || d.Env != env.Name || d.Auth != "denied" ||
		!strings.Contains(d.Detail, `reveal secret "API_KEY"`) || !strings.HasSuffix(d.Detail, auth.ErrFailed.Error()) ||
		d.Invocation == nil || d.Invocation.Command != "show" {
		t.Fatalf("denied event %+v (invocation %+v)", d, d.Invocation)
	}
	if reveals := listEvents(t, v, store.EventFilter{Actions: []string{store.ActionSecretReveal}}); len(reveals) != 0 {
		t.Fatalf("refused reveal was logged as a reveal: %+v", reveals)
	}
}

func TestPromptMarksOnlyItsOwnEvents(t *testing.T) {
	v, _, _ := newTest(t)
	env, _ := v.Resolve("", "")
	if err := v.Add(env, "A", []byte("one"), Options{}); err != nil {
		t.Fatal(err)
	}
	if err := v.Update(env, "A", []byte("two"), Options{}); err != nil {
		t.Fatal(err)
	}
	if err := v.Add(env, "B", []byte("three"), Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Reveal(env, []string{"A"}, "show"); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range listEvents(t, v, store.EventFilter{Env: env.Name}) {
		if e.Secret != "" {
			got = append(got, e.Action+"/"+e.Secret+"="+e.Auth)
		}
	}
	want := "secret.add/A= secret.update/A=prompt secret.add/B= secret.reveal/A=prompt"
	if strings.Join(got, " ") != want {
		t.Fatalf("got  %s\nwant %s", strings.Join(got, " "), want)
	}
}

func TestTimedUnlockRevealIsMarkedUnlock(t *testing.T) {
	v, a, _ := newTest(t)
	env, _ := v.Resolve("", "")
	if err := v.Add(env, "A", []byte("one"), Options{}); err != nil {
		t.Fatal(err)
	}
	env, err := v.SetUnlockPolicy(env, "1h")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := v.Reveal(env, []string{"A"}, "show"); err != nil {
			t.Fatal(err)
		}
	}
	if len(a.Reasons) != 2 { // policy change + first reveal
		t.Fatalf("prompts %v", a.Reasons)
	}
	reveals := listEvents(t, v, store.EventFilter{Actions: []string{store.ActionSecretReveal}})
	if len(reveals) != 2 || reveals[0].Auth != "prompt" || reveals[1].Auth != "unlock" {
		t.Fatalf("%+v", reveals)
	}
	unlocks := listEvents(t, v, store.EventFilter{Actions: []string{store.ActionEnvUnlock}})
	if len(unlocks) != 1 || unlocks[0].Auth != "prompt" {
		t.Fatalf("%+v", unlocks)
	}
}
