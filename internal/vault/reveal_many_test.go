package vault

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/brianineza/mac-secrets/internal/auth"
	"github.com/brianineza/mac-secrets/internal/store"
)

// twoEnvs returns default/default (A, B) and default/shared (B, C).
func twoEnvs(t *testing.T) (*Vault, *auth.Fake, store.Env, store.Env) {
	t.Helper()
	v, a, _, _, def := unlockTest(t)
	shared, err := v.Store.CreateEnv("default", "shared")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"B", "C"} {
		if err := v.Add(shared, name, []byte("shared-"+name), Options{}); err != nil {
			t.Fatal(err)
		}
	}
	a.Reasons = nil
	return v, a, def, shared
}

func values(sets []Revealed) []map[string]string {
	out := make([]map[string]string, len(sets))
	for i, s := range sets {
		out[i] = map[string]string{}
		for k, v := range s.Values {
			out[i][k] = string(v)
		}
	}
	return out
}

func TestRevealManyPromptsOnce(t *testing.T) {
	v, a, def, shared := twoEnvs(t)
	sets, err := v.RevealMany([]store.Env{shared, def, shared}, nil, "run")
	if err != nil {
		t.Fatal(err)
	}
	want := []map[string]string{{"B": "shared-B", "C": "shared-C"}, {"A": "value-A", "B": "value-B"}}
	if got := values(sets); !reflect.DeepEqual(got, want) || sets[0].Env.Name != "shared" {
		t.Fatalf("sets = %v", got)
	}
	if !reflect.DeepEqual(a.Reasons, []string{"inject 4 secrets from default/shared, default/default"}) {
		t.Fatalf("prompts = %q", a.Reasons)
	}
	events, _ := v.Store.ListEvents(store.EventFilter{Actions: []string{store.ActionSecretReveal}})
	if len(events) != 4 {
		t.Fatalf("reveal events = %+v", events)
	}
}

func TestRevealManyNamesAcrossEnvironments(t *testing.T) {
	v, a, def, shared := twoEnvs(t)
	sets, err := v.RevealMany([]store.Env{def, shared}, []string{"A", "C"}, "export")
	if err != nil {
		t.Fatal(err)
	}
	if got := values(sets); !reflect.DeepEqual(got, []map[string]string{{"A": "value-A"}, {"C": "shared-C"}}) {
		t.Fatalf("sets = %v", got)
	}
	if !reflect.DeepEqual(a.Reasons, []string{"export 2 secrets from default/default, default/shared"}) {
		t.Fatalf("prompts = %q", a.Reasons)
	}
	a.Reasons = nil
	_, err = v.RevealMany([]store.Env{def, shared}, []string{"A", "MISSING"}, "export")
	if !errors.Is(err, store.ErrNotFound) || !strings.Contains(err.Error(), `"MISSING" in default/default, default/shared`) || len(a.Reasons) != 0 {
		t.Fatalf("missing: %v, prompts %q", err, a.Reasons)
	}
}

func TestRevealManyTimedAndUnlocked(t *testing.T) {
	v, a, def, shared := twoEnvs(t)
	shared = policy(t, v, shared, "1h")
	a.Reasons = nil
	if _, err := v.RevealMany([]store.Env{def, shared}, nil, "shell"); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a.Reasons, []string{"load 4 secrets from default/default, default/shared into a shell and unlock default/shared for 1h (reads only)"}) {
		t.Fatalf("prompts = %q", a.Reasons)
	}
	if until, err := v.UnlockedUntil(shared); err != nil || until == nil {
		t.Fatalf("shared not unlocked: %v %v", until, err)
	}
	// def still asks every time; shared is unlocked and adds no prompt.
	a.Reasons = nil
	if _, err := v.RevealMany([]store.Env{def, shared}, nil, "run"); err != nil {
		t.Fatal(err)
	}
	if len(a.Reasons) != 1 {
		t.Fatalf("prompts = %q", a.Reasons)
	}
	// Both timed and unlocked: no prompt at all.
	def = policy(t, v, def, "1h")
	if _, err := v.Unlock(def, ""); err != nil {
		t.Fatal(err)
	}
	a.Reasons = nil
	if _, err := v.RevealMany([]store.Env{def, shared}, nil, "run"); err != nil || len(a.Reasons) != 0 {
		t.Fatalf("unlocked: %v, prompts %q", err, a.Reasons)
	}
}

func TestRevealManyRefusedRevealsAndGrantsNothing(t *testing.T) {
	v, a, def, shared := twoEnvs(t)
	shared = policy(t, v, shared, "1h")
	a.Reasons = nil
	a.Err = auth.ErrCanceled
	if got, err := v.RevealMany([]store.Env{def, shared}, nil, "run"); got != nil || !errors.Is(err, auth.ErrCanceled) || len(a.Reasons) != 1 {
		t.Fatalf("%v %v %q", got, err, a.Reasons)
	}
	events, _ := v.Store.ListEvents(store.EventFilter{Actions: []string{store.ActionSecretReveal, store.ActionEnvUnlock}})
	if len(events) != 0 {
		t.Fatalf("events after refusal: %+v", events)
	}
	if until, _ := v.UnlockedUntil(shared); until != nil {
		t.Fatal("shared unlocked after refusal")
	}
}

func TestUnlockManyPromptsOnce(t *testing.T) {
	v, a, def, shared := twoEnvs(t)
	def = policy(t, v, def, "2h")
	shared = policy(t, v, shared, "1h")
	a.Reasons = nil
	got, err := v.UnlockMany([]store.Env{def, shared}, "")
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	if !reflect.DeepEqual(a.Reasons, []string{"unlock default/default for 2h, default/shared for 1h (reads only)"}) {
		t.Fatalf("prompts = %q", a.Reasons)
	}
	if got[0].Until.Sub(got[1].Until).Hours() != 1 {
		t.Fatalf("grants = %v", got)
	}
	// A duration longer than one policy fails before prompting.
	a.Reasons = nil
	if _, err := v.UnlockMany([]store.Env{def, shared}, "90m"); err == nil || len(a.Reasons) != 0 {
		t.Fatalf("over policy: %v %q", err, a.Reasons)
	}
	// An "always" environment fails before prompting.
	other, _ := v.Store.CreateEnv("default", "other")
	if _, err := v.UnlockMany([]store.Env{def, other}, ""); err == nil || !strings.Contains(err.Error(), "every read") || len(a.Reasons) != 0 {
		t.Fatalf("always: %v %q", err, a.Reasons)
	}
}
