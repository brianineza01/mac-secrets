package transfer

import (
	"github.com/brianineza/mac-secrets/internal/oneshot"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
)

// ReceivePlan says what saving a received share into an environment would do.
// Callers turn it into their own errors and release the claim on any failure.
type ReceivePlan struct {
	Names     []string // where each item is saved, in item order
	Invalid   []string // names that are not valid secret names
	Conflicts []string // saved names already in use (never set when overwriting)
}

// PlanReceive names each item (rename replaces the name of a single secret;
// callers refuse to rename a bundle) and classifies the result. Conflicts are
// looked up, in one query, only when every name is valid and overwrite is off.
func PlanReceive(s *store.Store, env store.Env, items []oneshot.SecretItem, rename string, overwrite bool) (ReceivePlan, error) {
	plan := ReceivePlan{Names: make([]string, len(items))}
	for i, item := range items {
		plan.Names[i] = item.Name
		if rename != "" && len(items) == 1 {
			plan.Names[i] = rename
		}
		if !store.ValidName(plan.Names[i]) {
			plan.Invalid = append(plan.Invalid, plan.Names[i])
		}
	}
	if len(plan.Invalid) > 0 || overwrite {
		return plan, nil
	}
	existing, err := s.ActiveSecretMetasByNames(env, plan.Names)
	if err != nil {
		return plan, err
	}
	for _, name := range plan.Names {
		if _, ok := existing[name]; ok {
			plan.Conflicts = append(plan.Conflicts, name)
		}
	}
	return plan, nil
}

// Entries pairs the plan's names with the received values for vault.Import.
func (p ReceivePlan) Entries(items []oneshot.SecretItem) []vault.ImportEntry {
	entries := make([]vault.ImportEntry, len(items))
	for i, item := range items {
		entries[i] = vault.ImportEntry{Name: p.Names[i], Value: item.Value}
	}
	return entries
}
