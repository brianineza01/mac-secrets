package web

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/brianineza/mac-secrets/internal/oneshot"
	"github.com/brianineza/mac-secrets/internal/store"
)

// shares handles /api/shares: one-shot links, each with its own server and
// tunnel, run by the Manager in Config.Shares while this UI is open.
func (s *Server) shares(r *http.Request) (any, error) {
	m := s.config.Shares
	if m == nil {
		return nil, &httpError{status: http.StatusNotImplemented, message: "sharing is not available in this UI"}
	}
	switch r.Method {
	case http.MethodGet:
		return m.List(), nil
	case http.MethodDelete:
		var req struct {
			ID string `json:"id"`
		}
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		if err := m.Revoke(req.ID); err != nil {
			if errors.Is(err, oneshot.ErrUnknownShare) {
				return nil, &httpError{status: http.StatusNotFound, message: err.Error()}
			}
			return nil, err
		}
		return map[string]bool{"ok": true}, nil
	}
	var req struct {
		selection
		Name       string   `json:"name"`
		Names      []string `json:"names"`
		All        bool     `json:"all"`
		Expires    string   `json:"expires"`
		NoPassword bool     `json:"no_password"`
		Note       string   `json:"note"`
		Attempts   int      `json:"attempts"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	selectors := 0
	if req.All {
		selectors++
	}
	if req.Name != "" {
		selectors++
	}
	if len(req.Names) > 0 {
		selectors++
	}
	if selectors != 1 {
		return nil, bad("provide exactly one of name, names, or all: true")
	}
	names := req.Names
	if req.Name != "" {
		names = []string{req.Name}
	}
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		if !store.ValidName(name) {
			return nil, bad(fmt.Sprintf("invalid secret name %q", name))
		}
		if seen[name] {
			return nil, bad(fmt.Sprintf("duplicate secret name %q", name))
		}
		seen[name] = true
	}
	if len(names) > oneshot.MaxBundleSecrets {
		return nil, bad(fmt.Sprintf("cannot share more than %d secrets", oneshot.MaxBundleSecrets))
	}
	ttl := oneshot.DefaultTTL
	if req.Expires != "" {
		d, err := time.ParseDuration(req.Expires)
		if err != nil || d < time.Second || d > oneshot.MaxTTL {
			return nil, bad(fmt.Sprintf("expires must be a duration between 1s and %s", oneshot.MaxTTL))
		}
		ttl = d
	}
	if req.Attempts != 0 && (req.Attempts < 1 || req.Attempts > oneshot.MaxMaxAttempts) {
		return nil, bad(fmt.Sprintf("attempts must be between 1 and %d", oneshot.MaxMaxAttempts))
	}
	if utf8.RuneCountInString(req.Note) > oneshot.MaxNoteRunes {
		return nil, bad("note must be at most 500 characters")
	}
	e, err := s.target(req.selection)
	if err != nil {
		return nil, err
	}
	if req.All {
		secrets, err := s.vault.Store.ListSecrets(e, false)
		if err != nil {
			return nil, err
		}
		if len(secrets) == 0 {
			return nil, bad("no secrets in " + e.Path())
		}
		if len(secrets) > oneshot.MaxBundleSecrets {
			return nil, bad(fmt.Sprintf("cannot share more than %d secrets", oneshot.MaxBundleSecrets))
		}
		names = nil
	}
	vals, err := s.vault.RevealForced(e, names, "ui-share")
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, value := range vals {
			clear(value)
		}
	}()
	if req.All {
		for name := range vals {
			names = append(names, name)
		}
		slices.Sort(names)
		if len(names) == 0 {
			return nil, bad("no secrets in " + e.Path())
		}
	}
	items := make([]oneshot.SecretItem, 0, len(names))
	total := 0
	for _, name := range names {
		value := vals[name]
		if len(value) > oneshot.MaxSecretSize {
			return nil, &httpError{status: http.StatusRequestEntityTooLarge, message: "secret exceeds 1 MiB"}
		}
		total += len(value)
		items = append(items, oneshot.SecretItem{Name: name, Value: value})
	}
	if total > oneshot.MaxPayloadSize {
		return nil, &httpError{status: http.StatusRequestEntityTooLarge, message: "bundle exceeds 4 MiB"}
	}
	payload := oneshot.Payload{Note: req.Note}
	labelName := ""
	if !req.All && len(items) == 1 {
		payload.Name, payload.Value = items[0].Name, items[0].Value
		labelName = items[0].Name
	} else {
		payload.Secrets = items
		if req.All {
			payload.Title = oneshot.TruncateTitle(e.Path())
			labelName = fmt.Sprintf("All secrets (%d)", len(items))
		} else {
			labelName = fmt.Sprintf("%d secrets", len(items))
		}
	}
	sealed, err := oneshot.Seal(payload, !req.NoPassword)
	payload.Clear()
	if err != nil {
		return nil, err
	}
	id, err := m.Launch(sealed, oneshot.Label{Name: labelName, Names: names, Count: len(items), AllEnv: req.All, Project: e.Project, Env: e.Name}, ttl, req.Attempts)
	if err != nil {
		if errors.Is(err, oneshot.ErrTooManyShares) {
			return nil, &httpError{status: http.StatusTooManyRequests, message: err.Error()}
		}
		return nil, err
	}
	for _, st := range m.List() {
		if st.ID == id {
			return st, nil
		}
	}
	return map[string]string{"id": id}, nil
}
