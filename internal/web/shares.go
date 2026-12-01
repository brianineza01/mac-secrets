package web

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/brianineza/mac-secrets/internal/oneshot"
)

// shares handles /api/shares: one-shot links, each with its own server and
// tunnel, run by the Manager in Config.Shares while this UI is open.
func (s *Server) shares(r *http.Request) (any, error) {
	m := s.config.Shares
	if m == nil {
		return nil, &httpError{http.StatusNotImplemented, "sharing is not available in this UI"}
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
				return nil, &httpError{http.StatusNotFound, err.Error()}
			}
			return nil, err
		}
		return map[string]bool{"ok": true}, nil
	}
	var req struct {
		selection
		Name       string `json:"name"`
		Expires    string `json:"expires"`
		NoPassword bool   `json:"no_password"`
		Note       string `json:"note"`
		Attempts   int    `json:"attempts"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	ttl := oneshot.DefaultTTL
	if req.Expires != "" {
		d, err := time.ParseDuration(req.Expires)
		if err != nil || d <= 0 || d > oneshot.MaxTTL {
			return nil, bad(fmt.Sprintf("expires must be a duration between 1s and %s", oneshot.MaxTTL))
		}
		ttl = d
	}
	if req.Attempts != 0 && (req.Attempts < 1 || req.Attempts > oneshot.MaxMaxAttempts) {
		return nil, bad(fmt.Sprintf("attempts must be between 1 and %d", oneshot.MaxMaxAttempts))
	}
	if len(req.Note) > 500 {
		return nil, bad("note must be at most 500 characters")
	}
	e, err := s.target(req.selection)
	if err != nil {
		return nil, err
	}
	vals, err := s.vault.Reveal(e, []string{req.Name}, "ui-share")
	if err != nil {
		return nil, err
	}
	value := vals[req.Name]
	sealed, err := oneshot.Seal(oneshot.Payload{Name: req.Name, Value: value, Note: req.Note}, !req.NoPassword)
	clear(value)
	if err != nil {
		return nil, err
	}
	id, err := m.Launch(sealed, oneshot.Label{Name: req.Name, Project: e.Project, Env: e.Name}, ttl, req.Attempts)
	if err != nil {
		return nil, err
	}
	for _, st := range m.List() {
		if st.ID == id {
			return st, nil
		}
	}
	return map[string]string{"id": id}, nil
}
