package web

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vaultsync"
)

// Syncer is the part of the sync engine the UI uses.
type Syncer interface {
	Status() (vaultsync.Status, error)
	Sync(ctx context.Context) (vaultsync.SyncResult, error)
	Push(ctx context.Context) (int, error)
}

const (
	syncNowTimeout = 30 * time.Second
	pushDelay      = time.Second
	pushTimeout    = 5 * time.Second
)

type syncInfo struct {
	vaultsync.Status
	ConflictList []store.Conflict `json:"conflict_list"`
}

func (s *Server) syncAPI(r *http.Request) (any, error) {
	e := s.config.Sync
	if e == nil {
		return nil, &httpError{status: http.StatusNotFound, message: "sync is not available"}
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /api/sync":
		st, err := e.Status()
		if err != nil {
			return nil, err
		}
		if st.Devices == nil {
			st.Devices = []vaultsync.Device{}
		}
		info := syncInfo{Status: st, ConflictList: []store.Conflict{}}
		if st.Enabled {
			cs, err := s.vault.Store.ListConflicts()
			if err != nil {
				return nil, err
			}
			if cs != nil {
				info.ConflictList = cs
			}
		}
		return info, nil
	case "POST /api/sync/now":
		if err := decode(r, &struct{}{}); err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(r.Context(), syncNowTimeout)
		defer cancel()
		res, err := e.Sync(ctx)
		if errors.Is(err, vaultsync.ErrBusy) {
			return nil, &httpError{status: http.StatusConflict, message: "the sync agent is syncing right now; try again in a moment"}
		}
		if errors.Is(err, vaultsync.ErrNotConfigured) {
			return nil, bad(err.Error())
		}
		return res, err
	case "POST /api/sync/resolve":
		var req struct {
			ID   int64  `json:"id"`
			Keep string `json:"keep"`
		}
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		switch req.Keep {
		case "current":
			return map[string]bool{"ok": true}, s.vault.Store.DismissConflict(req.ID)
		case "other":
			if _, err := s.vault.RestoreConflict(req.ID); err != nil {
				return nil, err
			}
			return map[string]bool{"ok": true}, nil
		}
		return nil, bad(`keep must be "current" or "other"`)
	}
	return nil, &httpError{status: http.StatusMethodNotAllowed, message: "unknown endpoint or method"}
}

// schedulePush uploads what a request changed shortly after it, outside
// the request but inside the vault lock like every other vault access.
func (s *Server) schedulePush() {
	e := s.config.Sync
	if e == nil {
		return
	}
	s.pushMu.Lock()
	defer s.pushMu.Unlock()
	if s.pushTimer != nil {
		s.pushTimer.Reset(pushDelay)
		return
	}
	s.pushTimer = time.AfterFunc(pushDelay, func() {
		s.pushMu.Lock()
		s.pushTimer = nil
		s.pushMu.Unlock()
		s.vaultMu.Lock()
		defer s.vaultMu.Unlock()
		if on, _ := s.vault.Store.SyncEnabled(); !on {
			return
		}
		if p, err := s.vault.Store.SyncPending(); err != nil || p.Total() == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), pushTimeout)
		defer cancel()
		e.Push(ctx)
	})
}
