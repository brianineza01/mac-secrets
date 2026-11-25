package web

import (
	"errors"
	"net/http"
	"time"

	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
)

// Share-link endpoints of the admin API. Creating, listing, denying and
// revoking never prompt; approving always asks for Touch ID.
//
//	GET  /api/shares[?all=1]   links, requests waiting for approval, recent requests
//	POST /api/shares           create a link: {project, env, names | all, label, expires, uses, public_url}
//	POST /api/shares/approve   {request_id}  Touch ID, then seal to the recipient
//	POST /api/shares/deny      {request_id}
//	POST /api/shares/revoke    {id}

type shareInfo struct {
	ID             string     `json:"id"`
	Project        string     `json:"project"`
	Env            string     `json:"env"`
	Names          []string   `json:"names"`
	WholeEnv       bool       `json:"whole_env"`
	Label          string     `json:"label"`
	Origin         string     `json:"origin"`
	CreatedAt      time.Time  `json:"created_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
	MaxUses        int        `json:"max_uses"`
	Uses           int        `json:"uses"`
	State          string     `json:"state"`
	FailedAttempts int        `json:"failed_attempts"`
	RevokedAt      *time.Time `json:"revoked_at"`
	RevokeReason   string     `json:"revoke_reason"`
	Pending        int        `json:"pending"`
}

type shareRequestInfo struct {
	ID          string     `json:"id"`
	ShareID     string     `json:"share_id"`
	Requester   string     `json:"requester"`
	Code        string     `json:"code"`
	ClientIP    string     `json:"client_ip"`
	UserAgent   string     `json:"user_agent"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	Status      string     `json:"status"`
	DecidedAt   *time.Time `json:"decided_at"`
	DeliveredAt *time.Time `json:"delivered_at"`
	Names       []string   `json:"names"` // delivered, or what approving would deliver now
	Share       *shareInfo `json:"share"`
}

func toShareInfo(sh store.Share, now time.Time) shareInfo {
	return shareInfo{ID: sh.ID, Project: sh.Env.Project, Env: sh.Env.Name, Names: nonnull(sh.Names), WholeEnv: sh.WholeEnv, Label: sh.Label,
		Origin: sh.Origin, CreatedAt: sh.CreatedAt, ExpiresAt: sh.ExpiresAt, MaxUses: sh.MaxUses, Uses: sh.Uses, State: sh.State(now),
		FailedAttempts: sh.FailedAttempts, RevokedAt: sh.RevokedAt, RevokeReason: sh.RevokeReason, Pending: sh.Pending}
}

func (s *Server) requestInfo(r store.ShareRequest, shares map[string]store.Share, now time.Time) shareRequestInfo {
	info := shareRequestInfo{ID: r.ID, ShareID: r.ShareID, Requester: r.Requester, Code: r.Code, ClientIP: r.ClientIP, UserAgent: r.UserAgent,
		CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, Status: r.Status, DecidedAt: r.DecidedAt, DeliveredAt: r.DeliveredAt, Names: nonnull(r.Names)}
	sh, ok := shares[r.ShareID]
	if !ok {
		var err error
		if sh, err = s.vault.Store.GetShare(r.ShareID); err != nil {
			return info
		}
		shares[r.ShareID] = sh
	}
	si := toShareInfo(sh, now)
	info.Share = &si
	if r.Status == store.RequestPending {
		if names, err := s.vault.ShareSecretNames(sh); err == nil {
			info.Names = nonnull(names)
		}
	}
	return info
}

func (s *Server) shareOrigin(raw string) (string, error) {
	if raw != "" {
		return raw, nil
	}
	if s.config.LookupEnv != nil {
		if v, ok := s.config.LookupEnv("MAC_SECRETS_PUBLIC_URL"); ok && v != "" {
			return v, nil
		}
	}
	saved, _, err := s.vault.Store.GetMeta(store.MetaShareOrigin)
	if err != nil {
		return "", err
	}
	if saved == "" {
		return "", bad("no public URL yet: enter the address mac-secrets serve answers on, or run mac-secrets serve --public-url once")
	}
	return saved, nil
}

// shareAPI handles /api/shares*; ok is false for other paths.
func (s *Server) shareAPI(r *http.Request) (result any, ok bool, err error) {
	v := s.vault
	now := v.Store.Now()
	switch r.Method + " " + r.URL.Path {
	case "GET /api/shares":
		shares, err := v.Store.ListShares(r.URL.Query().Get("all") != "")
		if err != nil {
			return nil, true, err
		}
		requests, err := v.Store.ListShareRequests(store.ShareRequestFilter{Limit: 50})
		if err != nil {
			return nil, true, err
		}
		byID := map[string]store.Share{}
		out := []shareInfo{}
		for _, sh := range shares {
			byID[sh.ID] = sh
			out = append(out, toShareInfo(sh, now))
		}
		pending, recent := []shareRequestInfo{}, []shareRequestInfo{}
		for _, req := range requests {
			info := s.requestInfo(req, byID, now)
			if req.Status == store.RequestPending {
				pending = append(pending, info)
			} else if len(recent) < 20 {
				recent = append(recent, info)
			}
		}
		origin, _ := s.shareOrigin("")
		return map[string]any{"origin": origin, "shares": out, "pending": pending, "recent": recent}, true, nil
	case "POST /api/shares":
		var req struct {
			selection
			Names     []string `json:"names"`
			All       bool     `json:"all"`
			Label     string   `json:"label"`
			Expires   string   `json:"expires"`
			Uses      int      `json:"uses"`
			PublicURL string   `json:"public_url"`
		}
		if err := decode(r, &req); err != nil {
			return nil, true, err
		}
		e, err := s.target(req.selection)
		if err != nil {
			return nil, true, err
		}
		ttl := time.Duration(0)
		if req.Expires != "" {
			if ttl, err = time.ParseDuration(req.Expires); err != nil {
				return nil, true, bad("invalid expires duration")
			}
		}
		origin, err := s.shareOrigin(req.PublicURL)
		if err != nil {
			return nil, true, err
		}
		link, err := v.CreateShare(e, vault.ShareOptions{Names: req.Names, WholeEnv: req.All, Label: req.Label, TTL: ttl, MaxUses: req.Uses, Origin: origin})
		if err != nil {
			return nil, true, err
		}
		return map[string]any{"url": link.URL, "password": link.Password, "share": toShareInfo(link.Share, now)}, true, nil
	case "POST /api/shares/approve", "POST /api/shares/deny":
		var req struct {
			RequestID string `json:"request_id"`
		}
		if err := decode(r, &req); err != nil {
			return nil, true, err
		}
		if req.RequestID == "" {
			return nil, true, bad("request_id is required")
		}
		if r.URL.Path == "/api/shares/deny" {
			if err := v.DenyShareRequest(req.RequestID); err != nil {
				return nil, true, shareError(err)
			}
			return map[string]bool{"denied": true}, true, nil
		}
		approved, err := v.ApproveShareRequest(req.RequestID)
		if err != nil {
			return nil, true, shareError(err)
		}
		return s.requestInfo(approved, map[string]store.Share{}, now), true, nil
	case "POST /api/shares/revoke":
		var req struct {
			ID string `json:"id"`
		}
		if err := decode(r, &req); err != nil {
			return nil, true, err
		}
		sh, err := v.RevokeShare(req.ID)
		if err != nil {
			return nil, true, err
		}
		return toShareInfo(sh, now), true, nil
	}
	return nil, false, nil
}

func shareError(err error) error {
	if errors.Is(err, store.ErrRequestClosed) || errors.Is(err, store.ErrShareInactive) {
		return &httpError{http.StatusConflict, err.Error()}
	}
	return err
}
