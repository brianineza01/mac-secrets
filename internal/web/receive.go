package web

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/brianineza/mac-secrets/internal/oneshot"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
)

// receiveTimeout bounds one receive. It doesn't follow the browser request:
// once a link is claimed it can't be claimed again, so a closed tab must not
// abort the decrypt and save halfway.
const receiveTimeout = 90 * time.Second

type receiveInfo struct {
	Password     bool      `json:"password"`
	ExpiresAt    time.Time `json:"expires_at"`
	AttemptsLeft int       `json:"attempts_left"`
}

type receiveResult struct {
	Name    string `json:"name"`
	Note    string `json:"note,omitempty"`
	Saved   bool   `json:"saved"`
	Project string `json:"project,omitempty"`
	Env     string `json:"env,omitempty"`
	// Value is set when the secret wasn't saved: on request, or because saving
	// failed after the link was used up.
	Value     string `json:"value,omitempty"`
	SaveError string `json:"save_error,omitempty"`
}

// receive handles /api/receive/inspect and /api/receive: it opens a share
// link someone sent, like `mac-secrets receive`. Fetching and decrypting run
// here in Go, so no code served through the sender's tunnel is involved. It
// runs without vaultMu and takes it only around vault access, so a slow
// tunnel doesn't hold up the rest of the UI.
func (s *Server) receive(r *http.Request) (any, error) {
	receiver := s.config.Receiver
	switch r.URL.Path {
	case "/api/receive/inspect":
		var req struct {
			Link string `json:"link"`
		}
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		info, err := receiver.Inspect(ctx, req.Link)
		if err != nil {
			return nil, receiveError(err)
		}
		return receiveInfo{Password: info.Password, ExpiresAt: info.ExpiresAt, AttemptsLeft: info.AttemptsLeft}, nil
	case "/api/receive":
	default:
		return nil, &httpError{http.StatusMethodNotAllowed, "unknown endpoint or method"}
	}

	var req struct {
		selection
		Link     string `json:"link"`
		Password string `json:"password"`
		Save     bool   `json:"save"`
		Name     string `json:"name"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.Name != "" && !req.Save {
		return nil, bad("name requires save")
	}
	var env store.Env
	if req.Save {
		// Check the target before claiming: a claimed link can't be opened again.
		err := s.withVault(func() error {
			var err error
			if env, err = s.target(req.selection); err != nil {
				return err
			}
			if req.Name == "" {
				return nil
			}
			if !store.ValidName(req.Name) {
				return bad("invalid secret name")
			}
			if _, err := s.vault.Store.GetSecret(env, req.Name); err == nil {
				return &httpError{http.StatusConflict, "a secret named " + req.Name + " already exists in " + env.Path()}
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), receiveTimeout)
	defer cancel()
	payload, err := receiver.Receive(ctx, req.Link, req.Password)
	if err != nil {
		return nil, receiveError(err)
	}
	defer clear(payload.Value)
	out := receiveResult{Name: payload.Name, Note: payload.Note}
	if !req.Save {
		out.Value = string(payload.Value)
		return out, nil
	}
	name := req.Name
	if name == "" {
		name = payload.Name
	}
	err = s.withVault(func() error {
		if !store.ValidName(name) {
			return errors.New("the shared name " + name + " isn't a valid secret name")
		}
		return s.vault.Add(env, name, payload.Value, vault.Options{})
	})
	if err != nil {
		// The link is used up now, so hand the value back instead of losing it.
		out.Value, out.SaveError = string(payload.Value), err.Error()
		return out, nil
	}
	out.Name, out.Saved, out.Project, out.Env = name, true, env.Project, env.Name
	return out, nil
}

func (s *Server) withVault(f func() error) error {
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	return f()
}

func receiveError(err error) error {
	switch {
	case errors.Is(err, oneshot.ErrGone):
		return &httpError{http.StatusGone, err.Error()}
	case errors.Is(err, oneshot.ErrPasswordRequired), errors.Is(err, oneshot.ErrBadLink):
		return &httpError{http.StatusBadRequest, err.Error()}
	case errors.Is(err, oneshot.ErrWrongKey):
		return &httpError{http.StatusUnprocessableEntity, err.Error()}
	case errors.Is(err, context.DeadlineExceeded):
		return &httpError{http.StatusGatewayTimeout, "the share didn't answer in time"}
	}
	var he *httpError
	if errors.As(err, &he) {
		return err
	}
	return &httpError{http.StatusBadGateway, err.Error()}
}
