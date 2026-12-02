package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/brianineza/mac-secrets/internal/oneshot"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/vault"
)

// receiveTimeout bounds network claims; post-claim cleanup has its own budget.
const receiveTimeout = 90 * time.Second

type receiveInfo struct {
	Password     bool      `json:"password"`
	ExpiresAt    time.Time `json:"expires_at"`
	AttemptsLeft int       `json:"attempts_left"`
}

type receiveSecretItem struct {
	Name        string `json:"name"`
	Value       string `json:"value,omitempty"`
	ValueBase64 string `json:"value_base64,omitempty"`
	Binary      bool   `json:"binary,omitempty"`
}

type receiveResult struct {
	AckUnconfirmed bool                `json:"ack_unconfirmed,omitempty"`
	Name           string              `json:"name"`
	Title          string              `json:"title,omitempty"`
	Note           string              `json:"note,omitempty"`
	Saved          bool                `json:"saved"`
	Project        string              `json:"project,omitempty"`
	Env            string              `json:"env,omitempty"`
	Count          int                 `json:"count,omitempty"`
	SavedNames     []string            `json:"saved_names,omitempty"`
	Value          string              `json:"value,omitempty"`
	ValueBase64    string              `json:"value_base64,omitempty"`
	Binary         bool                `json:"binary,omitempty"`
	Secrets        []receiveSecretItem `json:"secrets,omitempty"`
	SaveError      string              `json:"save_error,omitempty"`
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
			return nil, bad(err.Error())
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
		return nil, &httpError{status: http.StatusMethodNotAllowed, message: "unknown endpoint or method"}
	}

	var req struct {
		selection
		Link      string `json:"link"`
		Password  string `json:"password"`
		Save      bool   `json:"save"`
		Overwrite bool   `json:"overwrite"`
		Name      string `json:"name"`
	}
	if err := decode(r, &req); err != nil {
		return nil, bad(err.Error())
	}
	if req.Name != "" && !req.Save {
		return nil, bad("name requires save")
	}
	if req.Overwrite && !req.Save {
		return nil, bad("overwrite requires save")
	}
	var env store.Env
	if req.Save {
		// Check known target errors before acquiring a recipient lease.
		err := s.withVaultContext(r.Context(), func() error {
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
			if !req.Overwrite {
				if _, err := s.vault.Store.GetSecret(env, req.Name); err == nil {
					return &receiveHTTPError{status: http.StatusConflict, Message: "a secret named " + req.Name + " already exists in " + env.Path(), Code: "conflict", Conflicts: []string{req.Name}}
				} else if !errors.Is(err, store.ErrNotFound) {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), receiveTimeout)
	defer cancel()
	claimed, err := receiver.Claim(ctx, req.Link, req.Password)
	if err != nil {
		return nil, receiveError(err)
	}
	payload := claimed.Payload
	defer claimed.Payload.Clear()
	items := payload.Items()
	bundle := payload.IsBundle() || len(items) > 1
	release := func() error {
		releaseCtx, stop := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer stop()
		return claimed.Release(releaseCtx)
	}
	ack := func() error {
		ackCtx, stop := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer stop()
		return claimed.Ack(ackCtx)
	}
	displayName := payload.Name
	if bundle {
		displayName = payload.Title
		if displayName == "" {
			displayName = fmt.Sprintf("%d secrets", len(items))
		}
	}
	out := receiveResult{Name: displayName, Title: payload.Title, Note: payload.Note, Count: len(items)}
	if !req.Save {
		if r.Context().Err() != nil {
			if err := release(); err != nil {
				return nil, receiveError(err)
			}
			return nil, nil
		}
		out.AckUnconfirmed = ack() != nil
		out.setPayload(payload)
		return out, nil
	}
	var conflicts []string
	savedNames := make([]string, 0, len(items))
	saveCtx, stopSave := context.WithTimeout(context.WithoutCancel(r.Context()), 15*time.Second)
	defer stopSave()
	if bundle && req.Name != "" {
		err = bad("cannot rename a multi-secret share to a single name")
	} else {
		err = s.withVaultContext(saveCtx, func() error {
			var err error
			env, err = s.target(req.selection)
			if err != nil {
				return err
			}
			invalid := []string{}
			for _, item := range items {
				name := item.Name
				if !bundle && req.Name != "" {
					name = req.Name
				}
				savedNames = append(savedNames, name)
				if !store.ValidName(name) {
					invalid = append(invalid, name)
				}
			}
			if len(invalid) > 0 {
				return bad(fmt.Sprintf("invalid shared secret names: %q", invalid))
			}
			if !req.Overwrite {
				for _, name := range savedNames {
					if _, err := s.vault.Store.GetSecret(env, name); err == nil {
						conflicts = append(conflicts, name)
					} else if !errors.Is(err, store.ErrNotFound) {
						return err
					}
				}
				if len(conflicts) > 0 {
					return &httpError{status: http.StatusConflict, message: "secrets already exist in " + env.Path() + ": " + strings.Join(conflicts, ", ") + "; use overwrite or a different environment", Conflicts: conflicts}
				}
			}
			entries := make([]vault.ImportEntry, len(items))
			for i, item := range items {
				entries[i] = vault.ImportEntry{Name: savedNames[i], Value: item.Value}
			}
			_, err = s.vault.Import(env, entries, vault.ImportOptions{Overwrite: req.Overwrite})
			return err
		})
	}
	if err != nil {
		if releaseErr := release(); releaseErr == nil {
			status := http.StatusInternalServerError
			var he *httpError
			switch {
			case errors.Is(err, store.ErrExists):
				status = http.StatusConflict
			case errors.Is(err, store.ErrNotFound):
				status = http.StatusNotFound
			case errors.As(err, &he):
				status = he.status
			}
			return nil, &receiveHTTPError{status: status, Message: "saving failed; the link is still usable: " + err.Error(), Code: "save_failed_released", Conflicts: conflicts}
		}
		// If release fails, return the value so the recipient can recover it.
		out.setPayload(payload)
		out.SaveError = err.Error()
		return out, nil
	}
	out.AckUnconfirmed = ack() != nil
	if !bundle {
		out.Name = savedNames[0]
	}
	out.Saved, out.Project, out.Env, out.SavedNames = true, env.Project, env.Name, savedNames
	return out, nil
}

// withVaultContext bounds waiting behind another request's owner-auth sheet.
// A claimed share must be released before its lease expires if the vault is busy.
func (s *Server) withVaultContext(ctx context.Context, f func() error) error {
	if !s.vaultMu.TryLock() {
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-ticker.C:
				if s.vaultMu.TryLock() {
					goto locked
				}
			}
		}
	}
locked:
	defer s.vaultMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	return f()
}

func (s *Server) withVault(f func() error) error {
	return s.withVaultContext(context.Background(), f)
}

func (out *receiveResult) setPayload(payload oneshot.Payload) {
	items := payload.Items()
	if !payload.IsBundle() && len(items) == 1 {
		out.setValue(items[0].Value)
		return
	}
	out.Secrets = make([]receiveSecretItem, 0, len(items))
	for _, item := range items {
		secret := receiveSecretItem{Name: item.Name}
		if utf8.Valid(item.Value) && bytes.IndexByte(item.Value, 0) < 0 {
			secret.Value = string(item.Value)
		} else {
			secret.ValueBase64, secret.Binary = base64.StdEncoding.EncodeToString(item.Value), true
		}
		out.Secrets = append(out.Secrets, secret)
	}
}

func (out *receiveResult) setValue(value []byte) {
	if utf8.Valid(value) && bytes.IndexByte(value, 0) < 0 {
		out.Value = string(value)
	} else {
		out.ValueBase64 = base64.StdEncoding.EncodeToString(value)
		out.Binary = true
	}
}

// receiveHTTPError preserves protocol details while retaining the legacy error field.
type receiveHTTPError struct {
	status       int
	Message      string   `json:"error"`
	Code         string   `json:"code"`
	AttemptsLeft *int     `json:"attempts_left,omitempty"`
	Conflicts    []string `json:"conflicts,omitempty"`
	Burned       bool     `json:"burned"`
}

func (e *receiveHTTPError) Error() string { return e.Message }

func receiveError(err error) error {
	var re *receiveHTTPError
	if errors.As(err, &re) {
		return err
	}
	out := &receiveHTTPError{status: http.StatusBadGateway, Message: err.Error(), Code: "receive_failed"}
	var ce *oneshot.ClaimError
	var he *httpError
	switch {
	case errors.As(err, &ce):
		out.Code, out.Burned = ce.Code, ce.Burned
		switch ce.Code {
		case "wrong_password":
			out.status = http.StatusUnprocessableEntity
			out.AttemptsLeft = &ce.AttemptsLeft
		case "burned":
			out.status = http.StatusGone
			out.AttemptsLeft = &ce.AttemptsLeft
		case "claimed":
			out.status = http.StatusConflict
		case "gone":
			out.status = http.StatusGone
		case "invalid_request", "invalid_link":
			out.status = http.StatusBadRequest
		case "decrypt_failed":
			out.status = http.StatusUnprocessableEntity
		}
	case errors.Is(err, oneshot.ErrGone):
		out.status, out.Code = http.StatusGone, "gone"
	case errors.Is(err, oneshot.ErrPasswordRequired):
		out.status, out.Code = http.StatusBadRequest, "password_required"
	case errors.Is(err, oneshot.ErrBadLink):
		out.status, out.Code = http.StatusBadRequest, "invalid_link"
	case errors.Is(err, oneshot.ErrWrongKey):
		out.status, out.Code = http.StatusUnprocessableEntity, "decrypt_failed"
	case errors.Is(err, context.Canceled):
		out.status, out.Code, out.Message = http.StatusRequestTimeout, "canceled", "receive canceled"
	case errors.Is(err, context.DeadlineExceeded):
		out.status, out.Code, out.Message = http.StatusGatewayTimeout, "timeout", "the share didn't answer in time"
	case errors.As(err, &he):
		out.status, out.Code, out.Conflicts = he.status, "invalid_request", he.Conflicts
	case errors.Is(err, store.ErrExists):
		out.status, out.Code = http.StatusConflict, "invalid_request"
	case errors.Is(err, store.ErrNotFound):
		out.status, out.Code = http.StatusNotFound, "invalid_request"
	}
	return out
}
