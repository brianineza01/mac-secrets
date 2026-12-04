package web

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/brianineza/mac-secrets/internal/crypto"
	"github.com/brianineza/mac-secrets/internal/store"
	"github.com/brianineza/mac-secrets/internal/transfer"
	"github.com/brianineza/mac-secrets/internal/vault"
)

type selection struct {
	Project string `json:"project"`
	Env     string `json:"env"`
}

// target never falls back to a saved or launch context: the page always names
// the environment it shows, so a request can't land somewhere else.
func (s *Server) target(sel selection) (store.Env, error) {
	if sel.Project == "" || sel.Env == "" {
		return store.Env{}, bad("project and env are required")
	}
	return s.vault.Store.GetEnv(sel.Project, sel.Env)
}

// launchSelection is where the page opens when mac-secrets ui got -p/-e (or
// their environment variables). Names that no longer exist are dropped.
func (s *Server) launchSelection() (selection, string) {
	sel := selection{Project: s.config.Project}
	if sel.Project == "" {
		return selection{}, ""
	}
	if _, err := s.vault.Store.GetProject(sel.Project); err != nil {
		return selection{}, err.Error()
	}
	if s.config.Env == "" {
		return sel, ""
	}
	if _, err := s.vault.Store.GetEnv(sel.Project, s.config.Env); err != nil {
		return sel, err.Error()
	}
	sel.Env = s.config.Env
	return sel, ""
}
func querySelection(r *http.Request) selection {
	return selection{r.URL.Query().Get("project"), r.URL.Query().Get("env")}
}

type projectInfo struct {
	Name         string    `json:"name"`
	CreatedAt    time.Time `json:"created_at"`
	Environments []envInfo `json:"environments"`
	SecretCount  int       `json:"secret_count"`
}
type envInfo struct {
	Project          string     `json:"project"`
	Name             string     `json:"name"`
	CreatedAt        time.Time  `json:"created_at"`
	SecretCount      int        `json:"secret_count"`
	UnlockTTLSeconds int        `json:"unlock_ttl_seconds"`
	UnlockedUntil    *time.Time `json:"unlocked_until"`
}

func newEnvInfo(e store.Env, until *time.Time) envInfo {
	return envInfo{Project: e.Project, Name: e.Name, CreatedAt: e.CreatedAt, SecretCount: e.SecretCount, UnlockTTLSeconds: e.UnlockTTLSeconds, UnlockedUntil: until}
}

func (s *Server) envMetadata(e store.Env, err error) (envInfo, error) {
	if err != nil {
		return envInfo{}, err
	}
	until, err := s.vault.UnlockedUntil(e)
	return newEnvInfo(e, until), err
}

// envInfos describes many environments with one lookup of their unlock state
// (one key derivation, a couple of queries) instead of one per environment.
func (s *Server) envInfos(envs []store.Env) ([]envInfo, error) {
	states, err := s.vault.UnlockStatuses(envs)
	if err != nil {
		return nil, err
	}
	out := make([]envInfo, 0, len(envs))
	for _, e := range envs {
		st := states[e.ID]
		out = append(out, newEnvInfo(st.Env, st.Until))
	}
	return out, nil
}

type secretInfo struct {
	Name      string     `json:"name"`
	Hint      string     `json:"hint"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	RemovedAt *time.Time `json:"removed_at"`
}
type valueRequest struct {
	selection
	Name     string `json:"name"`
	Value    string `json:"value"`
	Generate bool   `json:"generate"`
	Length   int    `json:"length"`
	Charset  string `json:"charset"`
	NoHint   bool   `json:"no_hint"`
}

func generated(charset string, length int) (string, error) {
	if charset == "" {
		charset = "alnum"
	}
	if length == 0 {
		length = 32
	}
	return crypto.Random(charset, length)
}

// api is always called while holding vaultMu; no endpoint may access the
// vault, Auth fake, Keychain or clipboard outside that critical section.
func (s *Server) api(w http.ResponseWriter, r *http.Request) (any, error) {
	v := s.vault
	switch r.Method + " " + r.URL.Path {
	case "GET /api/session":
		return map[string]any{"csrf_token": s.csrf, "clear_after": s.config.ClearAfter.String(), "share_tunnel": s.config.ShareTunnel}, nil
	case "GET /api/status":
		id, err := v.KeyID()
		if err != nil {
			return nil, err
		}
		st, err := v.Auth.Status()
		if err != nil {
			return nil, err
		}
		count, err := v.Store.CountSecrets()
		if err != nil {
			return nil, err
		}
		launch, detail := s.launchSelection()
		return map[string]any{"db_path": s.config.DBPath, "selection": launch, "selection_error": detail, "master_key_present": id != "", "auth": st, "secret_count": count}, nil
	case "POST /api/init":
		var req struct{}
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		_, created, err := v.Init()
		return map[string]bool{"created": created}, err
	case "GET /api/projects":
		ps, err := v.Store.ListProjects()
		if err != nil {
			return nil, err
		}
		byProject, err := v.Store.ListAllEnvsByProject()
		if err != nil {
			return nil, err
		}
		var all []store.Env
		for _, p := range ps {
			all = append(all, byProject[p.ID]...)
		}
		infos, err := s.envInfos(all)
		if err != nil {
			return nil, err
		}
		out := make([]projectInfo, 0, len(ps))
		for _, p := range ps {
			n := len(byProject[p.ID])
			item := projectInfo{Name: p.Name, CreatedAt: p.CreatedAt, Environments: infos[:n:n]}
			infos = infos[n:]
			for _, e := range item.Environments {
				item.SecretCount += e.SecretCount
			}
			out = append(out, item)
		}
		return out, nil
	case "POST /api/projects":
		var req struct {
			Name         string   `json:"name"`
			Environments []string `json:"environments"`
		}
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		if len(req.Environments) == 0 {
			return nil, bad("a project needs at least one environment")
		}
		p, err := v.Store.CreateProject(req.Name, req.Environments)
		return map[string]string{"name": p.Name}, err
	case "DELETE /api/projects":
		var req struct {
			Name  string `json:"name"`
			Force bool   `json:"force"`
		}
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		es, err := v.Store.ListEnvs(req.Name)
		if err != nil {
			return nil, err
		}
		count := 0
		for _, e := range es {
			count += e.SecretCount
		}
		if count > 0 && !req.Force {
			return nil, &httpError{status: 409, message: "project still holds secrets; enable force to remove them too"}
		}
		return map[string]bool{"ok": true}, v.RemoveProject(req.Name)
	case "GET /api/environments":
		es, err := v.Store.ListEnvs(r.URL.Query().Get("project"))
		if err != nil {
			return nil, err
		}
		return s.envInfos(es)
	case "POST /api/environments":
		var req struct {
			Project string `json:"project"`
			Name    string `json:"name"`
		}
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		e, err := v.Store.CreateEnv(req.Project, req.Name)
		return s.envMetadata(e, err)
	case "POST /api/environments/policy":
		var req struct {
			selection
			Unlock string `json:"unlock"`
		}
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		e, err := s.target(req.selection)
		if err != nil {
			return nil, err
		}
		e, err = v.SetUnlockPolicy(e, req.Unlock)
		return s.envMetadata(e, err)
	case "POST /api/environments/unlock":
		var req struct {
			selection
			For *string `json:"for"`
		}
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		e, err := s.target(req.selection)
		if err != nil {
			return nil, err
		}
		duration := ""
		if req.For != nil {
			duration = *req.For
			if duration == "" {
				return nil, bad("for requires a duration")
			}
		}
		until, err := v.Unlock(e, duration)
		return map[string]any{"unlocked_until": until}, err
	case "POST /api/environments/lock":
		var req struct {
			selection
			All bool `json:"all"`
		}
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		var selected *store.Env
		if req.All {
			if req.Project != "" || req.Env != "" {
				return nil, bad("all cannot be combined with project or env")
			}
		} else {
			e, err := s.target(req.selection)
			if err != nil {
				return nil, err
			}
			selected = &e
		}
		locked, err := v.Lock(selected)
		return map[string]any{"locked": locked}, err
	case "DELETE /api/environments":
		var req struct {
			selection
			Force bool `json:"force"`
		}
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		e, err := s.target(req.selection)
		if err != nil {
			return nil, err
		}
		if e.SecretCount > 0 && !req.Force {
			return nil, &httpError{status: 409, message: "environment still holds secrets; enable force to remove them too"}
		}
		return map[string]bool{"ok": true}, v.RemoveEnv(e.Project, e.Name)
	case "GET /api/secrets":
		e, err := s.target(querySelection(r))
		if err != nil {
			return nil, err
		}
		secrets, err := v.List(e, r.URL.Query().Get("removed") == "true")
		if err != nil {
			return nil, err
		}
		out := []secretInfo{}
		for _, sec := range secrets {
			out = append(out, secretInfo{sec.Name, sec.Hint, sec.CreatedAt, sec.UpdatedAt, sec.DeletedAt})
		}
		return out, nil
	case "POST /api/secrets", "PUT /api/secrets", "POST /api/secrets/set":
		var req valueRequest
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		e, err := s.target(req.selection)
		if err != nil {
			return nil, err
		}
		if req.Generate {
			req.Value, err = generated(req.Charset, req.Length)
			if err != nil {
				return nil, err
			}
		}
		opt := vault.Options{NoHint: req.NoHint || req.Generate} // generated values never get a hint
		created := r.Method == "POST"
		switch {
		case r.URL.Path == "/api/secrets/set":
			created, err = v.Set(e, req.Name, []byte(req.Value), opt)
		case r.Method == "PUT":
			err = v.Update(e, req.Name, []byte(req.Value), opt)
		default:
			err = v.Add(e, req.Name, []byte(req.Value), opt)
		}
		return map[string]bool{"created": created}, err
	case "POST /api/secrets/rename":
		var req struct {
			selection
			Name    string `json:"name"`
			NewName string `json:"new_name"`
		}
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		e, err := s.target(req.selection)
		if err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, v.Rename(e, req.Name, req.NewName)
	case "POST /api/secrets/remove":
		var req struct {
			selection
			Names []string `json:"names"`
		}
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		e, err := s.target(req.selection)
		if err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, v.Remove(e, req.Names...)
	case "POST /api/reveal":
		var req struct {
			selection
			Names []string `json:"names"`
		}
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		e, err := s.target(req.selection)
		if err != nil {
			return nil, err
		}
		vals, err := v.Reveal(e, req.Names, "ui-show")
		if err != nil {
			return nil, err
		}
		out := map[string]string{}
		for k, val := range vals {
			out[k] = string(val)
		}
		return out, nil
	case "POST /api/copy":
		var req struct {
			selection
			Name       string  `json:"name"`
			ClearAfter *string `json:"clear_after"`
		}
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		if !store.ValidName(req.Name) {
			return nil, bad("invalid secret name")
		}
		delay, err := s.copyDelay(req.ClearAfter)
		if err != nil {
			return nil, err
		}
		if err := s.canCopy(delay); err != nil {
			return nil, err
		}
		e, err := s.target(req.selection)
		if err != nil {
			return nil, err
		}
		vals, err := v.Reveal(e, []string{req.Name}, "ui-copy")
		if err != nil {
			return nil, err
		}
		return map[string]string{"clear_after": delay.String()}, s.copy(vals[req.Name], delay)
	case "POST /api/export":
		var req exportRequest
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		if !transfer.ValidFormat(req.Format) {
			return nil, bad("unknown export format")
		}
		delay, err := s.copyDelay(req.ClearAfter)
		if err != nil {
			return nil, err
		}
		if req.Clipboard {
			if err := s.canCopy(delay); err != nil {
				return nil, err
			}
		}
		e, err := s.target(req.selection)
		if err != nil {
			return nil, err
		}
		vals, err := v.Reveal(e, req.Names, "ui-export")
		if err != nil {
			return nil, err
		}
		text, warnings, err := formatExport(vals, req)
		if err != nil {
			return nil, err
		}
		if req.Clipboard {
			return map[string]any{"warnings": warnings, "clear_after": delay.String()}, s.copy([]byte(text), delay)
		}
		return map[string]any{"text": text, "warnings": warnings}, nil
	case "POST /api/import":
		var req importRequest
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		entries, warnings, format, err := s.parseImport(req)
		if err != nil {
			return nil, err
		}
		e, err := s.target(req.selection)
		if err != nil {
			return nil, err
		}
		result, err := v.Import(e, entries, vault.ImportOptions{Overwrite: req.Overwrite, SkipExisting: req.SkipExisting, SkipKeys: req.SkipKeys, NoHint: req.NoHint, DryRun: req.DryRun})
		return map[string]any{"added": nonnull(result.Added), "updated": nonnull(result.Updated), "skipped": nonnull(result.Skipped), "warnings": warnings, "dry_run": req.DryRun, "format": format}, err
	case "GET /api/history":
		q := r.URL.Query()
		limit := 50
		if raw := q.Get("limit"); raw != "" {
			var err error
			limit, err = strconv.Atoi(raw)
			if err != nil || limit < 0 {
				return nil, bad("limit must be a non-negative integer")
			}
		}
		sel := querySelection(r)
		if q.Get("all") == "true" {
			if sel.Env != "" && sel.Project == "" {
				return nil, bad("env needs a project")
			}
		} else if _, err := s.target(sel); err != nil {
			return nil, err
		}
		actions := []string{}
		for _, a := range strings.Split(q.Get("action"), ",") {
			if a != "" {
				if !strings.Contains(a, ".") {
					if a == "unlock" || a == "lock" || a == "policy" {
						a = "env." + a
					} else {
						a = "secret." + a
					}
				}
				actions = append(actions, a)
			}
		}
		events, err := v.Store.ListEvents(store.EventFilter{Project: sel.Project, Env: sel.Env, Secret: q.Get("secret"), Actions: actions, Limit: limit})
		if err != nil {
			return nil, err
		}
		out := []map[string]any{}
		for _, e := range events {
			out = append(out, map[string]any{"at": e.At, "action": e.Action, "project": e.Project, "env": e.Env, "secret": e.Secret, "detail": e.Detail})
		}
		return out, nil
	case "POST /api/generate":
		var req struct {
			Length  int    `json:"length"`
			Charset string `json:"charset"`
		}
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		value, err := generated(req.Charset, req.Length)
		return map[string]string{"value": value}, err
	case "GET /api/shares", "POST /api/shares", "DELETE /api/shares":
		return s.shares(r)
	}
	// A sensitive route cannot accidentally fall through to a GET handler.
	return nil, &httpError{status: http.StatusMethodNotAllowed, message: "unknown endpoint or method"}
}
func nonnull(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
func (s *Server) copyDelay(raw *string) (time.Duration, error) {
	delay := s.config.ClearAfter
	if raw != nil {
		var err error
		delay, err = time.ParseDuration(*raw)
		if err != nil {
			return 0, bad("invalid clear_after duration")
		}
	}
	if delay < 0 {
		return 0, bad("clear_after must not be negative")
	}
	return delay, nil
}
func (s *Server) canCopy(delay time.Duration) error {
	if s.config.Clipboard == nil {
		return errors.New("clipboard is unavailable")
	}
	if delay > 0 && s.config.LaunchClipboardClear == nil {
		return errors.New("clipboard clear helper is unavailable")
	}
	return nil
}
func (s *Server) copy(value []byte, delay time.Duration) error {
	count, err := s.config.Clipboard(value)
	if err != nil {
		return fmt.Errorf("copy to clipboard: %w", err)
	}
	if delay > 0 {
		if err := s.config.LaunchClipboardClear(count, delay); err != nil {
			// Never leave the value on the clipboard with nothing to clear it.
			if s.config.ClearClipboard != nil {
				if _, cerr := s.config.ClearClipboard(count); cerr != nil {
					return fmt.Errorf("schedule clipboard clearing: %w; clear clipboard: %v", err, cerr)
				}
			}
			return fmt.Errorf("schedule clipboard clearing: %w", err)
		}
	}
	return nil
}
