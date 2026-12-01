package oneshot

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

// Share states in a Manager.
const (
	StateStarting = "starting"
	StateLive     = "live"
	StateClosed   = "closed"
)

// Label says what a share holds, for listings and the audit log. It never
// includes the value.
type Label struct {
	Name, Project, Env string
}

// Status is a share as a Manager lists it. URL and Password are set only
// while the share is live.
type Status struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Project    string    `json:"project"`
	Env        string    `json:"env"`
	State      string    `json:"state"`
	URL        string    `json:"url,omitempty"`
	Password   string    `json:"password,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at,omitzero"`
	ClosedAt   time.Time `json:"closed_at,omitzero"`
	Visited    bool      `json:"visited"`
	Claimed    bool      `json:"claimed"`
	WrongTries int       `json:"wrong_tries"`
	Attempts   int       `json:"attempts"` // wrong passwords allowed before the share is destroyed
	Reason     Reason    `json:"reason,omitempty"`
	Error      string    `json:"error,omitempty"`
}

// Manager runs several shares for a long-lived process (the web UI) and
// remembers recently closed ones.
type Manager struct {
	// Options is the base for every share; OnEvent is wrapped.
	Options Options
	// OnEvent is called for every event of every share.
	OnEvent func(Label, Event)
	// Keep is how many closed shares to remember; 20 when zero.
	Keep int

	mu      sync.Mutex
	entries map[string]*entry
	order   []string
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	closed  bool
}

type entry struct {
	label  Label
	status Status
	share  *Share
	cancel context.CancelFunc // aborts a share that is still starting
}

// ErrUnknownShare means the id isn't one of this manager's shares.
var ErrUnknownShare = errors.New("no such share")

func (m *Manager) init() {
	if m.entries == nil {
		m.entries = map[string]*entry{}
		m.ctx, m.cancel = context.WithCancel(context.Background())
	}
}

// Launch starts sealed in the background and returns its id at once. The
// share shows as starting until its link works. Zero ttl or attempts use the
// manager's Options, then the package defaults.
func (m *Manager) Launch(sealed Sealed, label Label, ttl time.Duration, attempts int) (string, error) {
	m.mu.Lock()
	m.init()
	if m.closed {
		m.mu.Unlock()
		return "", errors.New("sharing has stopped")
	}
	opt := m.Options
	if ttl != 0 {
		opt.TTL = ttl
	}
	if attempts != 0 {
		opt.MaxAttempts = attempts
	}
	if opt.MaxAttempts <= 0 {
		opt.MaxAttempts = DefaultMaxAttempts
	}
	now := m.now()
	ctx, cancel := context.WithCancel(m.ctx)
	e := &entry{label: label, cancel: cancel, status: Status{
		ID: sealed.ID, Name: label.Name, Project: label.Project, Env: label.Env,
		State: StateStarting, CreatedAt: now, Password: sealed.Password, Attempts: opt.MaxAttempts,
	}}
	m.entries[sealed.ID] = e
	m.order = append(m.order, sealed.ID)
	m.wg.Add(1)
	m.mu.Unlock()

	opt.OnEvent = func(ev Event) { m.event(sealed.ID, ev) }
	go func() {
		defer m.wg.Done()
		defer cancel()
		sh, err := Start(ctx, sealed, opt)
		m.mu.Lock()
		if err != nil {
			ev := Event{Kind: EventClosed, At: m.now(), Reason: ReasonRevoked}
			if e.status.State != StateClosed { // not revoked while starting
				ev.Reason, ev.Err = ReasonFailed, err
				e.status.State, e.status.Reason, e.status.Error = StateClosed, ReasonFailed, err.Error()
				e.status.ClosedAt, e.status.Password = ev.At, ""
			}
			m.prune()
			m.mu.Unlock()
			if m.OnEvent != nil {
				m.OnEvent(label, ev)
			}
			return
		}
		e.share = sh
		if e.status.State == StateStarting {
			e.status.State, e.status.URL, e.status.ExpiresAt = StateLive, sh.URL, sh.ExpiresAt
		}
		revoked := e.status.State == StateClosed // revoked while starting
		m.mu.Unlock()
		if revoked {
			sh.Revoke()
		}
		<-sh.Done()
	}()
	return sealed.ID, nil
}

func (m *Manager) event(id string, ev Event) {
	m.mu.Lock()
	e, ok := m.entries[id]
	if ok {
		switch ev.Kind {
		case EventVisited:
			e.status.Visited = true
		case EventClaimed:
			e.status.Claimed = true
		case EventWrong:
			e.status.WrongTries++
		case EventClosed:
			e.status.State, e.status.Reason, e.status.ClosedAt = StateClosed, ev.Reason, ev.At
			e.status.URL, e.status.Password = "", ""
			if ev.Err != nil {
				e.status.Error = ev.Err.Error()
			}
			m.prune()
		}
	}
	m.mu.Unlock()
	if ok && m.OnEvent != nil {
		m.OnEvent(e.label, ev)
	}
}

// prune forgets the oldest closed shares beyond Keep. Holds m.mu.
func (m *Manager) prune() {
	keep := m.Keep
	if keep == 0 {
		keep = 20
	}
	closed := 0
	for i := len(m.order) - 1; i >= 0; i-- {
		id := m.order[i]
		if m.entries[id].status.State != StateClosed {
			continue
		}
		closed++
		if closed > keep {
			delete(m.entries, id)
			m.order = slices.Delete(m.order, i, i+1)
		}
	}
}

// List returns shares, newest first.
func (m *Manager) List() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Status, 0, len(m.order))
	for i := len(m.order) - 1; i >= 0; i-- {
		out = append(out, m.entries[m.order[i]].status)
	}
	return out
}

// Active counts shares that are starting or live.
func (m *Manager) Active() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, e := range m.entries {
		if e.status.State != StateClosed {
			n++
		}
	}
	return n
}

// Revoke closes one share.
func (m *Manager) Revoke(id string) error {
	m.mu.Lock()
	e, ok := m.entries[id]
	if !ok {
		m.mu.Unlock()
		return ErrUnknownShare
	}
	sh := e.share
	starting := e.status.State == StateStarting
	if starting {
		// Start sees this and revokes as soon as it returns.
		e.status.State, e.status.Reason, e.status.ClosedAt = StateClosed, ReasonRevoked, m.now()
		e.status.Password = ""
		e.cancel()
	}
	m.mu.Unlock()
	if sh != nil {
		sh.Revoke()
	}
	return nil
}

// Close revokes every share and waits for them to shut down.
func (m *Manager) Close() {
	m.mu.Lock()
	m.init()
	m.closed = true
	ids := slices.Clone(m.order)
	m.mu.Unlock()
	for _, id := range ids {
		m.Revoke(id)
	}
	m.cancel()
	m.wg.Wait()
}

func (m *Manager) now() time.Time {
	if m.Options.Now != nil {
		return m.Options.Now()
	}
	return time.Now()
}
