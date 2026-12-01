package oneshot

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	DefaultTTL         = 15 * time.Minute
	MaxTTL             = 24 * time.Hour
	DefaultMaxAttempts = 5
	MaxMaxAttempts     = 20
)

// Options configure one share.
type Options struct {
	TTL         time.Duration // from when the link works; DefaultTTL when zero
	MaxAttempts int           // wrong claims before the share is destroyed
	Tunnel      Tunnel        // Local{} when nil
	Page        fs.FS         // the recipient page (index.html, assets/)
	OnEvent     func(Event)   // called from the share's goroutines; must not block long
	// KeepAwake, if set, is called once the share is live; the returned
	// function is called when it closes (e.g. caffeinate on macOS).
	KeepAwake func() (stop func())
	Now       func() time.Time
}

// Share is a running share.
type Share struct {
	ID        string
	URL       string // full link including the #key
	Password  string
	ExpiresAt time.Time

	srv      *server
	httpSrv  *http.Server
	endpoint Endpoint
	stopWake func()

	once   sync.Once
	done   chan struct{}
	reason Reason
	err    error
	mu     sync.Mutex
}

// Done is closed after the share has fully shut down.
func (s *Share) Done() <-chan struct{} { return s.done }

// Result is why the share closed; valid after Done.
func (s *Share) Result() (Reason, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reason, s.err
}

// Revoke closes the share now.
func (s *Share) Revoke() { s.close(ReasonRevoked, nil) }

func (s *Share) close(reason Reason, err error) {
	s.once.Do(func() {
		s.mu.Lock()
		s.reason, s.err = reason, err
		s.mu.Unlock()
		go s.teardown()
	})
}

func (s *Share) teardown() {
	s.srv.shutdown()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	if err := s.httpSrv.Shutdown(ctx); err != nil {
		s.httpSrv.Close()
	}
	cancel()
	if s.endpoint != nil {
		s.endpoint.Close()
	}
	if s.stopWake != nil {
		s.stopWake()
	}
	reason, err := s.Result()
	s.srv.emit(Event{Kind: EventClosed, At: s.srv.now(), Reason: reason, Err: err})
	close(s.done)
}

// Start serves sealed on a fresh loopback port, opens the tunnel and returns
// once the link works. Cancelling ctx while starting aborts; after Start
// returns, use Revoke. The share closes itself when the secret is delivered,
// when it expires, or after too many wrong passwords.
func Start(ctx context.Context, sealed Sealed, opt Options) (*Share, error) {
	if opt.TTL == 0 {
		opt.TTL = DefaultTTL
	}
	if opt.TTL < 0 || opt.TTL > MaxTTL {
		return nil, fmt.Errorf("expiry must be between 1s and %s", MaxTTL)
	}
	if opt.MaxAttempts <= 0 {
		opt.MaxAttempts = DefaultMaxAttempts
	}
	if opt.Tunnel == nil {
		opt.Tunnel = Local{}
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	emit := func(e Event) {
		if opt.OnEvent != nil {
			opt.OnEvent(e)
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	origin := "http://" + listener.Addr().String()
	sh := &Share{ID: sealed.ID, Password: sealed.Password, done: make(chan struct{})}
	srv := &server{
		id: sealed.ID, claimHash: sealed.ClaimHash, password: sealed.Password != "",
		maxAttempts: opt.MaxAttempts, page: opt.Page, trustCF: opt.Tunnel.TrustsForwardedIP(),
		now: opt.Now, emit: emit, closeWith: sh.close,
		blob:  append([]byte(nil), sealed.Blob...),
		hosts: map[string]bool{}, origins: map[string]bool{},
		// Until the link is published the expiry is provisional.
		expiresAt: opt.Now().Add(opt.TTL),
	}
	srv.allow(listener.Addr().String())
	sh.srv = srv
	sh.httpSrv = &http.Server{Handler: srv, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	go sh.httpSrv.Serve(listener)

	endpoint, err := opt.Tunnel.Open(ctx, origin, "/"+sealed.ID+"/ping", srv.allow)
	if err != nil {
		srv.shutdown()
		sh.httpSrv.Close()
		return nil, err
	}
	sh.endpoint = endpoint
	sh.URL = endpoint.URL() + "/" + sealed.ID + "#" + sealed.Fragment()
	sh.ExpiresAt = opt.Now().Add(opt.TTL)
	srv.mu.Lock()
	srv.expiresAt = sh.ExpiresAt
	srv.mu.Unlock()
	if opt.KeepAwake != nil {
		sh.stopWake = opt.KeepAwake()
	}
	emit(Event{Kind: EventReady, At: opt.Now()})
	go sh.watch(opt.TTL)
	return sh, nil
}

// watch closes the share on expiry, after the claim grace period, or when
// the tunnel stops.
func (s *Share) watch(ttl time.Duration) {
	expire := time.NewTimer(ttl)
	defer expire.Stop()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-expire.C:
			s.close(ReasonExpired, nil)
		case <-s.endpoint.Done():
			err := s.endpoint.Err()
			if err == nil {
				err = errors.New("the tunnel stopped")
			}
			s.close(ReasonFailed, err)
			return
		case <-tick.C:
			if d := s.srv.claimDeadline(); !d.IsZero() && !s.srv.now().Before(d) {
				s.close(ReasonClaimed, nil)
			}
		}
	}
}
