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
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	DefaultTTL         = 15 * time.Minute
	MaxTTL             = 24 * time.Hour
	MaxExpiry          = MaxTTL
	DefaultMaxAttempts = 5
	MaxMaxAttempts     = 20
)

// Options configure one share.
type Options struct {
	Expires     time.Duration // alias for TTL; takes precedence when nonzero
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

	srv       *server
	httpSrv   *http.Server
	endpoint  Endpoint
	stopWake  func()
	socketDir string

	once        sync.Once
	done        chan struct{}
	startupDone chan struct{}
	reason      Reason
	err         error
	mu          sync.Mutex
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
	s.srv.mu.Lock()
	s.srv.terminateLocked(reason, err)
	reason, err = s.srv.reason, s.srv.err
	s.srv.mu.Unlock()
	s.once.Do(func() {
		s.mu.Lock()
		s.reason, s.err = reason, err
		s.mu.Unlock()
		go s.teardown()
	})
}

func (s *Share) teardown() {
	<-s.startupDone
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	if err := s.httpSrv.Shutdown(ctx); err != nil {
		s.httpSrv.Close()
	}
	cancel()
	if s.endpoint != nil {
		s.endpoint.Close()
	}
	if s.socketDir != "" {
		os.RemoveAll(s.socketDir)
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
	if opt.Expires != 0 {
		opt.TTL = opt.Expires
	}
	if opt.TTL == 0 {
		opt.TTL = DefaultTTL
	}
	if opt.TTL < time.Second || opt.TTL > MaxTTL {
		return nil, fmt.Errorf("expiry must be between 1s and %s", MaxTTL)
	}
	if opt.MaxAttempts == 0 {
		opt.MaxAttempts = DefaultMaxAttempts
	}
	if opt.MaxAttempts < 1 || opt.MaxAttempts > MaxMaxAttempts {
		return nil, fmt.Errorf("attempts must be between 1 and %d", MaxMaxAttempts)
	}
	if !ValidID(sealed.ID) || !ValidLinkKey(sealed.Key) {
		return nil, ErrBadLink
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
	var listener net.Listener
	var socketDir, origin string
	var err error
	socketTunnel, useSocket := opt.Tunnel.(SocketTunnel)
	if useSocket {
		// /tmp keeps sun_path well below macOS's 104-byte limit even when
		// TMPDIR points at a long per-user directory. MkdirTemp uses 0700.
		socketDir, err = os.MkdirTemp("/tmp", "ms-")
		if err != nil {
			return nil, err
		}
		origin = filepath.Join(socketDir, "s.sock")
		listener, err = net.Listen("unix", origin)
	} else {
		listener, err = net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			origin = "http://" + listener.Addr().String()
		}
	}
	if err != nil {
		if socketDir != "" {
			os.RemoveAll(socketDir)
		}
		return nil, err
	}
	sh := &Share{socketDir: socketDir, ID: sealed.ID, Password: sealed.Password, done: make(chan struct{}), startupDone: make(chan struct{})}
	srv := &server{
		id: sealed.ID, linkAuthHash: sealed.LinkAuthHash, claimHash: sealed.ClaimHash, password: sealed.Password != "",
		maxAttempts: opt.MaxAttempts, page: opt.Page, trustCF: opt.Tunnel.TrustsForwardedIP(),
		now: opt.Now, emit: emit, closeWith: sh.close,
		blob:  append([]byte(nil), sealed.Blob...),
		hosts: map[string]bool{}, origins: map[string]bool{},
		// Until the link is published the expiry is provisional.
		expiresAt: opt.Now().Add(opt.TTL),
	}
	if useSocket {
		srv.allow("localhost")
	} else {
		srv.allow(listener.Addr().String())
	}
	sh.srv = srv
	sh.httpSrv = &http.Server{Handler: srv, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	go sh.httpSrv.Serve(listener)

	var endpoint Endpoint
	if useSocket {
		endpoint, err = socketTunnel.OpenSocket(ctx, origin, "/"+sealed.ID+"/ping", srv.allow)
	} else {
		endpoint, err = opt.Tunnel.Open(ctx, origin, "/"+sealed.ID+"/ping", srv.allow)
	}
	if err != nil {
		sh.close(ReasonFailed, err)
		close(sh.startupDone)
		<-sh.Done()
		return nil, err
	}
	var stopWake func()
	if ctx.Err() == nil && opt.KeepAwake != nil {
		stopWake = opt.KeepAwake()
	}
	srv.mu.Lock()
	sh.endpoint, sh.stopWake = endpoint, stopWake
	sh.URL = endpoint.URL() + "/" + sealed.ID + "#" + sealed.Fragment()
	sh.ExpiresAt = opt.Now().Add(opt.TTL)
	srv.expiresAt = sh.ExpiresAt
	if ctx.Err() != nil {
		srv.terminateLocked(ReasonRevoked, ctx.Err())
	}
	select {
	case <-endpoint.Done():
		err := endpoint.Err()
		if err == nil {
			err = errors.New("the tunnel stopped during startup")
		}
		srv.terminateLocked(ReasonFailed, err)
	default:
	}
	closed := srv.closed
	if !closed {
		srv.ready = true
		emit(Event{Kind: EventReady, At: opt.Now()})
	}
	srv.mu.Unlock()
	close(sh.startupDone)
	if closed {
		sh.close(ReasonRevoked, ctx.Err())
		<-sh.Done()
		return nil, errors.New("share closed during startup")
	}
	go sh.watch()
	return sh, nil
}

// watch closes the share on expiry, after the claim grace period, or when
// the tunnel stops.
func (s *Share) watch() {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-s.endpoint.Done():
			err := s.endpoint.Err()
			if err == nil {
				err = errors.New("the tunnel stopped")
			}
			s.close(ReasonFailed, err)
			return
		case <-tick.C:
			s.srv.mu.Lock()
			closed := s.srv.expireLocked()
			reason, err := s.srv.reason, s.srv.err
			s.srv.mu.Unlock()
			if closed {
				s.close(reason, err)
				return
			}
		}
	}
}
