package listener

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	wcaldav "github.com/emersion/go-webdav/caldav"
	wcarddav "github.com/emersion/go-webdav/carddav"

	"github.com/pidginhost/ph-panel-agent/internal/dav/backend"
)

// Config bundles the operator-supplied knobs the listener needs.
type Config struct {
	// Addr is the bind address (host:port). Default ":8843".
	Addr string
	// TLSConfig provides the cert + key the listener serves with.
	// Required; the listener refuses to start without it.
	TLSConfig *tls.Config
	// ReadTimeout caps slow-loris attacks against the auth path.
	ReadTimeout time.Duration
	// WriteTimeout caps slow consumers of PROPFIND multistatus bodies.
	WriteTimeout time.Duration
	// IdleTimeout caps Keep-Alive linger.
	IdleTimeout time.Duration
	// ExtraRoutes registers additional HTTP handlers that ride on the
	// same Basic-auth + rate-limit chain as CalDAV/CardDAV. Keys are
	// http.ServeMux patterns. Use this to mount per-tenant subsystems
	// like the draft-blob handler at `/api/drafts/blob/` without
	// having to fork the listener. Each handler receives a context
	// already stamped with the tenant identity via
	// backend.AuthFromContext.
	ExtraRoutes map[string]http.Handler
}

// Defaults fills in zero-valued config fields with safe production
// defaults.
func (c *Config) Defaults() {
	if c.Addr == "" {
		c.Addr = ":8843"
	}
	if c.ReadTimeout == 0 {
		c.ReadTimeout = 30 * time.Second
	}
	if c.WriteTimeout == 0 {
		c.WriteTimeout = 5 * time.Minute
	}
	if c.IdleTimeout == 0 {
		c.IdleTimeout = 90 * time.Second
	}
}

// Server is the agent's tenant-facing DAV listener.
type Server struct {
	cfg        Config
	httpServer *http.Server
	handler    http.Handler
	mu         sync.RWMutex
	listener   net.Listener
	draining   bool
	requests   sync.WaitGroup
}

// NewServer builds the DAV listener wiring backend + auth + http
// server. Call Start to bind and serve; Stop to drain. The handler
// chain is auth -> mux(CalDAV, CardDAV).
func NewServer(cfg Config, b *backend.Backend, verifier IMAPVerifier, identity IdentityResolver, cache *CredentialCache) (*Server, error) {
	cfg.Defaults()
	if cfg.TLSConfig == nil {
		return nil, errors.New("dav/listener: TLS config required")
	}
	if b == nil {
		return nil, errors.New("dav/listener: backend required")
	}
	if verifier == nil || identity == nil {
		return nil, errors.New("dav/listener: verifier + identity resolver required")
	}

	// wcaldav/wcarddav infer the WebDAV "resource type" (root /
	// principal / home-set / collection / object) from the request
	// path's depth below Handler.Prefix. The agent's URL design is
	//   /dav/<kind>/<mailbox>/<collection>/<resource>
	// which places the home-set one segment shallower than the
	// library's standard scheme expects. Setting Prefix to "/dav"
	// (one level above /dav/calendar and /dav/contacts) aligns the
	// depth math so PROPFIND on the home-set and the collection both
	// match the right resource-type branch and clients can discover
	// calendars / addressbooks. The mux still routes /dav/calendar
	// and /dav/contacts to the correct handler; Prefix only governs
	// the library's internal path stripping for depth detection.
	cal := &wcaldav.Handler{Backend: b, Prefix: backend.Prefix}
	ab := &wcarddav.Handler{Backend: b, Prefix: backend.Prefix}

	mux := http.NewServeMux()
	mux.Handle("/.well-known/caldav", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principalPath, err := b.CurrentUserPrincipal(r.Context())
		if err != nil {
			writeUnauthorized(w)
			return
		}
		http.Redirect(w, r, principalPath, http.StatusPermanentRedirect)
	}))
	mux.Handle("/.well-known/carddav", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principalPath, err := b.CurrentUserPrincipal(r.Context())
		if err != nil {
			writeUnauthorized(w)
			return
		}
		http.Redirect(w, r, principalPath, http.StatusPermanentRedirect)
	}))
	mux.Handle(backend.CalendarPrefix+"/", b.LimitRequests(cal))
	mux.Handle(backend.AddressbookPrefix+"/", b.LimitRequests(ab))
	mux.Handle(backend.Prefix+"/principals/", newPrincipalHandler(b))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	for pattern, h := range cfg.ExtraRoutes {
		if pattern == "" || h == nil {
			return nil, fmt.Errorf("dav/listener: extra route requires a non-empty pattern and handler (pattern=%q)", pattern)
		}
		mux.Handle(pattern, h)
	}

	handler := AuthMiddleware(verifier, identity, cache, mux)

	srv := &http.Server{
		Addr:         cfg.Addr,
		TLSConfig:    cfg.TLSConfig,
		Handler:      handler,
		ReadTimeout:  cfg.ReadTimeout,
		WriteTimeout: cfg.WriteTimeout,
		IdleTimeout:  cfg.IdleTimeout,
	}
	s := &Server{cfg: cfg, httpServer: srv, handler: handler}
	srv.Handler = http.HandlerFunc(s.serveHTTP)
	return s, nil
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.draining {
		s.mu.Unlock()
		http.Error(w, "server shutting down", http.StatusServiceUnavailable)
		return
	}
	s.requests.Add(1)
	s.mu.Unlock()
	defer s.requests.Done()
	s.handler.ServeHTTP(w, r)
}

// Start binds the listener and serves until Stop is called or the
// context is cancelled, then joins all handlers before returning. Returns
// a non-nil error on bind/serve/drain failures; http.ErrServerClosed is
// normalised to nil.
func (s *Server) Start(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.httpServer.BaseContext = func(net.Listener) context.Context { return ctx }
	ln, err := tls.Listen("tcp", s.cfg.Addr, s.cfg.TLSConfig)
	if err != nil {
		return fmt.Errorf("dav/listener: bind %s: %w", s.cfg.Addr, err)
	}
	s.setListener(ln)
	defer s.setListener(nil)
	drained := make(chan error, 1)
	go func() {
		<-ctx.Done()
		err := s.Stop(30 * time.Second)
		if err != nil {
			// Close cancels network I/O after the grace period. Handlers may
			// still be releasing state, so join them even after Close returns.
			err = errors.Join(err, s.httpServer.Close())
		}
		s.requests.Wait()
		drained <- err
	}()
	err = s.httpServer.Serve(ln)
	cancel() // also drain on Serve errors or an explicit Stop
	drainErr := <-drained
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return errors.Join(err, drainErr)
}

// Stop drains in-flight requests within timeout.
func (s *Server) Stop(timeout time.Duration) error {
	// Close admission before waiting, including handlers dispatched from
	// an already accepted connection after the listener has closed.
	s.mu.Lock()
	s.draining = true
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return s.httpServer.Shutdown(ctx)
}

// Listener exposes the bound network listener for tests/diagnostics.
func (s *Server) Listener() net.Listener {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listener
}

func (s *Server) setListener(ln net.Listener) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listener = ln
}

// Handler exposes the auth-wrapped http.Handler for in-process tests.
// Production code uses Start; tests can use this with httptest.NewServer.
func (s *Server) Handler() http.Handler { return s.handler }
