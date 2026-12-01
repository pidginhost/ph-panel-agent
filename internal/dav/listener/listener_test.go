package listener

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/dav/backend"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func TestNewServerRejectsMissingTLS(t *testing.T) {
	_, err := NewServer(Config{}, backend.New(), &stubVerifier{}, &stubResolver{}, newTestCache(t))
	require.Error(t, err)
}

func TestNewServerRejectsMissingBackend(t *testing.T) {
	_, err := NewServer(Config{TLSConfig: &tls.Config{}}, nil, &stubVerifier{}, &stubResolver{}, newTestCache(t))
	require.Error(t, err)
}

func TestServerHandlerRoutesHealthz(t *testing.T) {
	s, err := NewServer(Config{TLSConfig: &tls.Config{}}, backend.New(), &stubVerifier{}, &stubResolver{}, newTestCache(t))
	require.NoError(t, err)
	// /healthz lives behind the auth middleware; an unauthenticated
	// probe should land on 401 with WWW-Authenticate set.
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), "Basic")
}

func TestServerListenerReturnsBoundListener(t *testing.T) {
	s, err := NewServer(Config{TLSConfig: &tls.Config{}}, backend.New(), &stubVerifier{}, resolverFor(), newTestCache(t))
	require.NoError(t, err)
	ln := &stubListener{addr: stubAddr("dav-test")}
	s.setListener(ln)
	assert.Same(t, ln, s.Listener())
	s.setListener(nil)
	assert.Nil(t, s.Listener())
}

func TestServerPendingCertificateRecoversWithoutRestart(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "host.crt"), filepath.Join(dir, "host.key")
	rc := NewPendingReloadingCert(certPath, keyPath)
	s, err := NewServer(Config{
		Addr:      "127.0.0.1:0",
		TLSConfig: &tls.Config{GetCertificate: rc.GetCertificate, MinVersion: tls.VersionTLS13},
	}, backend.New(), &stubVerifier{}, &stubResolver{}, newTestCache(t))
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() { served <- s.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-served:
			require.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Error("DAV listener did not stop")
		}
	})
	require.Eventually(t, func() bool { return s.Listener() != nil }, 5*time.Second, time.Millisecond)

	firstPEM, firstKey := selfSignedPEM(t, "host.example.com")
	nextPEM, nextKey := selfSignedPEM(t, "host.example.com")
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(firstPEM))
	require.True(t, roots.AppendCertsFromPEM(nextPEM))
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: roots, ServerName: "host.example.com", MinVersion: tls.VersionTLS13},
		DisableKeepAlives: true, // Every request must perform a new handshake.
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	url := "https://" + s.Listener().Addr().String() + "/healthz"
	modTime := time.Now()
	write := func(path string, data []byte) {
		t.Helper()
		require.NoError(t, os.WriteFile(path, data, 0o600))
		modTime = modTime.Add(time.Second)
		require.NoError(t, os.Chtimes(path, modTime, modTime))
	}

	for _, tc := range []struct {
		name    string
		prepare func()
		wantPEM []byte
	}{
		{name: "missing files refuse TLS"},
		{name: "certificate alone refuses TLS", prepare: func() { write(certPath, firstPEM) }},
		{name: "malformed key refuses TLS", prepare: func() { write(keyPath, []byte("invalid PEM")) }},
		{name: "complete pair serves TLS", prepare: func() { write(keyPath, firstKey) }, wantPEM: firstPEM},
		{name: "partial renewal keeps cached pair", prepare: func() { write(keyPath, nextKey) }, wantPEM: firstPEM},
		{name: "complete renewal reloads TLS", prepare: func() { write(certPath, nextPEM) }, wantPEM: nextPEM},
		{name: "missing files keep cached pair", prepare: func() { require.NoError(t, os.Remove(certPath)) }, wantPEM: nextPEM},
	} {
		// These phases share one listener and run in order, including after
		// rejected handshakes. No agent or listener restart is involved.
		if tc.prepare != nil {
			tc.prepare()
		}
		resp, err := client.Get(url)
		if tc.wantPEM == nil {
			if resp != nil {
				resp.Body.Close()
			}
			require.Error(t, err, tc.name)
			continue
		}
		require.NoError(t, err, tc.name)
		resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.name)
		require.NotNil(t, resp.TLS, tc.name)
		require.NotEmpty(t, resp.TLS.PeerCertificates, tc.name)
		want, _ := pem.Decode(tc.wantPEM)
		require.NotNil(t, want)
		assert.Equal(t, want.Bytes, resp.TLS.PeerCertificates[0].Raw, tc.name)
	}
}

func TestServerWellKnownRedirectsAuthenticated(t *testing.T) {
	verifier := &stubVerifier{allow: map[string]string{"alice@example.com": "s3cret"}}
	resolver := resolverFor(state.TenantIdentity{TenantID: "t1", Username: "alice@example.com", HomeDir: "/home/alice", UID: 1001, GID: 1001})
	s, err := NewServer(Config{TLSConfig: &tls.Config{}}, backend.New(), verifier, resolver, newTestCache(t))
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/.well-known/caldav", nil)
	req.Header.Set("Authorization", basicHeader("alice@example.com", "s3cret"))
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	assert.Equal(t, http.StatusPermanentRedirect, rec.Code)
	assert.Equal(t, "/dav/principals/alice@example.com/", rec.Header().Get("Location"))
}

type stubListener struct {
	addr net.Addr
}

func (s stubListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (s stubListener) Close() error              { return nil }
func (s stubListener) Addr() net.Addr            { return s.addr }

type stubAddr string

func (a stubAddr) Network() string { return "stub" }
func (a stubAddr) String() string  { return string(a) }

func TestStartJoinsRequestShutdown(t *testing.T) {
	for _, signal := range []bool{false, true} {
		name := "stop"
		if signal {
			name = "context cancellation"
		}
		t.Run(name, func(t *testing.T) {
			st, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
			require.NoError(t, err)
			defer st.Close()
			certServer := httptest.NewTLSServer(http.NotFoundHandler())
			certs := certServer.TLS.Certificates
			roots := x509.NewCertPool()
			roots.AddCert(certServer.Certificate())
			certServer.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			entered := make(chan struct{})
			canceled := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer unblock()
			writeErr := make(chan error, 1)
			s, err := NewServer(Config{
				Addr:      "127.0.0.1:0",
				TLSConfig: &tls.Config{Certificates: certs, MinVersion: tls.VersionTLS13},
				ExtraRoutes: map[string]http.Handler{"/drain": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					close(entered)
					select {
					case <-r.Context().Done():
						close(canceled)
					case <-release:
						return
					}
					<-release
					writeErr <- st.Set("agent", "last_request", []byte("finished"))
					w.WriteHeader(http.StatusNoContent)
				})},
			}, backend.New(), &stubVerifier{allow: map[string]string{"alice@example.com": "test-password"}},
				resolverFor(state.TenantIdentity{TenantID: "t1", Username: "alice@example.com", HomeDir: t.TempDir(), UID: 1001, GID: 1001}), newTestCache(t))
			require.NoError(t, err)
			served := make(chan error, 1)
			go func() { served <- s.Start(ctx) }()
			require.Eventually(t, func() bool { return s.Listener() != nil }, 2*time.Second, time.Millisecond)
			transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+s.Listener().Addr().String()+"/drain", nil)
			require.NoError(t, err)
			req.SetBasicAuth("alice@example.com", "test-password")
			requestDone := make(chan error, 1)
			go func() {
				resp, err := client.Do(req)
				if err == nil {
					defer resp.Body.Close()
					_, err = io.Copy(io.Discard, resp.Body)
				}
				requestDone <- err
			}()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("request did not enter the handler")
			}
			stopDone := make(chan error, 1)
			if signal {
				cancel()
				stopDone <- nil
			} else {
				go func() { stopDone <- s.Stop(2 * time.Second) }()
			}
			select {
			case err := <-served:
				t.Fatalf("Start returned before the request drained: %v", err)
			case <-canceled:
			case <-time.After(2 * time.Second):
				t.Fatal("shutdown did not cancel request context")
			}
			select {
			case err := <-served:
				t.Fatalf("Start returned during request cleanup: %v", err)
			case <-time.After(50 * time.Millisecond):
			}
			unblock()
			require.NoError(t, <-served)
			require.NoError(t, <-stopDone)
			require.NoError(t, <-writeErr)
			require.NoError(t, <-requestDone)
		})
	}
}
