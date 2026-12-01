package csmapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

func TestWebUICertPathOverrides(t *testing.T) {
	for _, tc := range []struct {
		name, main, fragment, want string
		symlink                    bool
	}{
		{name: "symlinked fragment", fragment: "webui:\n  tls_cert: /operator.crt\n  tls_key: /operator.key\n", want: "/operator.crt", symlink: true},
		{name: "empty certificate resets to generated", main: "webui:\n  tls_cert: /old.crt\n  tls_key: /old.key\n", fragment: "webui:\n  tls_cert: ''\n  tls_key: ''\n", want: defaultStatePath + "/webui.crt"},
		{name: "null certificate resets to generated", main: "webui:\n  tls_cert: /old.crt\n  tls_key: /old.key\n", fragment: "webui:\n  tls_cert: null\n  tls_key: null\n", want: defaultStatePath + "/webui.crt"},
		{name: "null document restores defaults", main: "state_path: /old\nwebui:\n  tls_cert: /old.crt\n", fragment: "null\n", want: defaultStatePath + "/webui.crt"},
		{name: "null webui resets to generated", main: "webui:\n  tls_cert: /old.crt\n  tls_key: /old.key\n", fragment: "webui: null\n", want: defaultStatePath + "/webui.crt"},
		{name: "empty state path restores default", main: "state_path: /old\n", fragment: "state_path: ''\n", want: defaultStatePath + "/webui.crt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			main := filepath.Join(dir, "csm.yaml")
			conf := filepath.Join(dir, "conf.d")
			require.NoError(t, os.MkdirAll(conf, 0700))
			require.NoError(t, os.WriteFile(main, []byte(tc.main), 0600))
			fragment := filepath.Join(conf, "20-operator.yaml")
			if tc.symlink {
				target := filepath.Join(dir, "operator.yaml")
				require.NoError(t, os.WriteFile(target, []byte(tc.fragment), 0600))
				require.NoError(t, os.Symlink(target, fragment))
			} else {
				require.NoError(t, os.WriteFile(fragment, []byte(tc.fragment), 0600))
			}
			got, err := webUICertPath([]string{main}, conf)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestUnbanCSMIPCountsExpiredCoveringSubnets(t *testing.T) {
	expired := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	csm := &fakeCSM{subnets: []map[string]any{
		{"cidr": "198.51.100.0/24", "expires_at": expired},
		{"cidr": "198.51.0.0/16"},
		{"cidr": "203.0.113.0/24"},
	}}
	h := newHarness(t, csm)
	_, err := h.svc.UnbanCSMIP(context.Background(), &agentv1.UnbanCSMIPRequest{Ip: "198.51.100.7"})
	require.NoError(t, err)
	assert.Equal(t, []string{"198.51.100.7", "198.51.100.7"}, csm.unbanBodies)
	require.Len(t, csm.subnets, 1)
	assert.Equal(t, "203.0.113.0/24", csm.subnets[0]["cidr"])
}

func TestCSMCertificateVariants(t *testing.T) {
	for _, tc := range []struct {
		name      string
		configure func(*x509.Certificate)
		ok        bool
	}{
		{name: "wildcard operator certificate", configure: func(c *x509.Certificate) { c.IPAddresses = nil; c.DNSNames = []string{"*.example.com"} }, ok: true},
		{name: "IPv6 operator certificate", configure: func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.IPv6loopback}; c.DNSNames = nil }, ok: true},
		{name: "expired", configure: func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }},
		{name: "not yet valid", configure: func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Minute) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, &fakeCSM{})
			pair, certPEM := csmLikeCertWith(t, tc.configure)
			h.server.TLS.Certificates = []tls.Certificate{pair}
			require.NoError(t, os.WriteFile(h.certPath, certPEM, 0600))
			var received atomic.Int32
			handler := h.server.Config.Handler
			h.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received.Add(1); handler.ServeHTTP(w, r) })
			_, err := h.svc.ListCSMBlocks(context.Background(), &agentv1.ListCSMBlocksRequest{})
			if tc.ok {
				require.NoError(t, err)
				assert.Positive(t, received.Load())
			} else {
				assert.Equal(t, codes.Unavailable, status.Code(err))
				assert.Zero(t, received.Load(), "TLS must reject the peer before sending the token")
			}
		})
	}
}

func TestCSMRefusesRedirects(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run(map[bool]string{false: "http downgrade", true: "another TLS endpoint"}[secure], func(t *testing.T) {
			var received atomic.Int32
			handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { received.Add(1) })
			var target *httptest.Server
			if secure {
				target = httptest.NewTLSServer(handler)
			} else {
				target = httptest.NewServer(handler)
			}
			defer target.Close()
			h := newHarness(t, &fakeCSM{})
			h.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, "Bearer "+fixtureToken, r.Header.Get("Authorization"))
				http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
			})
			_, err := h.svc.ListCSMBlocks(context.Background(), &agentv1.ListCSMBlocksRequest{})
			assert.Equal(t, codes.Unavailable, status.Code(err))
			assert.Zero(t, received.Load(), "redirect targets must never receive the admin token")
		})
	}
}

func TestCSMIgnoresProxyEnvironment(t *testing.T) {
	var received atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { received.Add(1) }))
	defer proxy.Close()
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(name, proxy.URL)
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	h := newHarness(t, &fakeCSM{})
	_, err := h.svc.ListCSMBlocks(context.Background(), &agentv1.ListCSMBlocksRequest{})
	require.NoError(t, err)
	assert.Zero(t, received.Load())
}

func TestCSMRejectsOversizedCredentials(t *testing.T) {
	for _, tc := range []struct {
		name string
		cert bool
		size int
	}{
		{name: "token", size: maxTokenBytes + 1},
		{name: "certificate", cert: true, size: maxCertBytes + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, &fakeCSM{})
			path := h.svc.opts.TokenPath
			if tc.cert {
				path = h.certPath
			}
			require.NoError(t, os.WriteFile(path, []byte(strings.Repeat("x", tc.size)), 0600))
			_, err := h.svc.ListCSMBlocks(context.Background(), &agentv1.ListCSMBlocksRequest{})
			assert.Equal(t, codes.Unavailable, status.Code(err))
		})
	}
}

func TestWebUICertPathHidesMalformedConfigValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "csm.yaml")
	require.NoError(t, os.WriteFile(path, []byte("webui: secret\n"), 0600))
	_, err := webUICertPath([]string{path}, filepath.Join(t.TempDir(), "absent"))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "secret")
}

func TestUnbanCSMIPStopsWhenCSMReportsNoProgress(t *testing.T) {
	h := newHarness(t, &fakeCSM{subnets: []map[string]any{
		{"cidr": "198.51.100.0/24"}, {"cidr": "198.51.0.0/16"},
	}})
	var calls atomic.Int32
	handler := h.server.Config.Handler
	h.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/firewall/unban" {
			calls.Add(1)
			writeTestJSON(w, map[string]any{"ok": true, "subnet_removed": "198.51.100.0/24"})
			return
		}
		handler.ServeHTTP(w, r)
	})
	_, err := h.svc.UnbanCSMIP(context.Background(), &agentv1.UnbanCSMIPRequest{Ip: "198.51.100.7"})
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Equal(t, int32(2), calls.Load(), "a misleading CSM response cannot extend the loop")
}

func TestUnbanCSMIPDoesNotReportUnremovedExpiredBlocks(t *testing.T) {
	csm := &fakeCSM{keepSubnets: true, subnets: []map[string]any{
		{"cidr": "198.51.100.0/24", "expires_at": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)},
	}}
	h := newHarness(t, csm)
	resp, err := h.svc.UnbanCSMIP(context.Background(), &agentv1.UnbanCSMIPRequest{Ip: "198.51.100.7"})
	require.NoError(t, err)
	assert.Empty(t, resp.GetRemoved(), "an expired row left in CSM was not removed")
	assert.Len(t, csm.subnets, 1)
}

func TestReadBoundedRejectsSpecialFiles(t *testing.T) {
	for _, kind := range []string{"directory", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "input")
			if kind == "directory" {
				require.NoError(t, os.Mkdir(path, 0700))
			} else {
				require.NoError(t, unix.Mkfifo(path, 0600))
			}
			done := make(chan error, 1)
			go func() {
				_, err := readBounded(path, 1024)
				done <- err
			}()
			select {
			case err := <-done:
				require.Error(t, err)
			case <-time.After(time.Second):
				// Release a blocked open/read so the regression cannot leak a goroutine.
				writer, err := os.OpenFile(path, os.O_RDWR|unix.O_NONBLOCK, 0)
				require.NoError(t, err)
				_, err = writer.Write([]byte(strings.Repeat("x", 1025)))
				require.NoError(t, err)
				require.NoError(t, writer.Close())
				_ = <-done
				t.Fatal("a special file blocked credential loading beyond the RPC deadline")
			}
		})
	}
}
