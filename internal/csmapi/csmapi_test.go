package csmapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

const fixtureToken = "fixture-admin-token-not-a-secret"

// fakeCSM stands in for CSM's web API. Its unban mirrors CSM 4.3.0: it
// lifts the exact address and the first covering subnet per call.
type fakeCSM struct {
	mu              sync.Mutex
	ips             []map[string]any
	subnets         []map[string]any
	firewallEnabled bool
	firewallManaged bool
	keepSubnets     bool
	unbanBodies     []string
	statusCode      int
	hugeBody        bool
}

func (f *fakeCSM) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/status", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		writeTestJSON(w, map[string]any{
			"hostname": "node1",
			"automation": map[string]any{
				"firewall_enabled": f.firewallEnabled,
				"firewall_managed": f.firewallManaged,
			},
		})
	})
	mux.HandleFunc("GET /api/v1/blocked-ips", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.hugeBody {
			_, _ = w.Write([]byte(`{"items":[],"pad":"` + strings.Repeat("x", maxResponseBytes) + `"}`))
			return
		}
		writeTestJSON(w, map[string]any{"items": f.ips, "total": len(f.ips)})
	})
	mux.HandleFunc("GET /api/v1/firewall/subnets", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		writeTestJSON(w, map[string]any{"items": f.subnets, "total": len(f.subnets)})
	})
	mux.HandleFunc("POST /api/v1/firewall/unban", func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		var req struct {
			IP string `json:"ip"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.unbanBodies = append(f.unbanBodies, req.IP)
		addr := netip.MustParseAddr(req.IP)
		kept := f.ips[:0]
		for _, e := range f.ips {
			if netip.MustParseAddr(e["ip"].(string)) != addr {
				kept = append(kept, e)
			}
		}
		f.ips = kept
		resp := map[string]any{"ok": true, "success": true, "ip": req.IP}
		if !f.keepSubnets {
			for i, e := range f.subnets {
				if netip.MustParsePrefix(e["cidr"].(string)).Contains(addr) {
					resp["subnet_removed"] = e["cidr"]
					f.subnets = append(f.subnets[:i:i], f.subnets[i+1:]...)
					break
				}
			}
		}
		writeTestJSON(w, resp)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+fixtureToken {
			w.WriteHeader(http.StatusUnauthorized)
			writeTestJSON(w, map[string]string{"error": "Unauthorized"})
			return
		}
		f.mu.Lock()
		code := f.statusCode
		f.mu.Unlock()
		if code != 0 {
			w.WriteHeader(code)
			writeTestJSON(w, map[string]string{"error": "Firewall state unavailable"})
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func writeTestJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// csmLikeCert mirrors CSM's EnsureTLSCert: a self-signed ECDSA leaf (not a
// CA) naming localhost, the host name, 127.0.0.1 and ::1.
func csmLikeCert(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	return csmLikeCertWith(t, nil)
}

func csmLikeCertWith(t *testing.T, configure func(*x509.Certificate)) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{Organization: []string{"CSM Security Monitor"}, CommonName: "node1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "node1"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	if configure != nil {
		configure(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

type harness struct {
	csm      *fakeCSM
	server   *httptest.Server
	svc      *Service
	certPath string
}

func newHarness(t *testing.T, csm *fakeCSM) *harness {
	t.Helper()
	pair, certPEM := csmLikeCert(t)
	ts := httptest.NewUnstartedServer(csm.handler(t))
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	ts.StartTLS()
	t.Cleanup(ts.Close)

	dir := t.TempDir()
	certPath := filepath.Join(dir, "webui.crt")
	require.NoError(t, os.WriteFile(certPath, certPEM, 0600))
	tokenPath := filepath.Join(dir, "webui-admin-token")
	require.NoError(t, os.WriteFile(tokenPath, []byte(fixtureToken+"\n"), 0600))

	u, err := url.Parse(ts.URL)
	require.NoError(t, err)
	port, err := strconv.Atoi(u.Port())
	require.NoError(t, err)

	svc := NewService(Options{
		Enabled:   true,
		Port:      port,
		TokenPath: tokenPath,
		CertPath:  func() (string, error) { return certPath, nil },
	})
	return &harness{csm: csm, server: ts, svc: svc, certPath: certPath}
}

func TestListCSMBlocksMergesAddressesAndSubnets(t *testing.T) {
	blockedAt := "2026-10-01T10:00:00Z"
	expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	csm := &fakeCSM{
		firewallEnabled: true,
		firewallManaged: true,
		ips: []map[string]any{
			{"ip": "203.0.113.9", "reason": "wp_login_bruteforce", "source": "auto_response", "blocked_at": blockedAt, "expires_at": expires},
			{"ip": "2001:db8::7", "reason": "manual", "source": "webui", "blocked_at": blockedAt},
		},
		subnets: []map[string]any{
			{"cidr": "198.51.100.0/24", "reason": "netblock", "source": "auto_response", "blocked_at": blockedAt},
			{"cidr": "192.0.2.0/24", "reason": "old", "source": "webui", "blocked_at": blockedAt, "expires_at": "2026-01-01T00:00:00Z"},
		},
	}
	h := newHarness(t, csm)

	resp, err := h.svc.ListCSMBlocks(context.Background(), &agentv1.ListCSMBlocksRequest{})
	require.NoError(t, err)
	assert.True(t, resp.GetFirewallEnabled())
	require.Len(t, resp.GetBlocks(), 3, "an expired subnet block is not active")

	first := resp.GetBlocks()[0]
	assert.Equal(t, "203.0.113.9", first.GetAddress())
	assert.False(t, first.GetSubnet())
	assert.Equal(t, "wp_login_bruteforce", first.GetReason())
	assert.Equal(t, "auto_response", first.GetSource())
	assert.Equal(t, blockedAt, first.GetBlockedAt().AsTime().Format(time.RFC3339))
	assert.Equal(t, expires, first.GetExpiresAt().AsTime().Format(time.RFC3339))

	permanent := resp.GetBlocks()[1]
	assert.Equal(t, "2001:db8::7", permanent.GetAddress())
	assert.Nil(t, permanent.GetExpiresAt(), "a permanent block has no expiry")

	subnet := resp.GetBlocks()[2]
	assert.Equal(t, "198.51.100.0/24", subnet.GetAddress())
	assert.True(t, subnet.GetSubnet())
	assert.Equal(t, "netblock", subnet.GetReason())
}

func TestListCSMBlocksFirewallEnforcement(t *testing.T) {
	for _, tc := range []struct {
		name             string
		enabled, managed bool
		want             bool
	}{
		{name: "enabled and managed", enabled: true, managed: true, want: true},
		{name: "enabled but engine failed", enabled: true},
		{name: "disabled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, &fakeCSM{firewallEnabled: tc.enabled, firewallManaged: tc.managed})
			resp, err := h.svc.ListCSMBlocks(context.Background(), &agentv1.ListCSMBlocksRequest{})
			require.NoError(t, err)
			assert.Equal(t, tc.want, resp.GetFirewallEnabled())
			assert.Empty(t, resp.GetBlocks())
		})
	}
}

func TestCheckCSMBlockReturnsEveryCoveringBlock(t *testing.T) {
	csm := &fakeCSM{
		ips: []map[string]any{
			{"ip": "2001:db8:0:0::5", "reason": "exact"},
			{"ip": "2001:db8::6", "reason": "neighbour"},
		},
		subnets: []map[string]any{
			{"cidr": "2001:db8::/64", "reason": "netblock"},
			{"cidr": "2001:db8::/32", "reason": "operator"},
			{"cidr": "198.51.100.0/24", "reason": "unrelated"},
		},
	}
	h := newHarness(t, csm)

	resp, err := h.svc.CheckCSMBlock(context.Background(), &agentv1.CheckCSMBlockRequest{Ip: "2001:db8::5"})
	require.NoError(t, err)
	var got []string
	for _, b := range resp.GetCovering() {
		got = append(got, b.GetReason())
	}
	assert.Equal(t, []string{"exact", "netblock", "operator"}, got,
		"an address saved in another spelling still matches, and every containing subnet is reported")

	resp, err = h.svc.CheckCSMBlock(context.Background(), &agentv1.CheckCSMBlockRequest{Ip: "203.0.113.1"})
	require.NoError(t, err)
	assert.Empty(t, resp.GetCovering())
}

func TestUnbanCSMIPLiftsAddressAndNestedSubnets(t *testing.T) {
	csm := &fakeCSM{
		ips: []map[string]any{
			{"ip": "198.51.100.7", "reason": "wp_login_bruteforce"},
			{"ip": "198.51.100.8", "reason": "neighbour"},
		},
		subnets: []map[string]any{
			{"cidr": "198.51.100.0/24", "reason": "netblock"},
			{"cidr": "198.51.0.0/16", "reason": "operator"},
			{"cidr": "203.0.113.0/24", "reason": "unrelated"},
		},
	}
	h := newHarness(t, csm)

	resp, err := h.svc.UnbanCSMIP(context.Background(), &agentv1.UnbanCSMIPRequest{Ip: "::ffff:198.51.100.7"})
	require.NoError(t, err)

	var removed []string
	for _, b := range resp.GetRemoved() {
		removed = append(removed, b.GetAddress())
	}
	assert.Equal(t, []string{"198.51.100.7", "198.51.100.0/24", "198.51.0.0/16"}, removed)
	assert.Equal(t, "netblock", resp.GetRemoved()[1].GetReason())
	assert.Equal(t, []string{"198.51.100.7", "198.51.100.7"}, csm.unbanBodies,
		"CSM lifts one covering subnet per call, so the agent repeats the unban once per subnet")
	assert.Len(t, csm.ips, 1)
	assert.Len(t, csm.subnets, 1)
}

func TestUnbanCSMIPWithoutBlocksCallsCSMOnce(t *testing.T) {
	csm := &fakeCSM{}
	h := newHarness(t, csm)

	resp, err := h.svc.UnbanCSMIP(context.Background(), &agentv1.UnbanCSMIPRequest{Ip: "192.0.2.10"})
	require.NoError(t, err)
	assert.Empty(t, resp.GetRemoved())
	assert.Equal(t, []string{"192.0.2.10"}, csm.unbanBodies,
		"CSM's unban also clears auto-block and cPHulk state, so it runs even without a firewall block")
}

func TestUnbanCSMIPReportsBlocksCSMKept(t *testing.T) {
	csm := &fakeCSM{
		keepSubnets: true,
		subnets:     []map[string]any{{"cidr": "198.51.100.0/24", "reason": "netblock"}},
	}
	h := newHarness(t, csm)

	_, err := h.svc.UnbanCSMIP(context.Background(), &agentv1.UnbanCSMIPRequest{Ip: "198.51.100.7"})
	require.Error(t, err)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Contains(t, err.Error(), "198.51.100.0/24")
}

func TestCSMRPCsRejectInvalidAddresses(t *testing.T) {
	h := newHarness(t, &fakeCSM{})
	for _, ip := range []string{"", "not-an-ip", "198.51.100.0/24", "2001:db8::/64", "fe80::1%eth0", " 192.0.2.1", "192.0.2.1:80"} {
		t.Run(ip, func(t *testing.T) {
			_, err := h.svc.CheckCSMBlock(context.Background(), &agentv1.CheckCSMBlockRequest{Ip: ip})
			assert.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)
			_, err = h.svc.UnbanCSMIP(context.Background(), &agentv1.UnbanCSMIPRequest{Ip: ip})
			assert.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)
		})
	}
	assert.Empty(t, h.csm.unbanBodies)
}

func TestCSMRPCsRequireCSM(t *testing.T) {
	svc := NewService(Options{Enabled: false, Port: 9443, TokenPath: "/nonexistent"})
	_, err := svc.ListCSMBlocks(context.Background(), &agentv1.ListCSMBlocksRequest{})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	_, err = svc.CheckCSMBlock(context.Background(), &agentv1.CheckCSMBlockRequest{Ip: "192.0.2.1"})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	_, err = svc.UnbanCSMIP(context.Background(), &agentv1.UnbanCSMIPRequest{Ip: "192.0.2.1"})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
}

func TestCSMUnavailable(t *testing.T) {
	list := func(t *testing.T, svc *Service) error {
		t.Helper()
		_, err := svc.ListCSMBlocks(context.Background(), &agentv1.ListCSMBlocksRequest{})
		return err
	}

	t.Run("daemon down", func(t *testing.T) {
		h := newHarness(t, &fakeCSM{})
		h.server.Close()
		err := list(t, h.svc)
		assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	})

	t.Run("another process holds the port", func(t *testing.T) {
		h := newHarness(t, &fakeCSM{})
		_, otherPEM := csmLikeCert(t)
		require.NoError(t, os.WriteFile(h.certPath, otherPEM, 0600))
		err := list(t, h.svc)
		assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	})

	t.Run("certificate file missing", func(t *testing.T) {
		h := newHarness(t, &fakeCSM{})
		require.NoError(t, os.Remove(h.certPath))
		err := list(t, h.svc)
		assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	})

	t.Run("certificate file holds no certificate", func(t *testing.T) {
		h := newHarness(t, &fakeCSM{})
		require.NoError(t, os.WriteFile(h.certPath, []byte("not pem"), 0600))
		err := list(t, h.svc)
		assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	})

	t.Run("token missing", func(t *testing.T) {
		h := newHarness(t, &fakeCSM{})
		h.svc.opts.TokenPath = filepath.Join(t.TempDir(), "absent")
		err := list(t, h.svc)
		assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	})

	t.Run("token rejected", func(t *testing.T) {
		h := newHarness(t, &fakeCSM{})
		require.NoError(t, os.WriteFile(h.svc.opts.TokenPath, []byte("fixture-wrong-token"), 0600))
		err := list(t, h.svc)
		assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
		assert.NotContains(t, err.Error(), "fixture-wrong-token")
	})

	t.Run("state unreadable", func(t *testing.T) {
		h := newHarness(t, &fakeCSM{statusCode: http.StatusInternalServerError})
		err := list(t, h.svc)
		assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
		assert.Contains(t, err.Error(), "Firewall state unavailable")
	})

	t.Run("response too large", func(t *testing.T) {
		h := newHarness(t, &fakeCSM{hugeBody: true})
		err := list(t, h.svc)
		assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	})
}

// The pin is the exact certificate, not a trust anchor: when the file holds
// a CA certificate, a leaf that CA signed is still refused.
func TestCSMPinRefusesLeafSignedByPinnedCertificate(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fixture CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "impostor"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	require.NoError(t, err)

	h := newHarness(t, &fakeCSM{})
	h.server.TLS.Certificates = []tls.Certificate{{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}}
	require.NoError(t, os.WriteFile(h.certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0600))

	_, err = h.svc.ListCSMBlocks(context.Background(), &agentv1.ListCSMBlocksRequest{})
	assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	assert.Contains(t, err.Error(), "other than the one in its files")
}

func TestCSMRPCHonoursCallerCancellation(t *testing.T) {
	h := newHarness(t, &fakeCSM{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := h.svc.ListCSMBlocks(ctx, &agentv1.ListCSMBlocksRequest{})
	assert.Equal(t, codes.Canceled, status.Code(err), "%v", err)
}

func TestWebUICertPath(t *testing.T) {
	write := func(t *testing.T, path, body string) {
		t.Helper()
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
		require.NoError(t, os.WriteFile(path, []byte(body), 0600))
	}

	for _, tc := range []struct {
		name    string
		files   map[string]string
		want    string
		wantErr string
	}{
		{name: "no config uses CSM's default state path", want: "/var/lib/csm/state/webui.crt"},
		{
			name:  "main config state path",
			files: map[string]string{"etc/csm.yaml": "state_path: /srv/csm/state\nwebui:\n  listen: 0.0.0.0:9443\n"},
			want:  "/srv/csm/state/webui.crt",
		},
		{
			name:  "legacy main config when the preferred one is absent",
			files: map[string]string{"opt/csm.yaml": "state_path: /opt/csm/state\n"},
			want:  "/opt/csm/state/webui.crt",
		},
		{
			name: "preferred main config wins over legacy",
			files: map[string]string{
				"etc/csm.yaml": "state_path: /var/lib/csm/state\n",
				"opt/csm.yaml": "state_path: /opt/csm/state\n",
			},
			want: "/var/lib/csm/state/webui.crt",
		},
		{
			name: "configured certificate, later fragment wins",
			files: map[string]string{
				"etc/csm.yaml":               "webui:\n  tls_cert: /etc/csm/main.crt\n",
				"conf.d/20-operator.yaml":    "webui:\n  tls_cert: /etc/csm/operator.crt\n  tls_key: /etc/csm/operator.key\n",
				"conf.d/10-phpanel.yaml":     "webui:\n  listen: 127.0.0.1:9443\n",
				"conf.d/README":              "webui:\n  tls_cert: /ignored.crt\n",
				"conf.d/30-unrelated.yml":    "alerts:\n  email:\n    enabled: true\n",
				"conf.d/05-state-path.yaml":  "state_path: /ignored/because/tls_cert/is/set\n",
				"conf.d/sub.yaml/inner.yaml": "webui:\n  tls_cert: /ignored-dir.crt\n",
			},
			want: "/etc/csm/operator.crt",
		},
		{
			name:    "relative certificate path",
			files:   map[string]string{"etc/csm.yaml": "webui:\n  tls_cert: webui.crt\n"},
			wantErr: "not absolute",
		},
		{
			name:    "unparseable config",
			files:   map[string]string{"conf.d/10.yaml": "webui: [\n"},
			wantErr: "10.yaml",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, body := range tc.files {
				write(t, filepath.Join(dir, name), body)
			}
			got, err := webUICertPath(
				[]string{filepath.Join(dir, "etc/csm.yaml"), filepath.Join(dir, "opt/csm.yaml")},
				filepath.Join(dir, "conf.d"),
			)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}
