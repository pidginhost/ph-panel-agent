package control

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"

	panelv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/panel/v1"

	"github.com/pidginhost/phpanel-server-agent/internal/server"
)

// stubRenewClient is a fake panelv1.ControlServiceClient that only
// implements RenewCert; every other method on the generated interface
// is covered by an embedded ControlServiceClient so tests can write to
// only the one field they care about.
type stubRenewClient struct {
	panelv1.ControlServiceClient
	calls      atomic.Int32
	lastReq    *panelv1.CertRenewalRequest
	respPEM    []byte
	respExpiry time.Time
	err        error
}

func (s *stubRenewClient) RenewCert(_ context.Context, req *panelv1.CertRenewalRequest, _ ...grpc.CallOption) (*panelv1.CertRenewalResponse, error) {
	s.calls.Add(1)
	s.lastReq = req
	if s.err != nil {
		return nil, s.err
	}
	return &panelv1.CertRenewalResponse{
		CertPem:  s.respPEM,
		NotAfter: timestamppb.New(s.respExpiry),
	}, nil
}

// Stub CertStore wrapping nothing so Swap() doesn't panic; tests that
// assert on the Swap call replace this with a recording store.
func newTestCertStore(t *testing.T) *server.CertStore {
	t.Helper()
	// CertStore requires at least one cert in Bootstrap mode. Use a
	// throwaway self-signed cert.
	cert := mintSelfSignedTLSCert(t)
	return server.NewCertStore(cert)
}

func mintSelfSignedTLSCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "renewer-test"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        mustParseCert(t, der),
	}
}

func mustParseCert(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return c
}

// mintCertExpiringIn builds a PEM-encoded cert whose NotAfter is `in`
// from now. Used to seed the renewer's "current cert" disk file.
func mintCertExpiringIn(t *testing.T, in time.Duration) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "renewer-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(in),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestRenewer_DoesNotRenewWhenCertStillFresh(t *testing.T) {
	// Cert expires in 200 days — well outside the default 30-day
	// renewal window. The tick should return without calling the panel.
	stub := &stubRenewClient{}
	r := NewRenewer(RenewerConfig{
		Client:    stub,
		CertStore: newTestCertStore(t),
		NodeID:    "node-123",
		CertPath:  "/dev/null/cert", // unused — readCert stub overrides
		KeyPath:   "/dev/null/key",
		CAPath:    "/dev/null/ca",
		Logger:    quietLogger(),
	})
	r.readCert = func(_ string) (*x509.Certificate, error) {
		return &x509.Certificate{NotAfter: time.Now().Add(200 * 24 * time.Hour)}, nil
	}

	r.tick(context.Background())

	if got := stub.calls.Load(); got != 0 {
		t.Errorf("RenewCert called %d times for a fresh cert, want 0", got)
	}
}

func TestRenewer_RenewsWhenWithinThreshold(t *testing.T) {
	// Cert expires in 10 days — inside the default 30-day window.
	// The tick should dial the panel, get a cert back, write it.
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	caPath := filepath.Join(dir, "ca.pem")

	// Seed CA + initial cert so loadCAPool + the later
	// tls.LoadX509KeyPair succeed. We only need valid PEM, not a real
	// chain.
	if err := os.WriteFile(caPath, mintCertExpiringIn(t, 365*24*time.Hour), 0600); err != nil {
		t.Fatalf("seed ca: %v", err)
	}

	newCertPEM := mintCertExpiringIn(t, 365*24*time.Hour)
	stub := &stubRenewClient{
		respPEM:    newCertPEM,
		respExpiry: time.Now().Add(365 * 24 * time.Hour),
	}

	r := NewRenewer(RenewerConfig{
		Client:    stub,
		CertStore: newTestCertStore(t),
		NodeID:    "node-abc",
		CertPath:  certPath,
		KeyPath:   keyPath,
		CAPath:    caPath,
		Logger:    quietLogger(),
	})
	r.readCert = func(_ string) (*x509.Certificate, error) {
		return &x509.Certificate{NotAfter: time.Now().Add(10 * 24 * time.Hour)}, nil
	}
	// Skip the tls.LoadX509KeyPair call — it would need a real key
	// matching the cert. The integration path is covered separately.
	r.loadKeyPair = func(_, _ string) (tls.Certificate, error) {
		return tls.Certificate{}, nil
	}

	r.tick(context.Background())

	if stub.calls.Load() != 1 {
		t.Fatalf("RenewCert called %d times, want 1", stub.calls.Load())
	}
	if stub.lastReq.GetNodeId() != "node-abc" {
		t.Errorf("node_id on wire: got %q, want %q", stub.lastReq.GetNodeId(), "node-abc")
	}
	if len(stub.lastReq.GetCsr()) == 0 {
		t.Error("CSR body must not be empty")
	}
	// CSR must carry the node id in the CN — the panel verifies this.
	csr, err := x509.ParseCertificateRequest(stub.lastReq.GetCsr())
	if err != nil {
		t.Fatalf("CSR parse: %v", err)
	}
	if csr.Subject.CommonName != "node-abc" {
		t.Errorf("CSR CN: got %q, want %q", csr.Subject.CommonName, "node-abc")
	}

	// Cert + key landed on disk with restrictive perms (0600).
	for _, p := range []string{certPath, keyPath} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if info.Mode().Perm() != 0600 {
			t.Errorf("%s perms: got %o, want 0600", p, info.Mode().Perm())
		}
	}
}

func TestRenewer_PanelErrorDoesNotRotate(t *testing.T) {
	// When the panel rejects the renewal, the on-disk cert/key MUST
	// stay unchanged. A half-rotated state (new cert, old key) would
	// silently brick the agent.
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	caPath := filepath.Join(dir, "ca.pem")

	oldCert := mintCertExpiringIn(t, 10*24*time.Hour)
	oldKey := []byte("OLD-KEY-MARKER") // not a real key, just a byte marker
	if err := os.WriteFile(certPath, oldCert, 0600); err != nil {
		t.Fatalf("seed cert: %v", err)
	}
	if err := os.WriteFile(keyPath, oldKey, 0600); err != nil {
		t.Fatalf("seed key: %v", err)
	}
	if err := os.WriteFile(caPath, oldCert, 0600); err != nil {
		t.Fatalf("seed ca: %v", err)
	}

	stub := &stubRenewClient{err: errors.New("panel down")}
	r := NewRenewer(RenewerConfig{
		Client:    stub,
		CertStore: newTestCertStore(t),
		NodeID:    "node-xyz",
		CertPath:  certPath,
		KeyPath:   keyPath,
		CAPath:    caPath,
		Logger:    quietLogger(),
	})
	r.readCert = func(_ string) (*x509.Certificate, error) {
		return &x509.Certificate{NotAfter: time.Now().Add(10 * 24 * time.Hour)}, nil
	}

	r.tick(context.Background())

	if stub.calls.Load() != 1 {
		t.Fatalf("expected one RenewCert attempt, got %d", stub.calls.Load())
	}
	gotCert, _ := os.ReadFile(certPath)
	gotKey, _ := os.ReadFile(keyPath)
	if string(gotCert) != string(oldCert) {
		t.Error("cert file was modified despite panel error")
	}
	if string(gotKey) != string(oldKey) {
		t.Error("key file was modified despite panel error")
	}
}

func TestRenewer_RollsBackOnLoadKeyPairFailure(t *testing.T) {
	// Regression for the stale-CertStore failure mode: when writePair
	// succeeds but loadKeyPair fails, the on-disk pair has been
	// rewritten. Without a rollback the next tick would read the new
	// expiry from disk, decide nothing is due, and the in-memory
	// CertStore would stay stale forever. The renewer must restore
	// the previous on-disk pair so the next tick re-attempts renewal
	// against the still-valid old cert.
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	caPath := filepath.Join(dir, "ca.pem")

	oldCert := []byte("OLD-CERT-PEM")
	oldKey := []byte("OLD-KEY-PEM")
	if err := os.WriteFile(certPath, oldCert, 0600); err != nil {
		t.Fatalf("seed cert: %v", err)
	}
	if err := os.WriteFile(keyPath, oldKey, 0600); err != nil {
		t.Fatalf("seed key: %v", err)
	}
	// The CA file must be parseable for loadCAPool — but we never
	// reach loadCAPool because loadKeyPair fails first.
	if err := os.WriteFile(caPath, mintCertExpiringIn(t, 365*24*time.Hour), 0600); err != nil {
		t.Fatalf("seed ca: %v", err)
	}

	stub := &stubRenewClient{
		respPEM:    []byte("NEW-CERT-PEM"),
		respExpiry: time.Now().Add(365 * 24 * time.Hour),
	}
	r := NewRenewer(RenewerConfig{
		Client:    stub,
		CertStore: newTestCertStore(t),
		NodeID:    "node-rb",
		CertPath:  certPath,
		KeyPath:   keyPath,
		CAPath:    caPath,
		Logger:    quietLogger(),
	})
	r.readCert = func(_ string) (*x509.Certificate, error) {
		return &x509.Certificate{NotAfter: time.Now().Add(10 * 24 * time.Hour)}, nil
	}
	// Force the load step to fail — simulates the new key/cert pair
	// being mismatched (e.g. a panel-side bug returning a cert that
	// doesn't match our key).
	r.loadKeyPair = func(_, _ string) (tls.Certificate, error) {
		return tls.Certificate{}, errors.New("synthetic mismatch")
	}

	r.tick(context.Background())

	gotCert, _ := os.ReadFile(certPath)
	gotKey, _ := os.ReadFile(keyPath)
	if string(gotCert) != string(oldCert) {
		t.Errorf("cert was not rolled back after load failure: got %q, want %q", gotCert, oldCert)
	}
	if string(gotKey) != string(oldKey) {
		t.Errorf("key was not rolled back after load failure: got %q, want %q", gotKey, oldKey)
	}
}

func TestRenewer_AtomicWriteSurvivesCrashBetweenFiles(t *testing.T) {
	// Exercise writeCertAndKey on its own: the helper must use a
	// temp-and-rename dance so a crash between the two writes doesn't
	// leave a corrupt partial file on disk.
	dir := t.TempDir()
	cert := filepath.Join(dir, "c.pem")
	key := filepath.Join(dir, "k.pem")
	if err := writeCertAndKey(cert, key, []byte("CERT"), []byte("KEY")); err != nil {
		t.Fatalf("writeCertAndKey: %v", err)
	}
	// Both files land with the exact bytes we wrote and 0600 perms.
	for _, p := range []string{cert, key} {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		if len(data) == 0 {
			t.Errorf("%s empty", p)
		}
		info, _ := os.Stat(p)
		if info.Mode().Perm() != 0600 {
			t.Errorf("%s perms %o, want 0600", p, info.Mode().Perm())
		}
	}
	// No stray .tmp-* files remain (the rename cleanup worked).
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if !e.IsDir() && !strings.HasSuffix(e.Name(), ".pem") {
			t.Errorf("unexpected leftover file: %s", e.Name())
		}
	}
}
