package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/dbcluster/etcd"
	"github.com/pidginhost/phpanel-server-agent/internal/dbcluster/haproxy"
	"github.com/pidginhost/phpanel-server-agent/internal/dbcluster/keepalived"
	"github.com/pidginhost/phpanel-server-agent/internal/dbcluster/patroni"
)

type fakeBootstrapper struct {
	gotSpec etcd.Spec
	status  etcd.Status
	err     error
	calls   int
}

func (f *fakeBootstrapper) Bootstrap(_ context.Context, spec etcd.Spec) (etcd.Status, error) {
	f.calls++
	f.gotSpec = spec
	return f.status, f.err
}

type fakePatroni struct {
	gotSpec patroni.Spec
	status  patroni.Status
	err     error
	calls   int
}

func (f *fakePatroni) Bootstrap(_ context.Context, spec patroni.Spec) (patroni.Status, error) {
	f.calls++
	f.gotSpec = spec
	return f.status, f.err
}

func patroniSpecProto(t *testing.T) *agentv1.PatroniBootstrapSpec {
	t.Helper()
	return &agentv1.PatroniBootstrapSpec{
		Scope:            "11111111-1111-1111-1111-111111111111",
		MemberName:       "m1",
		AdvertiseHost:    "10.0.0.1",
		EtcdEndpoints:    []string{"https://10.0.0.1:2379"},
		PatroniVersion:   "3.3.2",
		PostgresVersion:  "16",
		BootstrapPrimary: true,
		SyncMode:         "on",
		Secrets: &agentv1.PatroniSecrets{
			SuperuserPassword:   "s",
			ReplicationUsername: "r",
			ReplicationPassword: "rp",
			RestUsername:        "u",
			RestPassword:        "up",
		},
		EtcdTls: patroniEtcdTLS(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour)),
	}
}

func patroniEtcdTLS(t *testing.T, notBefore, notAfter time.Time) *agentv1.PatroniEtcdTLS {
	t.Helper()
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test ca"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caPub, caKey)
	require.NoError(t, err)

	clientPub, clientKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	clientTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "root"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, caTemplate, clientPub, caKey)
	require.NoError(t, err)
	clientKeyDER, err := x509.MarshalPKCS8PrivateKey(clientKey)
	require.NoError(t, err)

	return &agentv1.PatroniEtcdTLS{
		CaCert:     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		ClientCert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER}),
		ClientKey:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: clientKeyDER}),
	}
}

func validBootstrapRequest() *agentv1.BootstrapClusterRequest {
	return &agentv1.BootstrapClusterRequest{
		ClusterId: "11111111-1111-1111-1111-111111111111",
		Etcd: &agentv1.EtcdBootstrapSpec{
			MemberName:    "m1",
			AdvertiseHost: "10.0.0.1",
			PeerPort:      2380,
			ClientPort:    2379,
			InitialCluster: []*agentv1.EtcdPeer{
				{Name: "m1", PeerUrl: "https://10.0.0.1:2380"},
				{Name: "m2", PeerUrl: "https://10.0.0.2:2380"},
			},
			ClusterToken: "tok",
			Version:      "3.5.16",
			Tls: &agentv1.EtcdTLS{
				CaCert:     []byte("ca"),
				ServerCert: []byte("sc"),
				ServerKey:  []byte("sk"),
				ClientCert: []byte("cc"),
				ClientKey:  []byte("ck"),
			},
		},
	}
}

func TestBootstrapCluster_Success(t *testing.T) {
	fake := &fakeBootstrapper{status: etcd.Status{Phase: etcd.PhaseDone, Healthy: true}}
	svc := NewClusterBootstrapService(fake, nil, nil)

	resp, err := svc.BootstrapCluster(context.Background(), validBootstrapRequest())
	require.NoError(t, err)
	assert.Equal(t, "done", resp.GetPhase())
	assert.True(t, resp.GetEtcdHealthy())
	assert.Equal(t, "m1", resp.GetMemberName())

	// Proto translated faithfully into the etcd spec.
	assert.Equal(t, "10.0.0.1", fake.gotSpec.AdvertiseHost)
	assert.Equal(t, "tok", fake.gotSpec.ClusterToken)
	require.Len(t, fake.gotSpec.InitialCluster, 2)
	assert.Equal(t, "m2", fake.gotSpec.InitialCluster[1].Name)
	assert.Equal(t, []byte("ca"), fake.gotSpec.TLS.CACert)
}

func TestBootstrapCluster_Rejections(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*agentv1.BootstrapClusterRequest)
	}{
		{"nil request", nil},
		{"no cluster id", func(r *agentv1.BootstrapClusterRequest) { r.ClusterId = "" }},
		{"no etcd block", func(r *agentv1.BootstrapClusterRequest) { r.Etcd = nil }},
		{"no member name", func(r *agentv1.BootstrapClusterRequest) { r.Etcd.MemberName = "" }},
		{"no ca cert", func(r *agentv1.BootstrapClusterRequest) { r.Etcd.Tls.CaCert = nil }},
		{"nil tls", func(r *agentv1.BootstrapClusterRequest) { r.Etcd.Tls = nil }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewClusterBootstrapService(&fakeBootstrapper{}, nil, nil)
			var req *agentv1.BootstrapClusterRequest
			if tc.mutate != nil {
				req = validBootstrapRequest()
				tc.mutate(req)
			}
			_, err := svc.BootstrapCluster(context.Background(), req)
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
		})
	}
}

func TestBootstrapCluster_ProvisionerError(t *testing.T) {
	fake := &fakeBootstrapper{err: errors.New("apt-get failed")}
	svc := NewClusterBootstrapService(fake, nil, nil)
	_, err := svc.BootstrapCluster(context.Background(), validBootstrapRequest())
	require.Error(t, err)
	assert.Equal(t, codes.Internal, status.Code(err))
}

func TestBootstrapCluster_InvalidProvisionerSpecError(t *testing.T) {
	fake := &fakeBootstrapper{err: etcd.ErrInvalidSpec}
	svc := NewClusterBootstrapService(fake, nil, nil)

	_, err := svc.BootstrapCluster(context.Background(), validBootstrapRequest())
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestBootstrapCluster_PatroniSuccess(t *testing.T) {
	etcdFake := &fakeBootstrapper{status: etcd.Status{Phase: etcd.PhaseDone, Healthy: true}}
	patFake := &fakePatroni{status: patroni.Status{Phase: patroni.PhaseDone, Running: true, Role: "leader"}}
	svc := NewClusterBootstrapService(etcdFake, patFake, nil)

	req := validBootstrapRequest()
	req.Patroni = patroniSpecProto(t)
	resp, err := svc.BootstrapCluster(context.Background(), req)
	require.NoError(t, err)
	assert.True(t, resp.GetEtcdHealthy())
	assert.True(t, resp.GetPatroniRunning())
	assert.Equal(t, "leader", resp.GetPatroniRole())

	// Proto translated faithfully into the patroni spec.
	assert.True(t, patFake.gotSpec.BootstrapPrimary)
	assert.Equal(t, "16", patFake.gotSpec.PostgresVersion)
	assert.Equal(t, "s", patFake.gotSpec.Secrets.SuperuserPassword)
	assert.NotEmpty(t, patFake.gotSpec.EtcdTLS.CACert)
	require.Len(t, patFake.gotSpec.EtcdEndpoints, 1)
}

// F3: a replica spec (BootstrapPrimary=false) is accepted and the flag is
// relayed verbatim so the provisioner omits initdb and joins via basebackup.
func TestBootstrapCluster_PatroniReplica(t *testing.T) {
	etcdFake := &fakeBootstrapper{status: etcd.Status{Phase: etcd.PhaseDone, Healthy: true}}
	patFake := &fakePatroni{status: patroni.Status{Phase: patroni.PhaseDone, Running: true, Role: "replica"}}
	svc := NewClusterBootstrapService(etcdFake, patFake, nil)

	req := validBootstrapRequest()
	req.Patroni = patroniSpecProto(t)
	req.Patroni.BootstrapPrimary = false
	resp, err := svc.BootstrapCluster(context.Background(), req)
	require.NoError(t, err)
	assert.True(t, resp.GetPatroniRunning())
	assert.Equal(t, "replica", resp.GetPatroniRole())
	assert.False(t, patFake.gotSpec.BootstrapPrimary, "replica flag relayed to provisioner")
}

func TestBootstrapCluster_PatroniPhaseTakesPrecedence(t *testing.T) {
	etcdFake := &fakeBootstrapper{status: etcd.Status{Phase: etcd.PhaseDone, Healthy: true}}
	patFake := &fakePatroni{status: patroni.Status{Phase: patroni.PhaseRunning, Running: true, Role: "replica"}}
	svc := NewClusterBootstrapService(etcdFake, patFake, nil)

	req := validBootstrapRequest()
	req.Patroni = patroniSpecProto(t)
	resp, err := svc.BootstrapCluster(context.Background(), req)
	require.NoError(t, err)
	assert.Equal(t, string(patroni.PhaseRunning), resp.GetPhase())
	assert.True(t, resp.GetEtcdHealthy())
	assert.True(t, resp.GetPatroniRunning())
}

func TestBootstrapCluster_PatroniOnly(t *testing.T) {
	patFake := &fakePatroni{status: patroni.Status{Phase: patroni.PhaseRunning, Running: true, Role: "replica"}}
	svc := NewClusterBootstrapService(nil, patFake, nil)

	req := &agentv1.BootstrapClusterRequest{ClusterId: "11111111-1111-1111-1111-111111111111", Patroni: patroniSpecProto(t)}
	resp, err := svc.BootstrapCluster(context.Background(), req)
	require.NoError(t, err)
	assert.True(t, resp.GetPatroniRunning())
	assert.Equal(t, "m1", resp.GetMemberName())
}

func TestBootstrapCluster_RejectsInvalidPatroniBeforeSideEffects(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*agentv1.PatroniBootstrapSpec)
	}{
		{"no patroni member name", func(p *agentv1.PatroniBootstrapSpec) { p.MemberName = "" }},
		{"mismatched scope", func(p *agentv1.PatroniBootstrapSpec) { p.Scope = "22222222-2222-2222-2222-222222222222" }},
		{"mismatched member name", func(p *agentv1.PatroniBootstrapSpec) { p.MemberName = "m2" }},
		{"nil secrets", func(p *agentv1.PatroniBootstrapSpec) { p.Secrets = nil }},
		{"incomplete secrets", func(p *agentv1.PatroniBootstrapSpec) { p.Secrets.RestPassword = "" }},
		{"malformed replication user", func(p *agentv1.PatroniBootstrapSpec) {
			p.Secrets.ReplicationUsername = "replicator 0.0.0.0/0 trust"
		}},
		{"oversized rest password", func(p *agentv1.PatroniBootstrapSpec) {
			p.Secrets.RestPassword = strings.Repeat("x", 4097)
		}},
		{"nil etcd tls", func(p *agentv1.PatroniBootstrapSpec) { p.EtcdTls = nil }},
		{"incomplete etcd tls", func(p *agentv1.PatroniBootstrapSpec) { p.EtcdTls.ClientKey = nil }},
		{"malformed etcd tls", func(p *agentv1.PatroniBootstrapSpec) { p.EtcdTls.CaCert = []byte("not pem") }},
		{"oversized etcd tls", func(p *agentv1.PatroniBootstrapSpec) {
			p.EtcdTls.ClientKey = bytes.Repeat([]byte("x"), 64*1024+1)
		}},
		{"expired etcd tls", func(p *agentv1.PatroniBootstrapSpec) {
			p.EtcdTls = patroniEtcdTLS(t, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
		}},
		{"malformed etcd endpoint", func(p *agentv1.PatroniBootstrapSpec) {
			p.EtcdEndpoints[0] = "http://10.0.0.1:2379"
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			etcdFake := &fakeBootstrapper{status: etcd.Status{Phase: etcd.PhaseDone, Healthy: true}}
			patFake := &fakePatroni{status: patroni.Status{Phase: patroni.PhaseDone, Running: true, Role: "leader"}}
			svc := NewClusterBootstrapService(etcdFake, patFake, nil)

			req := validBootstrapRequest()
			req.Patroni = patroniSpecProto(t)
			tc.mutate(req.Patroni)

			_, err := svc.BootstrapCluster(context.Background(), req)
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.Zero(t, etcdFake.calls)
			assert.Zero(t, patFake.calls)
		})
	}
}

func TestBootstrapCluster_PatroniError(t *testing.T) {
	patFake := &fakePatroni{err: errors.New("patroni start failed")}
	svc := NewClusterBootstrapService(&fakeBootstrapper{status: etcd.Status{Phase: etcd.PhaseDone}}, patFake, nil)
	req := validBootstrapRequest()
	req.Patroni = patroniSpecProto(t)
	_, err := svc.BootstrapCluster(context.Background(), req)
	require.Error(t, err)
	assert.Equal(t, codes.Internal, status.Code(err))
}

func TestBootstrapCluster_PatroniInvalidSpec(t *testing.T) {
	patFake := &fakePatroni{err: patroni.ErrInvalidSpec}
	svc := NewClusterBootstrapService(&fakeBootstrapper{status: etcd.Status{Phase: etcd.PhaseDone}}, patFake, nil)
	req := validBootstrapRequest()
	req.Patroni = patroniSpecProto(t)
	_, err := svc.BootstrapCluster(context.Background(), req)
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestBootstrapCluster_PatroniUnconfigured(t *testing.T) {
	etcdFake := &fakeBootstrapper{status: etcd.Status{Phase: etcd.PhaseDone}}
	svc := NewClusterBootstrapService(etcdFake, nil, nil)
	req := validBootstrapRequest()
	req.Patroni = patroniSpecProto(t)
	_, err := svc.BootstrapCluster(context.Background(), req)
	require.Error(t, err)
	assert.Equal(t, codes.Unimplemented, status.Code(err))
	assert.Zero(t, etcdFake.calls)
}

type fakeHAProxy struct {
	gotSpec haproxy.Spec
	status  haproxy.Status
	err     error
	calls   int
}

func (f *fakeHAProxy) Bootstrap(_ context.Context, spec haproxy.Spec) (haproxy.Status, error) {
	f.calls++
	f.gotSpec = spec
	return f.status, f.err
}

type fakeKeepalived struct {
	gotSpec keepalived.Spec
	status  keepalived.Status
	err     error
	calls   int
}

func (f *fakeKeepalived) Bootstrap(_ context.Context, spec keepalived.Spec) (keepalived.Status, error) {
	f.calls++
	f.gotSpec = spec
	return f.status, f.err
}

func haproxySpecProto() *agentv1.HAProxyBootstrapSpec {
	return &agentv1.HAProxyBootstrapSpec{
		Version:   "2.8.5-1",
		WritePort: 5000,
		ReadPort:  5001,
		Backends: []*agentv1.HAProxyBackend{
			{Name: "m1", Host: "10.0.0.1", PostgresPort: 5432, PatroniRestPort: 8008},
			{Name: "m2", Host: "10.0.0.2", PostgresPort: 5432, PatroniRestPort: 8008},
		},
	}
}

func keepalivedSpecProto() *agentv1.KeepalivedBootstrapSpec {
	return &agentv1.KeepalivedBootstrapSpec{
		Version:         "2.2.8-1",
		Vip:             "10.0.0.100",
		Interface:       "ens18",
		VirtualRouterId: 51,
		Priority:        200,
		AuthPass:        "s3cr3tpw",
		CheckPort:       5000,
	}
}

// F4: HAProxy + keepalived specs are converged on the member and their state
// surfaced in the response.
func TestBootstrapCluster_HAProxyAndKeepalived(t *testing.T) {
	etcdFake := &fakeBootstrapper{status: etcd.Status{Phase: etcd.PhaseDone, Healthy: true}}
	hFake := &fakeHAProxy{status: haproxy.Status{Phase: haproxy.PhaseDone, Running: true}}
	kFake := &fakeKeepalived{status: keepalived.Status{Phase: keepalived.PhaseDone, Running: true, VIPActive: true}}
	svc := NewClusterBootstrapService(etcdFake, nil, nil,
		WithHAProxyBootstrapper(hFake), WithKeepalivedBootstrapper(kFake))

	req := validBootstrapRequest()
	req.Haproxy = haproxySpecProto()
	req.Keepalived = keepalivedSpecProto()
	resp, err := svc.BootstrapCluster(context.Background(), req)
	require.NoError(t, err)
	assert.True(t, resp.GetHaproxyRunning())
	assert.True(t, resp.GetVipActive())

	// Proto translated faithfully into the provisioner specs.
	require.Len(t, hFake.gotSpec.Backends, 2)
	assert.Equal(t, "10.0.0.1", hFake.gotSpec.Backends[0].Host)
	assert.Equal(t, 8008, hFake.gotSpec.Backends[0].RestPort)
	assert.Equal(t, "10.0.0.100", kFake.gotSpec.VIP)
	assert.Equal(t, 51, kFake.gotSpec.VirtualRouterID)
	assert.Equal(t, "s3cr3tpw", kFake.gotSpec.AuthPass)
}

func TestBootstrapCluster_CombinedF4PreservesIncompletePhase(t *testing.T) {
	etcdFake := &fakeBootstrapper{status: etcd.Status{Phase: etcd.PhaseDone, Healthy: true}}
	hFake := &fakeHAProxy{status: haproxy.Status{Phase: haproxy.PhaseConfigured, Running: false}}
	kFake := &fakeKeepalived{status: keepalived.Status{Phase: keepalived.PhaseDone, Running: true, VIPActive: false}}
	svc := NewClusterBootstrapService(etcdFake, nil, nil,
		WithHAProxyBootstrapper(hFake), WithKeepalivedBootstrapper(kFake))

	req := validBootstrapRequest()
	req.Haproxy = haproxySpecProto()
	req.Keepalived = keepalivedSpecProto()
	resp, err := svc.BootstrapCluster(context.Background(), req)
	require.NoError(t, err)
	assert.Equal(t, string(haproxy.PhaseConfigured), resp.GetPhase())
	assert.False(t, resp.GetHaproxyRunning())
	assert.False(t, resp.GetVipActive())
}

func TestBootstrapCluster_F4OnlySurfacesPhase(t *testing.T) {
	tests := []struct {
		name      string
		req       *agentv1.BootstrapClusterRequest
		haproxy   *fakeHAProxy
		keepalive *fakeKeepalived
		wantPhase string
	}{
		{
			name: "haproxy only",
			req: &agentv1.BootstrapClusterRequest{
				ClusterId: "11111111-1111-1111-1111-111111111111",
				Haproxy:   haproxySpecProto(),
			},
			haproxy:   &fakeHAProxy{status: haproxy.Status{Phase: haproxy.PhaseDone, Running: true}},
			wantPhase: string(haproxy.PhaseDone),
		},
		{
			name: "keepalived only backup",
			req: &agentv1.BootstrapClusterRequest{
				ClusterId:  "11111111-1111-1111-1111-111111111111",
				Keepalived: keepalivedSpecProto(),
			},
			keepalive: &fakeKeepalived{status: keepalived.Status{Phase: keepalived.PhaseDone, Running: true, VIPActive: false}},
			wantPhase: string(keepalived.PhaseDone),
		},
		{
			name: "keepalived only configured",
			req: &agentv1.BootstrapClusterRequest{
				ClusterId:  "11111111-1111-1111-1111-111111111111",
				Keepalived: keepalivedSpecProto(),
			},
			keepalive: &fakeKeepalived{status: keepalived.Status{Phase: keepalived.PhaseConfigured, Running: false}},
			wantPhase: string(keepalived.PhaseConfigured),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewClusterBootstrapService(nil, nil, nil,
				WithHAProxyBootstrapper(tc.haproxy), WithKeepalivedBootstrapper(tc.keepalive))

			resp, err := svc.BootstrapCluster(context.Background(), tc.req)
			require.NoError(t, err)
			assert.Equal(t, tc.wantPhase, resp.GetPhase())
		})
	}
}

func TestBootstrapCluster_HAProxyUnconfigured(t *testing.T) {
	etcdFake := &fakeBootstrapper{status: etcd.Status{Phase: etcd.PhaseDone}}
	svc := NewClusterBootstrapService(etcdFake, nil, nil)
	req := validBootstrapRequest()
	req.Haproxy = haproxySpecProto()
	_, err := svc.BootstrapCluster(context.Background(), req)
	require.Error(t, err)
	assert.Equal(t, codes.Unimplemented, status.Code(err))
	assert.Zero(t, etcdFake.calls)
}

func TestBootstrapCluster_KeepalivedUnconfigured(t *testing.T) {
	etcdFake := &fakeBootstrapper{status: etcd.Status{Phase: etcd.PhaseDone}}
	svc := NewClusterBootstrapService(etcdFake, nil, nil)
	req := validBootstrapRequest()
	req.Keepalived = keepalivedSpecProto()
	_, err := svc.BootstrapCluster(context.Background(), req)
	require.Error(t, err)
	assert.Equal(t, codes.Unimplemented, status.Code(err))
	assert.Zero(t, etcdFake.calls)
}

func TestBootstrapCluster_RejectsInvalidF4Specs(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*agentv1.BootstrapClusterRequest)
	}{
		{"haproxy no backends", func(r *agentv1.BootstrapClusterRequest) {
			r.Haproxy = haproxySpecProto()
			r.Haproxy.Backends = nil
		}},
		{"haproxy host injection", func(r *agentv1.BootstrapClusterRequest) {
			r.Haproxy = haproxySpecProto()
			r.Haproxy.Backends[0].Host = "10.0.0.1\nbind *:6000"
		}},
		{"keepalived bad vip", func(r *agentv1.BootstrapClusterRequest) {
			r.Keepalived = keepalivedSpecProto()
			r.Keepalived.Vip = "not-an-ip"
		}},
		{"keepalived auth injection", func(r *agentv1.BootstrapClusterRequest) {
			r.Keepalived = keepalivedSpecProto()
			r.Keepalived.AuthPass = "a}b"
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			etcdFake := &fakeBootstrapper{status: etcd.Status{Phase: etcd.PhaseDone, Healthy: true}}
			hFake := &fakeHAProxy{status: haproxy.Status{Phase: haproxy.PhaseDone, Running: true}}
			kFake := &fakeKeepalived{status: keepalived.Status{Phase: keepalived.PhaseDone, Running: true}}
			svc := NewClusterBootstrapService(etcdFake, nil, nil,
				WithHAProxyBootstrapper(hFake), WithKeepalivedBootstrapper(kFake))
			req := validBootstrapRequest()
			tc.mutate(req)
			_, err := svc.BootstrapCluster(context.Background(), req)
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.Zero(t, hFake.calls)
			assert.Zero(t, kFake.calls)
		})
	}
}
