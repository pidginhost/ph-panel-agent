//go:build knotlive

// Live cluster checks against two real knotd processes on loopback
// addresses, each with its own TLS identity, transferring over TLS on 853.
// Run through scripts/knot-lab/run.sh.
package knot_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/acme/solver"
	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
	"github.com/pidginhost/phpanel-server-agent/internal/host"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
)

const liveZone = "cluster.example"

// clusterNode is one knotd listening on ip@53 and ip@853 with a persistent
// TLS identity, and a provisioner driving it.
type clusterNode struct {
	*liveKnot
	id      string
	ip      string
	keyPath string
	pin     []byte
	owned   *memOwnership
	p       *knot.Provisioner
}

// socketExec runs knotc against one instance's control socket and keymgr
// against its confdb.
type socketExec struct{ k *liveKnot }

func (e socketExec) args(command string, args []string) []string {
	switch command {
	case "knotc":
		args = append([]string{"-s", e.k.socket}, args...)
	case "keymgr":
		args = append([]string{"-C", e.k.confdb}, args...)
	}
	return args
}

func (e socketExec) Run(ctx context.Context, command string, args ...string) (platform.CmdResult, error) {
	return platform.NewRealExecutor().Run(ctx, command, e.args(command, args)...)
}

func (e socketExec) RunInputEnv(ctx context.Context, env []string, stdin, command string, args ...string) (platform.CmdResult, error) {
	return platform.NewRealExecutor().RunInputEnv(ctx, env, stdin, command, e.args(command, args)...)
}

func newClusterNode(t *testing.T, id, ip string) *clusterNode {
	t.Helper()
	return newClusterNodeListening(t, id, ip, true)
}

// newClusterNodeListening starts the node with or without a transfer
// listener in its imported configuration.
func newClusterNodeListening(t *testing.T, id, ip string, listenTLS bool) *clusterNode {
	t.Helper()
	uid, gid := knotIDs(t)
	dir, err := os.MkdirTemp("", "knot-cluster-*")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	k := &liveKnot{dir: dir, socket: filepath.Join(dir, "run", "knot.sock"), confdb: filepath.Join(dir, "confdb"), tlsPort: 853}
	// knotd starts as root here; a KASP directory it created before dropping
	// to the knot user would be unwritable for signing.
	for _, d := range []string{"run", "db/keys", "zones"} {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, d), 0o700))
	}
	tlsLine := ""
	if listenTLS {
		tlsLine = "    listen-tls: " + ip + "@853\n"
	}
	conf := fmt.Sprintf(`server:
    user: knot:knot
    rundir: "%[1]s/run"
    listen: %[2]s@53
%[4]sdatabase:
    storage: "%[1]s/db"
control:
    listen: "%[3]s"
template:
  - id: default
    storage: "%[1]s/zones"
    file: "%%s.zone"
    semantic-checks: off
log:
  - target: stderr
    any: info
`, dir, ip, k.socket, tlsLine)
	confPath := filepath.Join(dir, "knot.conf")
	require.NoError(t, os.WriteFile(confPath, []byte(conf), 0o600))
	out, err := exec.Command("knotc", "-C", k.confdb, "conf-import", confPath).CombinedOutput()
	require.NoError(t, err, "conf-import: %s", out)
	require.NoError(t, filepath.Walk(dir, func(p string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(p, uid, gid)
	}))
	t.Cleanup(func() { k.stop(t) })
	k.start(t)

	n := &clusterNode{liveKnot: k, id: id, ip: ip, keyPath: filepath.Join(dir, "phpanel-tls.key"), owned: &memOwnership{}}
	n.pin, _, err = host.EnsureKnotTLSIdentity(context.Background(), n.keyPath, k.run, func(p string) error { return os.Lchown(p, uid, gid) })
	require.NoError(t, err, "knotd log:\n%s", k.log)
	n.p = knot.NewProvisioner(socketExec{k}).WithOwnershipStore(n.owned).
		WithTenantZones(func(string) (bool, error) { return false, nil })
	return n
}

func (n *clusterNode) addr() netip.Addr { return netip.MustParseAddr(n.ip) }

func (n *clusterNode) peer() dnscluster.Peer {
	return dnscluster.Peer{NodeID: n.id, Addrs: []netip.Addr{n.addr()}, Pins: [][]byte{n.pin}}
}

func (n *clusterNode) apply(t *testing.T, s *dnscluster.Snapshot, managed ...string) dnscluster.ClusterKnotResult {
	t.Helper()
	res, _, err := n.p.ApplyCluster(context.Background(), s, managed, n.owned.cur)
	require.NoError(t, err, "knotd log:\n%s", n.log)
	return res
}

// liveTopology is a primary and one publisher sharing the primary's key.
type liveTopology struct {
	pri, pub *clusterNode
	keyName  string
	secret   []byte
}

func newLiveTopology(t *testing.T) *liveTopology {
	t.Helper()
	requireKnotBinaries(t)
	topo := &liveTopology{
		pri:     newClusterNode(t, priID, "127.0.0.11"),
		pub:     newClusterNode(t, pubID, "127.0.0.12"),
		keyName: priKey,
		secret:  make([]byte, 32),
	}
	_, err := rand.Read(topo.secret)
	require.NoError(t, err)
	topo.pri.p.WithPrimaryTemplate(func() (string, error) { return "phc-primary", nil })
	return topo
}

func (topo *liveTopology) primarySnapshot(publish bool) *dnscluster.Snapshot {
	s := &dnscluster.Snapshot{
		NodeID:     priID,
		Keys:       map[string][]byte{topo.keyName: topo.secret},
		Peers:      map[string]dnscluster.Peer{},
		Primary:    &dnscluster.PrimaryRole{Key: topo.keyName},
		LocalAddrs: []netip.Addr{topo.pri.addr()},
	}
	if publish {
		s.Peers[pubID] = topo.pub.peer()
		s.Primary.Publishers = []string{pubID}
	}
	return s
}

func (topo *liveTopology) publisherSnapshot(zones ...string) *dnscluster.Snapshot {
	s := &dnscluster.Snapshot{
		NodeID:      pubID,
		Keys:        map[string][]byte{topo.keyName: topo.secret},
		Peers:       map[string]dnscluster.Peer{priID: topo.pri.peer()},
		Upstreams:   map[string]string{priID: topo.keyName},
		Secondaries: map[string]string{},
		LocalAddrs:  []netip.Addr{topo.pub.addr()},
	}
	for _, z := range zones {
		s.Secondaries[z] = priID
	}
	return s
}

// provisionZone creates liveZone on the primary with one A record, as a
// tenant provisioning pass does.
func (topo *liveTopology) provisionZone(t *testing.T, records ...provisioner.DNSRecord) {
	t.Helper()
	if len(records) == 0 {
		records = []provisioner.DNSRecord{{Name: "www", Type: "A", Data: "192.0.2.80", TTL: 300}}
	}
	_, err := topo.pri.p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "tenant",
		Domains:  []provisioner.DomainInfo{{Name: liveZone, DNSRecords: records}},
	})
	require.NoError(t, err, "knotd log:\n%s", topo.pri.log)
}

func query(t *testing.T, server, name string, qtype uint16, network string) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = false
	c := &dns.Client{Net: network, Timeout: 3 * time.Second}
	resp, _, err := c.Exchange(m, net.JoinHostPort(server, "53"))
	require.NoError(t, err)
	return resp
}

func servedSerial(t *testing.T, server string) (uint32, int) {
	t.Helper()
	resp := query(t, server, liveZone, dns.TypeSOA, "udp")
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) == 0 {
		return 0, resp.Rcode
	}
	return resp.Answer[0].(*dns.SOA).Serial, resp.Rcode
}

func waitFor(t *testing.T, what string, timeout time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !ok() {
		require.True(t, time.Now().Before(deadline), "timed out waiting for %s", what)
		time.Sleep(200 * time.Millisecond)
	}
}

// clientCert loads a node's persistent identity as a TLS client
// certificate, or makes a fresh one when keyPath is empty.
func clientCert(t *testing.T, keyPath string) tls.Certificate {
	t.Helper()
	if keyPath != "" {
		cert, err := tls.LoadX509KeyPair(strings.TrimSuffix(keyPath, ".key")+".crt", keyPath)
		require.NoError(t, err)
		return cert
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "intruder"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// xfrAttempt describes one zone transfer request against the primary.
type xfrAttempt struct {
	source  string
	tls     bool
	cert    *tls.Certificate
	tsig    []byte // nil sends no TSIG
	ixfr    uint32 // non-zero asks IXFR from this serial
	wantPin []byte // the primary's pin, checked by the client
}

// transfer runs the attempt and returns the records received, or an error
// for any refusal: a handshake failure, an error rcode or a TSIG failure.
func (topo *liveTopology) transfer(a xfrAttempt) ([]dns.RR, error) {
	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(a.source)}, Timeout: 3 * time.Second}
	var conn net.Conn
	var err error
	if a.tls {
		cfg := &tls.Config{
			InsecureSkipVerify: true, // #nosec G402 -- the server is authenticated by pin below
			NextProtos:         []string{"dot"},
			MinVersion:         tls.VersionTLS13,
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				cert, err := x509.ParseCertificate(raw[0])
				if err != nil {
					return err
				}
				sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
				if !bytes.Equal(sum[:], a.wantPin) {
					return errors.New("server pin mismatch")
				}
				return nil
			},
		}
		if a.cert != nil {
			cfg.Certificates = []tls.Certificate{*a.cert}
		}
		conn, err = tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(topo.pri.ip, "853"), cfg)
	} else {
		conn, err = dialer.Dial("tcp", net.JoinHostPort(topo.pri.ip, "53"))
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	tr := &dns.Transfer{Conn: &dns.Conn{Conn: conn}}
	m := new(dns.Msg)
	if a.ixfr != 0 {
		m.SetIxfr(dns.Fqdn(liveZone), a.ixfr, "ns.", "hostmaster.")
	} else {
		m.SetAxfr(dns.Fqdn(liveZone))
	}
	if a.tsig != nil {
		tr.TsigSecret = map[string]string{topo.keyName + ".": base64.StdEncoding.EncodeToString(a.tsig)}
		m.SetTsig(topo.keyName+".", dns.HmacSHA256, 300, time.Now().Unix())
	}
	env, err := tr.In(m, "")
	if err != nil {
		return nil, err
	}
	var rrs []dns.RR
	for e := range env {
		if e.Error != nil {
			return nil, e.Error
		}
		rrs = append(rrs, e.RR...)
	}
	if len(rrs) == 0 {
		return nil, errors.New("empty transfer")
	}
	return rrs, nil
}

// sendPlain sends m over UDP from source to server:53 and returns the rcode.
func (topo *liveTopology) sendPlain(t *testing.T, m *dns.Msg, source, server string) int {
	t.Helper()
	c := &dns.Client{Net: "udp", Timeout: 3 * time.Second,
		Dialer:     &net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(source)}, Timeout: 3 * time.Second},
		TsigSecret: map[string]string{topo.keyName + ".": base64.StdEncoding.EncodeToString(topo.secret)}}
	m.SetTsig(topo.keyName+".", dns.HmacSHA256, 300, time.Now().Unix())
	resp, _, err := c.Exchange(m, net.JoinHostPort(server, "53"))
	if err != nil {
		// A TSIG-signed refusal that fails verification still means refused.
		require.ErrorIs(t, err, dns.ErrAuth)
		return dns.RcodeRefused
	}
	return resp.Rcode
}

func TestLiveTopologyA(t *testing.T) {
	topo := newLiveTopology(t)
	ctx := context.Background()

	// The primary serves its zone, still without any publisher.
	topo.pri.apply(t, topo.primarySnapshot(false))
	topo.provisionZone(t)
	tmpl, err := topo.pri.run(ctx, "conf-read", "zone["+liveZone+"].template")
	require.NoError(t, err)
	assert.Contains(t, string(tmpl), "phc-primary", "a new tenant zone binds the primary template")
	priSerial, rcode := servedSerial(t, topo.pri.ip)
	require.Equal(t, dns.RcodeSuccess, rcode)

	// The publisher is configured but the primary does not admit it yet:
	// nothing is seeded, so it serves no data for the zone.
	res := topo.pub.apply(t, topo.publisherSnapshot(liveZone))
	assert.Equal(t, []string{liveZone}, res.Added)
	require.NoError(t, topo.pub.p.RefreshZone(ctx, liveZone))
	time.Sleep(time.Second)
	_, rcode = servedSerial(t, topo.pub.ip)
	assert.Contains(t, []int{dns.RcodeRefused, dns.RcodeServerFailure}, rcode, "an untransferred secondary must not answer with seeded data")

	// Admitting the publisher lets the refresh transfer the zone (AXFR).
	topo.pri.apply(t, topo.primarySnapshot(true), liveZone)
	require.NoError(t, topo.pub.p.RefreshZone(ctx, liveZone))
	waitFor(t, "first transfer", 15*time.Second, func() bool {
		s, rc := servedSerial(t, topo.pub.ip)
		return rc == dns.RcodeSuccess && s == priSerial
	})
	assert.Contains(t, topo.pub.log.String(), "AXFR, incoming", "publisher log:\n%s", topo.pub.log)
	www := query(t, topo.pub.ip, "www."+liveZone, dns.TypeA, "udp")
	require.Len(t, www.Answer, 1)

	// A record change sends NOTIFY over TLS; the publisher follows by IXFR.
	topo.provisionZone(t, provisioner.DNSRecord{Name: "www", Type: "A", Data: "192.0.2.81", TTL: 300})
	newSerial, _ := servedSerial(t, topo.pri.ip)
	require.NotEqual(t, priSerial, newSerial)
	waitFor(t, "NOTIFY-driven refresh", 15*time.Second, func() bool {
		s, _ := servedSerial(t, topo.pub.ip)
		return s == newSerial
	})
	assert.Contains(t, topo.pub.log.String(), "IXFR, incoming", "publisher log:\n%s", topo.pub.log)
	assert.Contains(t, topo.pub.log.String(), "notify, incoming", "publisher log:\n%s", topo.pub.log)

	pubCert := clientCert(t, topo.pub.keyPath)
	intruder := clientCert(t, "")
	good := xfrAttempt{source: topo.pub.ip, tls: true, cert: &pubCert, tsig: topo.secret, wantPin: topo.pri.pin}
	_, err = topo.transfer(good)
	require.NoError(t, err, "the publisher's own identity, key and address transfer the zone")
	good.ixfr = priSerial
	_, err = topo.transfer(good)
	require.NoError(t, err, "IXFR over TLS")

	wrongKey := make([]byte, 32)
	_, _ = rand.Read(wrongKey)
	for name, a := range map[string]xfrAttempt{
		"wrong pin":          {source: topo.pub.ip, tls: true, cert: &intruder, tsig: topo.secret, wantPin: topo.pri.pin},
		"missing pin":        {source: topo.pub.ip, tls: true, tsig: topo.secret, wantPin: topo.pri.pin},
		"wrong TSIG":         {source: topo.pub.ip, tls: true, cert: &pubCert, tsig: wrongKey, wantPin: topo.pri.pin},
		"missing TSIG":       {source: topo.pub.ip, tls: true, cert: &pubCert, wantPin: topo.pri.pin},
		"unlisted source":    {source: "127.0.0.13", tls: true, cert: &pubCert, tsig: topo.secret, wantPin: topo.pri.pin},
		"plaintext 53 AXFR":  {source: topo.pub.ip, tsig: topo.secret},
		"plaintext 53 IXFR":  {source: topo.pub.ip, tsig: topo.secret, ixfr: priSerial},
		"wrong server pin":   {source: topo.pub.ip, tls: true, cert: &pubCert, tsig: topo.secret, wantPin: topo.pub.pin},
		"unsigned plaintext": {source: topo.pub.ip},
	} {
		_, err := topo.transfer(a)
		assert.Error(t, err, "%s must be refused", name)
		t.Logf("%s refused: %v", name, err)
	}

	// Plaintext NOTIFY and dynamic updates on 53 are refused, even signed.
	notify := new(dns.Msg)
	notify.SetNotify(dns.Fqdn(liveZone))
	assert.NotEqual(t, dns.RcodeSuccess, topo.sendPlain(t, notify, topo.pri.ip, topo.pub.ip), "plaintext NOTIFY")
	update := new(dns.Msg)
	update.SetUpdate(dns.Fqdn(liveZone))
	rr, err := dns.NewRR("evil." + liveZone + ". 300 IN A 192.0.2.66")
	require.NoError(t, err)
	update.Insert([]dns.RR{rr})
	for _, server := range []string{topo.pri.ip, topo.pub.ip} {
		assert.NotEqual(t, dns.RcodeSuccess, topo.sendPlain(t, update.Copy(), topo.pub.ip, server), "DDNS on %s", server)
		assert.Empty(t, query(t, server, "evil."+liveZone, dns.TypeA, "udp").Answer)
	}
	// Ordinary queries keep working over UDP and TCP on both nodes.
	for _, server := range []string{topo.pri.ip, topo.pub.ip} {
		for _, network := range []string{"udp", "tcp"} {
			resp := query(t, server, liveZone, dns.TypeSOA, network)
			assert.Equal(t, dns.RcodeSuccess, resp.Rcode, "%s %s", server, network)
			assert.True(t, resp.Authoritative)
		}
	}

	// Both daemons restart with their zones, roles and pins.
	pins := map[*clusterNode]string{topo.pri: topo.pri.certKey(t), topo.pub: topo.pub.certKey(t)}
	for _, n := range []*clusterNode{topo.pri, topo.pub} {
		n.stop(t)
	}
	for _, n := range []*clusterNode{topo.pri, topo.pub} {
		n.start(t)
		assert.Equal(t, pins[n], n.certKey(t))
		assert.Equal(t, base64.StdEncoding.EncodeToString(n.pin), pins[n])
	}
	s, rcode := servedSerial(t, topo.pub.ip)
	assert.Equal(t, dns.RcodeSuccess, rcode)
	assert.Equal(t, newSerial, s)
	_, err = topo.transfer(xfrAttempt{source: topo.pub.ip, tls: true, cert: &pubCert, tsig: topo.secret, wantPin: topo.pri.pin})
	require.NoError(t, err, "transfer after restart")
	// Nothing to change after a restart.
	assert.False(t, topo.pri.apply(t, topo.primarySnapshot(true), liveZone).Changed)
	assert.False(t, topo.pub.apply(t, topo.publisherSnapshot(liveZone)).Changed)

	// Withdrawal: the publisher drops the zone, purges it and its objects.
	withdrawn := &dnscluster.Snapshot{NodeID: pubID}
	res = topo.pub.apply(t, withdrawn)
	assert.Equal(t, []string{liveZone}, res.Removed)
	require.NoError(t, topo.pub.p.PurgeSecondary(ctx, liveZone, topo.pub.owned.cur), "knotd log:\n%s", topo.pub.log)
	_, err = os.Stat(filepath.Join(topo.pub.dir, "zones", liveZone+".zone"))
	assert.ErrorIs(t, err, os.ErrNotExist, "the purge removes the zone file")
	require.NoError(t, topo.pub.p.FinalizeCluster(ctx, withdrawn, topo.pub.owned.cur), "knotd log:\n%s", topo.pub.log)
	assert.Empty(t, topo.pub.owned.cur.Objects)
	for _, section := range []string{"key", "remote", "acl", "template", "zone"} {
		out, err := topo.pub.run(ctx, "conf-read", section)
		require.NoError(t, err, "%s", out)
		assert.NotContains(t, string(out), "phc-", section)
		assert.NotContains(t, string(out), liveZone, section)
	}
	// The primary revokes the publisher, then removes its objects.
	topo.pri.apply(t, topo.primarySnapshot(false), liveZone)
	_, err = topo.transfer(xfrAttempt{source: topo.pub.ip, tls: true, cert: &pubCert, tsig: topo.secret, wantPin: topo.pri.pin})
	require.Error(t, err, "a revoked publisher cannot transfer")
	require.NoError(t, topo.pri.p.FinalizeCluster(ctx, topo.primarySnapshot(false), topo.pri.owned.cur), "knotd log:\n%s", topo.pri.log)
	assert.Equal(t, []string{"key[" + priKey + "]", "template[phc-primary]"}, topo.pri.owned.cur.Objects)
}

// setSOA replaces the primary's SOA with explicit fields in one zone
// transaction, as an operator or an older agent would.
func setSOA(t *testing.T, n *clusterNode, fields string) {
	t.Helper()
	ctx := context.Background()
	zone := liveZone + "."
	for _, args := range [][]string{
		{"zone-begin", zone},
		{"zone-unset", zone, zone, "SOA"},
		{"zone-set", zone, zone, "3600", "SOA", fields},
		{"zone-commit", zone},
	} {
		out, err := n.run(ctx, args...)
		require.NoError(t, err, "%v: %s\nknotd log:\n%s", args, out, n.log)
	}
}

// soaFields returns the primary's current SOA rdata after the serial.
func soaTimers(t *testing.T, n *clusterNode) *dns.SOA {
	t.Helper()
	resp := query(t, n.ip, liveZone, dns.TypeSOA, "udp")
	require.Len(t, resp.Answer, 1)
	return resp.Answer[0].(*dns.SOA)
}

func TestLiveSecondaryExpiry(t *testing.T) {
	topo := newLiveTopology(t)
	ctx := context.Background()
	topo.pri.apply(t, topo.primarySnapshot(true))
	topo.provisionZone(t)
	// Lab-only timers; production expire is checked by the unit tests.
	soa := soaTimers(t, topo.pri)
	setSOA(t, topo.pri, fmt.Sprintf("%s %s %d 4 2 20 60", soa.Ns, soa.Mbox, soa.Serial+1))
	topo.pub.apply(t, topo.publisherSnapshot(liveZone))
	require.NoError(t, topo.pub.p.RefreshZone(ctx, liveZone))
	waitFor(t, "transfer", 15*time.Second, func() bool {
		s, rc := servedSerial(t, topo.pub.ip)
		return rc == dns.RcodeSuccess && s == soa.Serial+1
	})

	expiresIn := func() int {
		zones, err := topo.pub.p.ZoneHealth(ctx)
		require.NoError(t, err)
		for _, z := range zones {
			if z.Zone == liveZone {
				return int(z.ExpiresIn)
			}
		}
		t.Fatalf("%s missing from zone health", liveZone)
		return 0
	}
	topo.pri.stop(t)
	time.Sleep(8 * time.Second)
	topo.pub.stop(t)
	topo.pub.start(t)
	_, rcode := servedSerial(t, topo.pub.ip)
	assert.Equal(t, dns.RcodeSuccess, rcode, "a restart before expiry keeps serving")
	left := expiresIn()
	assert.Less(t, left, 15, "the expiry timer survives the restart")

	topo.pri.start(t)
	require.NoError(t, topo.pub.p.RefreshZone(ctx, liveZone))
	waitFor(t, "refresh resets the expiry timer", 10*time.Second, func() bool { return expiresIn() > left+3 })

	topo.pri.stop(t)
	waitFor(t, "expiry", 40*time.Second, func() bool {
		_, rc := servedSerial(t, topo.pub.ip)
		return rc != dns.RcodeSuccess
	})
	_, rcode = servedSerial(t, topo.pub.ip)
	assert.Equal(t, dns.RcodeServerFailure, rcode, "an expired secondary stops serving authoritative data")
}

// newer reports whether a is newer than b under RFC 1982.
func newer(a, b uint32) bool { return a != b && a-b < 1<<31 }

func TestLiveSerialOrdering(t *testing.T) {
	topo := newLiveTopology(t)
	n := topo.pri
	n.apply(t, topo.primarySnapshot(false))
	topo.provisionZone(t)
	acme := solver.NewKnot(socketExec{n.liveKnot})
	prev, _ := servedSerial(t, n.ip)
	step := func(what string, write func()) {
		t.Helper()
		write()
		cur, rcode := servedSerial(t, n.ip)
		require.Equal(t, dns.RcodeSuccess, rcode, what)
		assert.True(t, newer(cur, prev), "%s: served serial %d is not newer than %d", what, cur, prev)
		prev = cur
	}
	record := func(i int) func() {
		return func() {
			topo.provisionZone(t, provisioner.DNSRecord{Name: "www", Type: "A", Data: fmt.Sprintf("192.0.2.%d", 100+i), TTL: 300})
		}
	}
	ctx := context.Background()
	explicit := func(serial uint32) func() {
		return func() {
			soa := soaTimers(t, n)
			setSOA(t, n, fmt.Sprintf("%s %s %d %d %d %d %d", soa.Ns, soa.Mbox, serial, soa.Refresh, soa.Retry, soa.Expire, soa.Minttl))
		}
	}
	now := uint32(time.Now().Unix())

	for i := range 3 {
		step(fmt.Sprintf("same-second record sync %d", i), record(i))
	}
	step("ACME challenge added", func() { require.NoError(t, acme.AddTXTRecord(ctx, "_acme-challenge."+liveZone+".", "token")) })
	step("ACME challenge removed", func() { require.NoError(t, acme.RemoveTXTRecord(ctx, "_acme-challenge."+liveZone+".", "token")) })
	step("MNAME change", func() {
		_, err := n.p.Provision(ctx, &provisioner.TenantInfo{Username: "tenant", Domains: []provisioner.DomainInfo{{
			Name: liveZone, SOAMName: "ns1.example.net", DNSRecords: []provisioner.DNSRecord{{Name: "www", Type: "A", Data: "192.0.2.102", TTL: 300}},
		}}})
		require.NoError(t, err)
	})
	assert.Equal(t, "ns1.example.net.", soaTimers(t, n).Ns)

	step("clock skew ahead", explicit(now+1000000))
	step("record sync behind a skewed serial", record(10))
	step("legacy date serial", explicit(2026111599))
	step("record sync after a date serial", record(11))
	// The largest RFC 1982 increment, then on to the wrap.
	step("half-range serial advance", func() { explicit(prev + 1<<31 - 1)() })
	step("serial near wrap", explicit(^uint32(0)-1))
	for i := range 3 {
		step(fmt.Sprintf("record sync across wrap %d", i), record(20+i))
	}
	step("ACME across wrap", func() { require.NoError(t, acme.AddTXTRecord(ctx, "_acme-challenge."+liveZone+".", "token2")) })

	// An older agent's bootstrap SOA is converted to the managed timers.
	step("legacy SOA", func() {
		soa := soaTimers(t, n)
		setSOA(t, n, fmt.Sprintf("%s. hostmaster.%s. %d 3600 600 604800 3600", liveZone, liveZone, soa.Serial+1))
	})
	step("expiry conversion", record(30))
	assert.Equal(t, uint32(1209600), soaTimers(t, n).Expire)

	// A restore reapplies the whole desired record set over drift.
	out, err := n.run(ctx, "zone-begin", liveZone+".")
	require.NoError(t, err, "%s", out)
	for _, args := range [][]string{{"zone-unset", liveZone + ".", "www." + liveZone + ".", "A"}, {"zone-commit", liveZone + "."}} {
		out, err := n.run(ctx, args...)
		require.NoError(t, err, "%s", out)
	}
	prev, _ = servedSerial(t, n.ip)
	step("restore", record(30))
}

func TestLiveDNSSECPreserved(t *testing.T) {
	topo := newLiveTopology(t)
	ctx := context.Background()
	topo.pri.apply(t, topo.primarySnapshot(true))
	topo.provisionZone(t)
	_, err := topo.pri.p.SetDNSSEC(ctx, liveZone, true, "")
	require.NoError(t, err, "knotd log:\n%s", topo.pri.log)
	topo.pri.apply(t, topo.primarySnapshot(true), liveZone)
	waitFor(t, "signed primary", 15*time.Second, func() bool {
		return len(query(t, topo.pri.ip, liveZone, dns.TypeDNSKEY, "tcp").Answer) > 0
	})
	priSerial, _ := servedSerial(t, topo.pri.ip)

	topo.pub.apply(t, topo.publisherSnapshot(liveZone))
	require.NoError(t, topo.pub.p.RefreshZone(ctx, liveZone))
	waitFor(t, "signed transfer", 15*time.Second, func() bool {
		s, rc := servedSerial(t, topo.pub.ip)
		return rc == dns.RcodeSuccess && s == priSerial
	})

	signed := func(server string) (dnskeys, sigs []string) {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(liveZone), dns.TypeDNSKEY)
		m.SetEdns0(4096, true)
		resp, _, err := (&dns.Client{Net: "tcp", Timeout: 3 * time.Second}).Exchange(m, net.JoinHostPort(server, "53"))
		require.NoError(t, err)
		for _, rr := range resp.Answer {
			switch rr := rr.(type) {
			case *dns.DNSKEY:
				dnskeys = append(dnskeys, rr.PublicKey)
			case *dns.RRSIG:
				sigs = append(sigs, rr.Signature)
			}
		}
		return dnskeys, sigs
	}
	priKeys, priSigs := signed(topo.pri.ip)
	pubKeys, pubSigs := signed(topo.pub.ip)
	require.NotEmpty(t, priSigs)
	assert.ElementsMatch(t, priKeys, pubKeys)
	assert.ElementsMatch(t, priSigs, pubSigs, "the publisher serves the primary's signatures, not its own")

	for _, item := range []string{"zone[" + liveZone + "].dnssec-signing", "template[phc-sec-" + priHex + "].dnssec-signing"} {
		out, err := topo.pub.run(ctx, "conf-read", item)
		require.NoError(t, err, "%s", out)
		assert.Empty(t, strings.TrimSpace(string(out)), "%s on the publisher", item)
	}
	out, err := topo.pri.run(ctx, "conf-read", "zone["+liveZone+"].dnssec-signing")
	require.NoError(t, err)
	assert.Contains(t, string(out), "on", "signing stays on the primary")
}
