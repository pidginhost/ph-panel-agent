package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
)

var (
	dnsPeer4  = netip.MustParseAddr("192.0.2.10")
	dnsPeer6  = netip.MustParseAddr("2001:db8::10")
	dnsLocal4 = netip.MustParseAddr("192.0.2.1")
	dnsLocal6 = netip.MustParseAddr("2001:db8::1")
)

const csmDNSGolden = `# Managed by phpanel-agent: DNS cluster transfer peers. Local edits are replaced.
firewall:
  tcp_in_allow:
    - port: 853
      sources:
        - "192.0.2.10"
        - "2001:db8::10"
  tcp_out_allow:
    - dst: "192.0.2.10"
      port_start: 853
      port_end: 853
    - dst: "2001:db8::10"
      port_start: 853
      port_end: 853
`

const csmDNSRuntimeFragment = "firewall:\n  infra_ips:\n    - \"192.0.2.20\"\n  tcp_out_allow:\n    - dst: \"192.0.2.20\"\n      port_start: 5432\n      port_end: 5432\n"

// fakeCSM answers the commands the DNS peer apply runs. A restart loads the
// fragment on disk and the operator's foreign fragment; firewall status
// reports what was loaded, as the daemon does, and config show merges the
// files.
type fakeCSM struct {
	mu            sync.Mutex
	path          string
	caps          string
	fail          map[string]int // argv joined by spaces -> failures left; -1 fails forever
	calls         []string
	loaded        []byte
	foreign       []byte // another conf.d fragment, always on disk
	loadedForeign []byte
	restarts      int
}

func newFakeCSM(path string) *fakeCSM {
	return &fakeCSM{
		path: path,
		caps: csmTCPInAllowCapability + "\n" + csmFragmentRehashCapability + "\n",
		fail: map[string]int{},
	}
}

func (f *fakeCSM) run(_ context.Context, argv, _ []string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := strings.Join(argv, " ")
	f.calls = append(f.calls, key)
	if n := f.fail[key]; n != 0 {
		if n > 0 {
			f.fail[key] = n - 1
		}
		return []byte("simulated failure"), errors.New("exit status 1")
	}
	switch key {
	case csmBinaryPath + " capabilities":
		return []byte(f.caps), nil
	case "systemctl restart csm.service":
		body, err := os.ReadFile(f.path)
		if errors.Is(err, os.ErrNotExist) {
			body = nil
		} else if err != nil {
			return nil, err
		}
		f.loaded, f.loadedForeign = body, f.foreign
		f.restarts++
	case csmBinaryPath + " firewall status":
		return f.status()
	case csmBinaryPath + " config show --json":
		return f.configShow()
	}
	return nil, nil
}

type fakeCSMDoc struct {
	Firewall struct {
		In []struct {
			Port    int      `yaml:"port" json:"port"`
			Sources []string `yaml:"sources" json:"sources"`
		} `yaml:"tcp_in_allow" json:"tcp_in_allow"`
		Out []struct {
			Dst   string `yaml:"dst" json:"dst"`
			Start int    `yaml:"port_start" json:"port_start"`
			End   int    `yaml:"port_end" json:"port_end"`
		} `yaml:"tcp_out_allow" json:"tcp_out_allow"`
	} `yaml:"firewall" json:"firewall"`
}

// merge appends the sequences of each fragment, as CSM merges conf.d.
func mergeFakeCSM(fragments ...[]byte) (fakeCSMDoc, error) {
	var merged fakeCSMDoc
	for _, body := range fragments {
		var doc fakeCSMDoc
		if err := yaml.Unmarshal(body, &doc); err != nil {
			return merged, err
		}
		merged.Firewall.In = append(merged.Firewall.In, doc.Firewall.In...)
		merged.Firewall.Out = append(merged.Firewall.Out, doc.Firewall.Out...)
	}
	return merged, nil
}

// configShow renders the merged files as `csm config show --json`.
func (f *fakeCSM) configShow() ([]byte, error) {
	body, err := os.ReadFile(f.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	doc, err := mergeFakeCSM(body, f.foreign)
	if err != nil {
		return nil, err
	}
	return json.Marshal(doc)
}

// status renders the In Allow and Out Allow lines of `csm firewall status`
// from the loaded fragment.
func (f *fakeCSM) status() ([]byte, error) {
	doc, err := mergeFakeCSM(f.loaded, f.loadedForeign)
	if err != nil {
		return nil, err
	}
	var sb strings.Builder
	sb.WriteString("CSM Firewall Status\n===================\nStatus:      ACTIVE\nTCP In:      22, 443\n")
	for i, r := range doc.Firewall.Out {
		label := ""
		if i == 0 {
			label = "Out Allow:"
		}
		ports := fmt.Sprintf("%d-%d", r.Start, r.End)
		if r.Start == r.End {
			ports = fmt.Sprint(r.Start)
		}
		fmt.Fprintf(&sb, "%-12s %s tcp %s\n", label, r.Dst, ports)
	}
	for i, r := range doc.Firewall.In {
		label := ""
		if i == 0 {
			label = "In Allow:"
		}
		fmt.Fprintf(&sb, "%-12s tcp %d from %s\n", label, r.Port, strings.Join(r.Sources, ", "))
	}
	sb.WriteString("Infra IPs:   2 entries\n")
	return []byte(sb.String()), nil
}

func (f *fakeCSM) takeCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	calls := f.calls
	f.calls = nil
	return calls
}

func dnsFragmentPath(t *testing.T) string {
	t.Helper()
	// The status retry after a restart waits for CSM's control socket;
	// the fake answers at once.
	delay := csmDNSLoadedDelay
	csmDNSLoadedDelay = 0
	t.Cleanup(func() { csmDNSLoadedDelay = delay })
	dir := filepath.Join(t.TempDir(), "conf.d")
	require.NoError(t, os.MkdirAll(dir, 0750))
	return filepath.Join(dir, "20-phpanel-dns-cluster.yaml")
}

var (
	csmCallCaps     = csmBinaryPath + " capabilities"
	csmCallValidate = csmBinaryPath + " validate"
	csmCallRehash   = csmBinaryPath + " rehash --fragment 20-phpanel-dns-cluster.yaml"
	csmCallRestart  = "systemctl restart csm.service"
	csmCallStatus   = csmBinaryPath + " firewall status"
)

func TestCSMDNSApplyRendersSortedFragment(t *testing.T) {
	path := dnsFragmentPath(t)
	runtimePath := filepath.Join(filepath.Dir(path), "10-phpanel-runtime.yaml")
	require.NoError(t, os.WriteFile(runtimePath, []byte(csmDNSRuntimeFragment), 0600))
	fake := newFakeCSM(path)

	changed, err := ApplyCSMDNSPeers(context.Background(),
		[]netip.Addr{dnsPeer6, dnsPeer4, netip.MustParseAddr("::ffff:192.0.2.10")}, path, fake.run)
	require.NoError(t, err)
	assert.True(t, changed)

	body, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, csmDNSGolden, string(body))
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0640), info.Mode().Perm())
	assert.NoFileExists(t, path+".rollback")

	assert.Equal(t, []string{
		csmCallCaps, csmCallValidate, csmCallCaps, csmCallRehash, csmCallRestart, csmCallStatus,
	}, fake.takeCalls())

	runtimeBody, err := os.ReadFile(runtimePath)
	require.NoError(t, err)
	assert.Equal(t, csmDNSRuntimeFragment, string(runtimeBody), "the DB HA fragment stays untouched")
}

func TestCSMDNSApplyUnchangedSkipsWriteAndReload(t *testing.T) {
	path := dnsFragmentPath(t)
	fake := newFakeCSM(path)
	peers := []netip.Addr{dnsPeer4, dnsPeer6}
	_, err := ApplyCSMDNSPeers(context.Background(), peers, path, fake.run)
	require.NoError(t, err)
	before, err := os.Stat(path)
	require.NoError(t, err)
	fake.takeCalls()

	changed, err := ApplyCSMDNSPeers(context.Background(), peers, path, fake.run)
	require.NoError(t, err)
	assert.False(t, changed)
	assert.Equal(t, []string{csmCallCaps, csmCallStatus}, fake.takeCalls(), "no validate, rehash or restart")
	after, err := os.Stat(path)
	require.NoError(t, err)
	assert.True(t, os.SameFile(before, after), "unchanged content is not rewritten")
}

// Reload reinstalls an unchanged fragment the daemon reports loaded, for
// live rules that drifted from the daemon's view.
func TestCSMDNSReloadForcesUnchangedFragment(t *testing.T) {
	path := dnsFragmentPath(t)
	fake := newFakeCSM(path)
	peers := []netip.Addr{dnsPeer4, dnsPeer6}
	_, err := ApplyCSMDNSPeers(context.Background(), peers, path, fake.run)
	require.NoError(t, err)
	fake.takeCalls()

	require.NoError(t, CSMDNSCluster{}.reload(context.Background(), peers, path, fake.run))
	assert.Equal(t, []string{
		csmCallCaps, csmCallValidate, csmCallCaps, csmCallRehash, csmCallRestart, csmCallStatus,
	}, fake.takeCalls())
	assert.Equal(t, 2, fake.restarts)
	_, err = os.Stat(path + ".rollback")
	assert.True(t, os.IsNotExist(err), "no rollback record is left")
}

func TestCSMDNSDriftReloadFailureStopsAfterOneAttempt(t *testing.T) {
	path := dnsFragmentPath(t)
	fake := newFakeCSM(path)
	peers := []netip.Addr{dnsPeer4, dnsPeer6}
	_, err := ApplyCSMDNSPeers(t.Context(), peers, path, fake.run)
	require.NoError(t, err)
	fake.takeCalls()
	fake.fail[csmCallRestart] = -1

	require.ErrorContains(t, CSMDNSCluster{}.reload(t.Context(), peers, path, fake.run), "restart service")
	var attempts int
	for _, cmd := range fake.takeCalls() {
		if cmd == csmCallRestart {
			attempts++
		}
	}
	assert.Equal(t, 1, attempts)
	assert.NoFileExists(t, csmDNSRollbackPath(path))
	changed, err := ApplyCSMDNSPeers(t.Context(), peers, path, fake.run)
	require.NoError(t, err)
	assert.False(t, changed)
}

func TestCSMDNSDriftReloadRequiresUnchangedFragment(t *testing.T) {
	for _, pending := range []bool{false, true} {
		t.Run(fmt.Sprintf("pending=%t", pending), func(t *testing.T) {
			path := dnsFragmentPath(t)
			fake := newFakeCSM(path)
			peers := []netip.Addr{dnsPeer4, dnsPeer6}
			if pending {
				_, err := ApplyCSMDNSPeers(t.Context(), peers, path, fake.run)
				require.NoError(t, err)
				require.NoError(t, writeCSMDNSRollback(path, &csmDNSRollback{}))
			}
			fake.takeCalls()
			require.Error(t, CSMDNSCluster{}.reload(t.Context(), peers, path, fake.run))
			assert.NotContains(t, fake.takeCalls(), csmCallRestart)
			if pending {
				assert.FileExists(t, csmDNSRollbackPath(path))
			} else {
				assert.NoFileExists(t, path)
			}
		})
	}
}

func TestCSMDNSApplyUnchangedReloadsWhenRulesNotLoaded(t *testing.T) {
	path := dnsFragmentPath(t)
	require.NoError(t, os.WriteFile(path, []byte(csmDNSGolden), 0640))
	fake := newFakeCSM(path) // the daemon has not loaded the fragment

	changed, err := ApplyCSMDNSPeers(context.Background(), []netip.Addr{dnsPeer4, dnsPeer6}, path, fake.run)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, []string{
		csmCallCaps, csmCallStatus, csmCallValidate, csmCallCaps, csmCallRehash, csmCallRestart, csmCallStatus,
	}, fake.takeCalls())
	assert.Equal(t, csmDNSGolden, string(fake.loaded))
}

// An operator rule in another fragment that admits more sources on 853 is
// not this fragment's: it neither defeats the unchanged check nor fails the
// check after a restart, so CSM restarts once per change, never per retry.
func TestCSMDNSApplyIgnoresForeign853Rules(t *testing.T) {
	path := dnsFragmentPath(t)
	fake := newFakeCSM(path)
	fake.foreign = []byte("firewall:\n  tcp_in_allow:\n    - port: 853\n      sources:\n        - \"198.51.100.50\"\n        - \"203.0.113.0/24\"\n        - \"192.0.2.30\"\n")
	fake.loadedForeign = fake.foreign
	peers := []netip.Addr{dnsPeer4, dnsPeer6, netip.MustParseAddr("192.0.2.30")}

	changed, err := ApplyCSMDNSPeers(context.Background(), peers, path, fake.run)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, 1, fake.restarts, "no rollback")

	for range 2 {
		changed, err = ApplyCSMDNSPeers(context.Background(), peers, path, fake.run)
		require.NoError(t, err)
		assert.False(t, changed)
	}
	assert.Equal(t, 1, fake.restarts, "an unchanged fragment is not reloaded")

	// Narrowing drops a peer the foreign fragment still admits.
	changed, err = ApplyCSMDNSPeers(context.Background(), []netip.Addr{dnsPeer4}, path, fake.run)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, 2, fake.restarts)
	assert.NoFileExists(t, path+".rollback")
	body, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.NotContains(t, string(body), "2001:db8::10")

	// A peer of this fragment that the daemon still runs is not foreign.
	fake.loaded = []byte(csmDNSGolden)
	changed, err = ApplyCSMDNSPeers(context.Background(), []netip.Addr{dnsPeer4}, path, fake.run)
	require.NoError(t, err)
	assert.True(t, changed, "a stale peer is reloaded away")
	assert.Equal(t, 3, fake.restarts)
}

// CSM is Type=notify, but its control socket can lag the restart: one
// unreadable status right after it is retried rather than rolled back.
func TestCSMDNSApplyRetriesStatusAfterRestart(t *testing.T) {
	path := dnsFragmentPath(t)
	fake := newFakeCSM(path)
	fake.fail = map[string]int{csmCallStatus: 1}
	changed, err := ApplyCSMDNSPeers(context.Background(), []netip.Addr{dnsPeer4, dnsPeer6}, path, fake.run)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, 1, fake.restarts)
	assert.Equal(t, []string{
		csmCallCaps, csmCallValidate, csmCallCaps, csmCallRehash, csmCallRestart, csmCallStatus, csmCallStatus,
	}, fake.takeCalls())
}

func TestCSMDNSApplyRepairsMode(t *testing.T) {
	path := dnsFragmentPath(t)
	require.NoError(t, os.WriteFile(path, []byte(csmDNSGolden), 0644))
	fake := newFakeCSM(path)
	fake.loaded = []byte(csmDNSGolden)

	changed, err := ApplyCSMDNSPeers(context.Background(), []netip.Addr{dnsPeer4, dnsPeer6}, path, fake.run)
	require.NoError(t, err)
	assert.True(t, changed)
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0640), info.Mode().Perm())
}

func TestCSMDNSApplyEmptyPeersRemovesFragment(t *testing.T) {
	path := dnsFragmentPath(t)
	require.NoError(t, os.WriteFile(path, []byte(csmDNSGolden), 0640))
	fake := newFakeCSM(path)
	fake.loaded = []byte(csmDNSGolden)

	changed, err := ApplyCSMDNSPeers(context.Background(), nil, path, fake.run)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.NoFileExists(t, path)
	assert.NoFileExists(t, path+".rollback")
	assert.Equal(t, []string{csmCallValidate, csmCallCaps, csmCallRehash, csmCallRestart, csmCallStatus}, fake.takeCalls())
	assert.Nil(t, fake.loaded)

	changed, err = ApplyCSMDNSPeers(context.Background(), nil, path, fake.run)
	require.NoError(t, err)
	assert.False(t, changed)
	assert.Equal(t, []string{csmCallStatus}, fake.takeCalls(), "absence on disk must also be confirmed in the daemon")
}

func TestCSMDNSApplyRejectsBadInput(t *testing.T) {
	path := dnsFragmentPath(t)
	fake := newFakeCSM(path)
	for _, addr := range []netip.Addr{
		{},
		netip.MustParseAddr("0.0.0.0"),
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("fe80::1%eth0"),
		netip.MustParseAddr("ff02::1"),
	} {
		_, err := ApplyCSMDNSPeers(context.Background(), []netip.Addr{addr}, path, fake.run)
		require.Error(t, err, addr.String())
	}
	_, err := ApplyCSMDNSPeers(context.Background(), []netip.Addr{dnsPeer4}, path, nil)
	require.Error(t, err)
	assert.NoFileExists(t, path)
	assert.Empty(t, fake.takeCalls())
}

func TestCSMDNSApplyRequiresCapability(t *testing.T) {
	path := dnsFragmentPath(t)
	fake := newFakeCSM(path)
	fake.caps = csmFragmentRehashCapability + "\n"

	_, err := ApplyCSMDNSPeers(context.Background(), []netip.Addr{dnsPeer4}, path, fake.run)
	require.ErrorContains(t, err, "csm firewall.tcp_in_allow.v1 not installed")
	assert.NoFileExists(t, path)
}

func TestCSMDNSApplyRollback(t *testing.T) {
	previous := strings.ReplaceAll(csmDNSGolden, "2001:db8::10", "2001:db8::20")
	for _, tc := range []struct {
		name        string
		previous    string // "" means no fragment before the apply
		fail        map[string]int
		wantErr     string
		wantCalls   []string
		wantLoaded  string
		wantPending bool
	}{
		{
			name:     "validation failure restores the previous fragment",
			previous: previous,
			fail:     map[string]int{csmCallValidate: 1},
			wantErr:  "validate",
			// The daemon never left the previous rules: validate the
			// restored file and confirm the loaded rules.
			wantCalls: []string{
				csmCallCaps, csmCallValidate,
				csmCallValidate, csmCallStatus,
			},
			wantLoaded: previous,
		},
		{
			name:    "validation failure removes a fragment that was absent",
			fail:    map[string]int{csmCallValidate: 1},
			wantErr: "validate",
			wantCalls: []string{
				csmCallCaps, csmCallValidate,
				csmCallValidate, csmCallStatus,
			},
		},
		{
			name:     "restart failure re-signs and restarts the previous fragment",
			previous: previous,
			fail:     map[string]int{csmCallRestart: 1},
			wantErr:  "restart",
			wantCalls: []string{
				csmCallCaps, csmCallValidate, csmCallCaps, csmCallRehash, csmCallRestart,
				csmCallValidate, csmCallCaps, csmCallRehash, csmCallRestart, csmCallStatus,
			},
			wantLoaded: previous,
		},
		{
			name:    "restart failure after a first fragment removes and re-signs it",
			fail:    map[string]int{csmCallRestart: 1},
			wantErr: "restart",
			wantCalls: []string{
				csmCallCaps, csmCallValidate, csmCallCaps, csmCallRehash, csmCallRestart,
				csmCallValidate, csmCallCaps, csmCallRehash, csmCallRestart, csmCallStatus,
			},
		},
		{
			name:     "rules missing after restart roll back",
			previous: previous,
			fail:     map[string]int{csmCallStatus: csmDNSLoadedAttempts},
			wantErr:  "not active",
			wantCalls: slices.Concat(
				[]string{csmCallCaps, csmCallValidate, csmCallCaps, csmCallRehash, csmCallRestart},
				slices.Repeat([]string{csmCallStatus}, csmDNSLoadedAttempts),
				[]string{csmCallValidate, csmCallCaps, csmCallRehash, csmCallRestart, csmCallStatus},
			),
			wantLoaded: previous,
		},
		{
			name:     "rollback failure stays degraded and reports both failures",
			previous: previous,
			fail:     map[string]int{csmCallRestart: -1},
			wantErr:  "restoring previous DNS peer rules",
			wantCalls: []string{
				csmCallCaps, csmCallValidate, csmCallCaps, csmCallRehash, csmCallRestart,
				csmCallValidate, csmCallCaps, csmCallRehash, csmCallRestart,
			},
			wantLoaded:  previous,
			wantPending: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := dnsFragmentPath(t)
			runtimePath := filepath.Join(filepath.Dir(path), "10-phpanel-runtime.yaml")
			require.NoError(t, os.WriteFile(runtimePath, []byte(csmDNSRuntimeFragment), 0600))
			fake := newFakeCSM(path)
			if tc.previous != "" {
				require.NoError(t, os.WriteFile(path, []byte(tc.previous), 0640))
				fake.loaded = []byte(tc.previous)
			}
			fake.fail = tc.fail

			changed, err := ApplyCSMDNSPeers(context.Background(), []netip.Addr{dnsPeer4, dnsPeer6}, path, fake.run)
			require.ErrorContains(t, err, tc.wantErr)
			assert.False(t, changed)
			assert.Equal(t, tc.wantCalls, fake.takeCalls())
			assert.Equal(t, tc.wantLoaded, string(fake.loaded))

			if tc.previous == "" {
				assert.NoFileExists(t, path)
			} else {
				body, err := os.ReadFile(path)
				require.NoError(t, err)
				assert.Equal(t, tc.previous, string(body))
			}
			if tc.wantPending {
				assert.FileExists(t, path+".rollback")
			} else {
				assert.NoFileExists(t, path+".rollback")
			}
			runtimeBody, err := os.ReadFile(runtimePath)
			require.NoError(t, err)
			assert.Equal(t, csmDNSRuntimeFragment, string(runtimeBody))
		})
	}
}

func TestCSMDNSApplyRetriesAfterDegradedRollback(t *testing.T) {
	path := dnsFragmentPath(t)
	previous := strings.ReplaceAll(csmDNSGolden, "2001:db8::10", "2001:db8::20")
	require.NoError(t, os.WriteFile(path, []byte(previous), 0640))
	fake := newFakeCSM(path)
	fake.loaded = []byte(previous)
	fake.fail = map[string]int{csmCallRestart: -1}
	_, err := ApplyCSMDNSPeers(context.Background(), []netip.Addr{dnsPeer4, dnsPeer6}, path, fake.run)
	require.Error(t, err)
	require.FileExists(t, path+".rollback")
	fake.takeCalls()

	// The rollback record says CSM signed other content than the file
	// holds, so the same desired state as the restored file still reloads.
	fake.fail = map[string]int{}
	prev, err := netip.ParseAddr("2001:db8::20")
	require.NoError(t, err)
	changed, err := ApplyCSMDNSPeers(context.Background(), []netip.Addr{dnsPeer4, prev}, path, fake.run)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, []string{
		csmCallCaps, csmCallValidate, csmCallCaps, csmCallRehash, csmCallRestart, csmCallStatus,
	}, fake.takeCalls())
	assert.NoFileExists(t, path+".rollback")
	assert.Equal(t, previous, string(fake.loaded))
}

func TestCSMDNSRecoverAfterCrash(t *testing.T) {
	previous := []byte(csmDNSGolden)
	for _, tc := range []struct {
		name       string
		rec        *csmDNSRollback
		onDisk     string
		wantResign bool
		wantBody   string // "" means absent
		wantRecord bool
	}{
		{name: "no record", onDisk: "x: 1\n", wantBody: "x: 1\n"},
		{
			name:     "crash before signing restores the previous file",
			rec:      &csmDNSRollback{Present: true, Content: previous},
			onDisk:   "firewall: {}\n",
			wantBody: csmDNSGolden,
		},
		{
			name:       "crash after signing restores and asks for a rehash",
			rec:        &csmDNSRollback{Present: true, Content: previous, Signed: true},
			onDisk:     "firewall: {}\n",
			wantResign: true,
			wantBody:   csmDNSGolden,
			wantRecord: true,
		},
		{
			name:       "first fragment is removed again",
			rec:        &csmDNSRollback{Signed: true},
			onDisk:     csmDNSGolden,
			wantResign: true,
			wantRecord: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := dnsFragmentPath(t)
			require.NoError(t, os.WriteFile(path, []byte(tc.onDisk), 0640))
			if tc.rec != nil {
				require.NoError(t, writeCSMDNSRollback(path, tc.rec))
			}
			resign, err := recoverCSMDNSFragment(path)
			require.NoError(t, err)
			assert.Equal(t, tc.wantResign, resign)
			if tc.wantBody == "" {
				assert.NoFileExists(t, path)
			} else {
				body, err := os.ReadFile(path)
				require.NoError(t, err)
				assert.Equal(t, tc.wantBody, string(body))
			}
			if tc.wantRecord {
				assert.FileExists(t, path+".rollback")
			} else {
				assert.NoFileExists(t, path+".rollback")
			}
		})
	}

	t.Run("corrupt record fails closed", func(t *testing.T) {
		path := dnsFragmentPath(t)
		require.NoError(t, os.WriteFile(path+".rollback", []byte("{"), 0600))
		_, err := recoverCSMDNSFragment(path)
		require.Error(t, err)
	})
}

func TestReconcileCSMServiceResignsRecoveredDNSFragment(t *testing.T) {
	var calls []string
	run := func(_ context.Context, argv, _ []string) ([]byte, error) {
		calls = append(calls, strings.Join(argv, " "))
		if argv[0] == csmBinaryPath && argv[1] == "capabilities" {
			return []byte(csmFragmentRehashCapability + "\n"), nil
		}
		return nil, nil
	}
	require.NoError(t, reconcileCSMService(context.Background(), csmChanges{dnsCluster: true}, csmSecrets{}, run))
	assert.Contains(t, calls, csmCallRehash)
	assert.Contains(t, calls, "systemctl restart csm.service")
}

// --- Verify ---

type nftJSON map[string]any

func nftMatch(op string, left, right any) nftJSON {
	return nftJSON{"match": nftJSON{"op": op, "left": left, "right": right}}
}

func nftMeta(key string) nftJSON { return nftJSON{"meta": nftJSON{"key": key}} }

func nftPayload(protocol, field string) nftJSON {
	return nftJSON{"payload": nftJSON{"protocol": protocol, "field": field}}
}

func nftCT(key string) nftJSON { return nftJSON{"ct": nftJSON{"key": key}} }

func nftPrefix(addr string, n int) nftJSON {
	return nftJSON{"prefix": nftJSON{"addr": addr, "len": n}}
}

var (
	nftAccept = nftJSON{"accept": nil}
	nftDrop   = nftJSON{"drop": nil}
)

func nftRuleItem(chain string, expr ...nftJSON) nftJSON {
	return nftJSON{"rule": nftJSON{"family": "inet", "table": "csm", "chain": chain, "handle": 1, "expr": expr}}
}

type nftFixture struct {
	inPolicy, outPolicy string
	sets                map[string][]any
	in, out             []nftJSON
	noTable             bool
}

func (f *nftFixture) marshal(t *testing.T) []byte {
	t.Helper()
	items := []nftJSON{
		{"metainfo": nftJSON{"version": "1.1.1", "json_schema_version": 1}},
		// Another table's permissive chain does not override CSM's drop.
		{"table": nftJSON{"family": "ip", "name": "filter", "handle": 1}},
		{"chain": nftJSON{"family": "ip", "table": "filter", "name": "INPUT", "hook": "input", "prio": 0, "policy": "accept"}},
	}
	if !f.noTable {
		items = append(items,
			nftJSON{"table": nftJSON{"family": "inet", "name": "csm", "handle": 2}},
			nftJSON{"chain": nftJSON{"family": "inet", "table": "csm", "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": f.inPolicy}},
			nftJSON{"chain": nftJSON{"family": "inet", "table": "csm", "name": "output", "type": "filter", "hook": "output", "prio": 0, "policy": f.outPolicy}},
		)
		for name, elems := range f.sets {
			set := nftJSON{"family": "inet", "table": "csm", "name": name, "type": "ipv4_addr", "flags": []string{"interval"}}
			if len(elems) > 0 {
				set["elem"] = elems
			}
			items = append(items, nftJSON{"set": set})
		}
		for _, r := range f.in {
			items = append(items, nftRuleItem("input", r["expr"].([]nftJSON)...))
		}
		for _, r := range f.out {
			items = append(items, nftRuleItem("output", r["expr"].([]nftJSON)...))
		}
	}
	body, err := json.Marshal(nftJSON{"nftables": items})
	require.NoError(t, err)
	return body
}

func expr(e ...nftJSON) nftJSON { return nftJSON{"expr": e} }

func tcpDport(op string, right any) nftJSON { return nftMatch(op, nftPayload("tcp", "dport"), right) }

func peerInRule(family, addr string) nftJSON {
	return expr(nftMatch("==", nftMeta("l4proto"), "tcp"), nftMatch("==", nftPayload(family, "saddr"), addr), tcpDport("==", 853), nftAccept)
}

func goodNFT() *nftFixture {
	return &nftFixture{
		inPolicy:  "drop",
		outPolicy: "drop",
		sets: map[string][]any{
			"infra_ips": {"192.0.2.30"}, "infra_ips6": nil, "allowed_ips": nil, "allowed_ips6": nil,
			"cf_whitelist": {nftPrefix("198.51.100.0", 24)},
		},
		in: []nftJSON{
			expr(nftMatch("==", nftMeta("iifname"), "lo"), nftAccept),
			expr(nftMatch("in", nftCT("state"), "invalid"), nftDrop),
			expr(nftMatch("==", nftPayload("ip", "saddr"), "@infra_ips"), nftAccept),
			expr(nftMatch("==", nftPayload("ip6", "saddr"), "@infra_ips6"), nftAccept),
			expr(nftMatch("==", nftMeta("l4proto"), "vrrp"), nftMatch("==", nftPayload("ip", "saddr"), "192.0.2.20"), nftAccept),
			peerInRule("ip", "192.0.2.10"),
			peerInRule("ip6", "2001:db8::10"),
			expr(nftMatch("==", nftMeta("l4proto"), "tcp"), nftMatch("==", nftPayload("ip", "saddr"), "192.0.2.20"), tcpDport("==", 5432), nftAccept),
			expr(nftMatch("==", nftPayload("ip", "saddr"), "@cf_whitelist"), tcpDport("==", 443), nftAccept),
			expr(nftMatch("==", nftPayload("ip", "saddr"), "@blocked_ips"), nftDrop),
			expr(nftMatch("in", nftCT("state"), []string{"established", "related"}), nftAccept),
			expr(nftMatch("==", nftPayload("ip", "saddr"), "@allowed_ips"), nftAccept),
			expr(nftMatch("==", nftPayload("ip6", "saddr"), "@allowed_ips6"), nftAccept),
			expr(nftMatch("==", nftMeta("l4proto"), "icmp"), nftMatch("==", nftPayload("icmp", "type"), "echo-request"), nftAccept),
			expr(nftMatch("==", nftMeta("nfproto"), "ipv4"), tcpDport("==", 22), nftAccept),
			expr(nftMatch("==", nftMeta("nfproto"), "ipv6"), tcpDport("==", 443), nftAccept),
			expr(nftMatch("==", nftMeta("nfproto"), "ipv4"), nftMatch("==", nftMeta("l4proto"), "udp"), nftMatch("==", nftPayload("udp", "dport"), 853), nftAccept),
			expr(nftMatch("==", nftMeta("nfproto"), "ipv4"), tcpDport(">=", 49152), tcpDport("<=", 65534), nftAccept),
			expr(nftJSON{"limit": nftJSON{"rate": 5}}, nftJSON{"log": nftJSON{"prefix": "CSM-DROP: "}}),
		},
		out: []nftJSON{
			expr(nftMatch("in", nftCT("state"), []string{"established", "related"}), nftAccept),
			expr(nftMatch("==", nftMeta("oifname"), "lo"), nftAccept),
			expr(nftMatch("==", nftMeta("l4proto"), "tcp"), nftMatch("==", nftPayload("ip", "daddr"), "192.0.2.10"), tcpDport(">=", 853), tcpDport("<=", 853), nftAccept),
			expr(nftMatch("==", nftMeta("l4proto"), "tcp"), nftMatch("==", nftPayload("ip6", "daddr"), "2001:db8::10"), tcpDport("==", nftJSON{"range": []int{853, 853}}), nftAccept),
			expr(nftMatch("==", nftMeta("l4proto"), "tcp"), nftJSON{"reject": nftJSON{"type": "tcp reset"}}),
		},
	}
}

type csmConfigFixture struct {
	InfraIPs []string       `json:"infra_ips"`
	Firewall map[string]any `json:"firewall"`
}

func goodCSMConfig() *csmConfigFixture {
	return &csmConfigFixture{
		InfraIPs: []string{"192.0.2.30", "panel.example.net"},
		Firewall: map[string]any{
			"enabled":           true,
			"ipv6":              true,
			"tcp_in":            []int{22, 443},
			"tcp6_in":           []int{},
			"passive_ftp_start": 49152,
			"passive_ftp_end":   65534,
			"infra_ips":         []string{},
			"tcp_in_allow": []map[string]any{
				{"port": 5432, "sources": []string{"192.0.2.20"}},
				{"port": 853, "sources": []string{"192.0.2.10", "2001:db8::10"}},
			},
			"tcp_out_allow": []map[string]any{
				{"dst": "192.0.2.20", "port_start": 5432, "port_end": 5432},
				{"dst": "192.0.2.10", "port_start": 853, "port_end": 853},
				{"dst": "2001:db8::10", "port_start": 853, "port_end": 853},
			},
		},
	}
}

const csmStatusActive = "CSM Firewall Status\n===================\nStatus:      ACTIVE\nTCP In:      22, 443\n"

func TestCSMDNSVerify(t *testing.T) {
	trustedWarning := "infra_ips 192.0.2.30 admits 853"
	for _, tc := range []struct {
		name         string
		cfg          func(c *csmConfigFixture)
		rawConfig    string
		configErr    bool
		status       string
		statusErr    bool
		nft          func(f *nftFixture)
		rawNFT       string
		nftErr       bool
		caps         string
		local        []netip.Addr
		peers        []netip.Addr
		wantReasons  []string
		wantWarnings []string
		wantDrifted  bool
	}{
		{name: "enforced"},
		{
			name:        "missing table without a reachable peer",
			local:       []netip.Addr{dnsLocal4},
			peers:       []netip.Addr{dnsPeer6},
			cfg:         func(c *csmConfigFixture) { c.Firewall["tcp_in_allow"] = nil },
			status:      csmStatusActive,
			nft:         func(f *nftFixture) { f.noTable = true },
			wantReasons: []string{"csm firewall rules not loaded"},
		},
		{
			name:        "active daemon omits outbound peer",
			status:      csmStatusActive + "In Allow: tcp 853 from 192.0.2.10, 2001:db8::10\nOut Allow: 192.0.2.10 tcp 853\n",
			nft:         func(f *nftFixture) { f.noTable = true },
			wantReasons: []string{csmDNSPeerRuleInactive, "csm firewall rules not loaded"},
		},
		{
			name:        "active daemon omits inbound peers",
			status:      csmStatusActive + "Out Allow: 192.0.2.10 tcp 853\n           2001:db8::10 tcp 853\n",
			nft:         func(f *nftFixture) { f.noTable = true },
			wantReasons: []string{csmDNSPeerRuleInactive, "csm firewall rules not loaded"},
		},
		{
			name:        "config disables firewall while live table is absent",
			cfg:         func(c *csmConfigFixture) { c.Firewall["enabled"] = false },
			nft:         func(f *nftFixture) { f.noTable = true },
			wantReasons: []string{csmDNSFirewallDisabled, "csm firewall rules not loaded"},
		},
		{
			name:        "stopped daemon and missing table",
			statusErr:   true,
			nft:         func(f *nftFixture) { f.noTable = true },
			wantReasons: []string{"csm firewall rules not loaded", "csm firewall status unreadable"},
		},
		{
			name:        "nft output missing the ruleset",
			rawNFT:      "{}",
			wantReasons: []string{csmDNSRulesUnreadable},
		},
		{
			name:        "input policy accepts all and outbound peer is absent",
			nft:         func(f *nftFixture) { f.inPolicy = "accept"; f.out = nil },
			wantReasons: []string{csmDNSPeerRuleInactive, csmDNSAcceptsAnyTCP},
		},
		{
			name:        "drop shadows installed peer rules",
			nft:         func(f *nftFixture) { f.in = append([]nftJSON{expr(tcpDport("==", 853), nftDrop)}, f.in...) },
			wantReasons: []string{csmDNSPeerRuleInactive},
		},
		{
			name:        "live rules lost while the daemon reports them",
			nft:         func(f *nftFixture) { f.noTable = true },
			wantReasons: []string{"csm firewall rules not loaded"},
			wantDrifted: true,
		},
		{
			name:        "live rules absent because the daemon disabled the firewall",
			status:      "Status:      DISABLED\n",
			nft:         func(f *nftFixture) { f.noTable = true },
			wantReasons: []string{"csm firewall disabled", "csm firewall rules not loaded"},
		},
		{
			name:        "firewall disabled in config",
			cfg:         func(c *csmConfigFixture) { c.Firewall["enabled"] = false },
			wantReasons: []string{"csm firewall disabled"},
		},
		{
			name:        "firewall disabled in the daemon",
			status:      "Status:      DISABLED\n",
			wantReasons: []string{"csm firewall disabled"},
		},
		{
			name:        "daemon unreachable",
			statusErr:   true,
			wantReasons: []string{"csm firewall status unreadable"},
		},
		{
			name:        "capability missing",
			caps:        csmFragmentRehashCapability + "\n",
			wantReasons: []string{"csm firewall.tcp_in_allow.v1 not installed"},
		},
		{
			name:        "global tcp_in has 853",
			cfg:         func(c *csmConfigFixture) { c.Firewall["tcp_in"] = []int{22, 853} },
			wantReasons: []string{csmDNSOpenToEveryone},
		},
		{
			name:        "tcp6_in has 853",
			cfg:         func(c *csmConfigFixture) { c.Firewall["tcp6_in"] = []int{853} },
			wantReasons: []string{csmDNSOpenToEveryone},
		},
		{
			name: "passive FTP range covers 853",
			cfg: func(c *csmConfigFixture) {
				c.Firewall["passive_ftp_start"], c.Firewall["passive_ftp_end"] = 800, 900
			},
			wantReasons: []string{csmDNSOpenToEveryone},
		},
		{
			name: "live rule opens 853 to everyone",
			nft: func(f *nftFixture) {
				f.in = append(f.in, expr(nftMatch("==", nftMeta("nfproto"), "ipv4"), tcpDport("==", 853), nftAccept))
			},
			wantReasons: []string{csmDNSOpenToEveryone},
		},
		{
			name: "live range covering 853",
			nft: func(f *nftFixture) {
				f.in = append(f.in, expr(tcpDport(">=", 800), tcpDport("<=", 900), nftAccept))
			},
			wantReasons: []string{csmDNSOpenToEveryone},
		},
		{
			name: "live port set containing 853",
			nft: func(f *nftFixture) {
				f.in = append(f.in, expr(tcpDport("==", nftJSON{"set": []any{80, nftJSON{"range": []int{850, 860}}}}), nftAccept))
			},
			wantReasons: []string{csmDNSOpenToEveryone},
		},
		{
			name: "live range not covering 853 is fine",
			nft: func(f *nftFixture) {
				f.in = append(f.in, expr(tcpDport("==", nftJSON{"range": []int{854, 900}}), nftAccept))
			},
		},
		{
			name: "config missing a peer source",
			cfg: func(c *csmConfigFixture) {
				c.Firewall["tcp_in_allow"] = []map[string]any{{"port": 853, "sources": []string{"192.0.2.10"}}}
			},
			wantReasons: []string{"853 peer rule missing"},
		},
		{
			name: "config missing an outbound destination",
			cfg: func(c *csmConfigFixture) {
				c.Firewall["tcp_out_allow"] = []map[string]any{{"dst": "192.0.2.10", "port_start": 853, "port_end": 853}}
			},
			wantReasons: []string{"853 peer rule missing"},
		},
		{
			name: "live IPv6 peer rule missing",
			nft: func(f *nftFixture) {
				f.in = slices.DeleteFunc(f.in, func(r nftJSON) bool { return mentions(r, "2001:db8::10") })
			},
			wantReasons: []string{"853 peer rule not active"},
			wantDrifted: true,
		},
		{
			name: "live IPv4 outbound rule missing",
			nft: func(f *nftFixture) {
				f.out = slices.DeleteFunc(f.out, func(r nftJSON) bool { return mentions(r, "192.0.2.10") })
			},
			wantReasons: []string{"853 peer rule not active"},
			wantDrifted: true,
		},
		{
			name: "peer rule with an extra condition does not count",
			nft: func(f *nftFixture) {
				f.in = slices.DeleteFunc(f.in, func(r nftJSON) bool { return mentions(r, "192.0.2.10") })
				f.in = append(f.in, expr(nftMatch("==", nftMeta("skuid"), 0), nftMatch("==", nftMeta("l4proto"), "tcp"),
					nftMatch("==", nftPayload("ip", "saddr"), "192.0.2.10"), tcpDport("==", 853), nftAccept))
			},
			wantReasons: []string{"853 peer rule not active"},
			wantDrifted: true,
		},
		{
			name: "output policy accept passes outbound",
			nft: func(f *nftFixture) {
				f.outPolicy = "accept"
				f.out = nil
			},
		},
		{
			name:        "IPv6 filtering off with a local IPv6 address",
			cfg:         func(c *csmConfigFixture) { c.Firewall["ipv6"] = false },
			wantReasons: []string{"csm IPv6 filtering off"},
		},
		{
			name: "IPv6 bypass rule with a local IPv6 address",
			nft: func(f *nftFixture) {
				f.in = append([]nftJSON{expr(nftMatch("==", nftMeta("nfproto"), "ipv6"), nftAccept)}, f.in...)
			},
			wantReasons: []string{"csm IPv6 filtering off"},
		},
		{
			name: "IPv6 off without a local IPv6 address",
			cfg: func(c *csmConfigFixture) {
				c.Firewall["ipv6"] = false
				c.Firewall["tcp_in_allow"] = []map[string]any{{"port": 853, "sources": []string{"192.0.2.10"}}}
				c.Firewall["tcp_out_allow"] = []map[string]any{{"dst": "192.0.2.10", "port_start": 853, "port_end": 853}}
			},
			nft: func(f *nftFixture) {
				f.in = slices.DeleteFunc(f.in, func(r nftJSON) bool { return mentions(r, "2001:db8::10") })
				f.in = append([]nftJSON{expr(nftMatch("==", nftMeta("nfproto"), "ipv6"), nftAccept)}, f.in...)
			},
			local: []netip.Addr{dnsLocal4},
			peers: []netip.Addr{dnsPeer4},
		},
		{
			name: "IPv6 off without a local IPv6 address keeps a dual-stack peer",
			cfg: func(c *csmConfigFixture) {
				c.Firewall["ipv6"] = false
			},
			nft: func(f *nftFixture) {
				// CSM renders no rule for IPv6 sources while firewall.ipv6 is off.
				f.in = slices.DeleteFunc(f.in, func(r nftJSON) bool { return mentions(r, "2001:db8::10") })
				f.out = slices.DeleteFunc(f.out, func(r nftJSON) bool { return mentions(r, "2001:db8::10") })
				f.in = append([]nftJSON{expr(nftMatch("==", nftMeta("nfproto"), "ipv6"), nftAccept)}, f.in...)
			},
			local: []netip.Addr{dnsLocal4},
		},
		{
			name: "infra CIDR in config and live set blocks",
			cfg:  func(c *csmConfigFixture) { c.Firewall["infra_ips"] = []string{"198.51.100.0/24"} },
			nft: func(f *nftFixture) {
				f.sets["infra_ips"] = []any{"192.0.2.30", nftPrefix("198.51.100.0", 24)}
			},
			wantReasons: []string{"infra_ips 198.51.100.0/24 admits 853 from non-peers"},
		},
		{
			name: "single infra hosts warn",
			cfg: func(c *csmConfigFixture) {
				c.InfraIPs = append(c.InfraIPs, "203.0.113.7", "203.0.113.8/32", "2001:db8::7", "2001:db8::8/128")
			},
			nft: func(f *nftFixture) {
				f.sets["infra_ips"] = []any{"192.0.2.30", "203.0.113.7", "203.0.113.8"}
				f.sets["infra_ips6"] = []any{"2001:db8::7", nftJSON{"range": []string{"2001:db8::8", "2001:db8::8"}}}
			},
			wantWarnings: []string{
				"infra_ips 2001:db8::7 admits 853", "infra_ips 2001:db8::8 admits 853",
				"infra_ips 203.0.113.7 admits 853", "infra_ips 203.0.113.8 admits 853",
			},
		},
		{
			name:        "IPv6 infra /64 blocks",
			cfg:         func(c *csmConfigFixture) { c.InfraIPs = append(c.InfraIPs, "2001:db8:1::/64") },
			wantReasons: []string{"infra_ips 2001:db8:1::/64 admits 853 from non-peers"},
		},
		{
			name: "live allowed range blocks",
			nft: func(f *nftFixture) {
				f.sets["allowed_ips"] = []any{nftJSON{"elem": nftJSON{"val": "203.0.113.9", "timeout": 3600}}, nftJSON{"range": []string{"203.0.113.20", "203.0.113.29"}}}
			},
			wantReasons:  []string{"allowed_ips 203.0.113.20-203.0.113.29 admits 853 from non-peers"},
			wantWarnings: []string{"allowed_ips 203.0.113.9 admits 853"},
		},
		{
			name:        "peer listed in infra does not warn",
			cfg:         func(c *csmConfigFixture) { c.Firewall["infra_ips"] = []string{"192.0.2.10"} },
			nft:         func(f *nftFixture) { f.sets["infra_ips"] = []any{"192.0.2.30", "192.0.2.10"} },
			wantReasons: nil,
		},
		{
			name: "another fragment admits 853 from a non-peer",
			cfg: func(c *csmConfigFixture) {
				c.Firewall["tcp_in_allow"] = append(c.Firewall["tcp_in_allow"].([]map[string]any),
					map[string]any{"port": 853, "sources": []string{"203.0.113.50"}})
			},
			nft: func(f *nftFixture) { f.in = append(f.in, peerInRule("ip", "203.0.113.50")) },
			wantReasons: []string{
				"firewall rule 203.0.113.50 admits 853 from non-peers",
				"tcp_in_allow 203.0.113.50 admits 853 from non-peers",
			},
		},
		{
			name: "port-specific allow for a non-peer blocks",
			nft: func(f *nftFixture) {
				f.in = append(f.in, expr(nftMatch("==", nftMeta("nfproto"), "ipv4"), nftMatch("==", nftMeta("l4proto"), "tcp"),
					nftMatch("==", nftPayload("ip", "saddr"), nftPrefix("203.0.113.0", 28)), tcpDport("==", 853), nftAccept))
			},
			wantReasons: []string{"firewall rule 203.0.113.0/28 admits 853 from non-peers"},
		},
		{
			name: "established exception admits only existing sessions",
			nft: func(f *nftFixture) {
				f.in = append(f.in, expr(nftMatch("in", nftCT("state"), []string{"established", "related"}),
					nftMatch("==", nftPayload("ip", "saddr"), "203.0.113.50"), tcpDport("==", 853), nftAccept))
			},
		},
		{
			name: "new connections from a removed peer block",
			nft: func(f *nftFixture) {
				f.in = append(f.in, expr(nftMatch("in", nftCT("state"), []string{"new", "established"}),
					nftMatch("==", nftPayload("ip", "saddr"), "203.0.113.50"), tcpDport("==", 853), nftAccept))
			},
			wantReasons: []string{"firewall rule 203.0.113.50 admits 853 from non-peers"},
		},
		{
			name:        "input policy accept",
			nft:         func(f *nftFixture) { f.inPolicy = "accept" },
			wantReasons: []string{"csm input accepts any TCP"},
		},
		{
			name: "rule accepting any TCP",
			nft: func(f *nftFixture) {
				f.in = append(f.in, expr(nftMatch("==", nftMeta("l4proto"), "tcp"), nftAccept))
			},
			wantReasons: []string{"csm input accepts any TCP"},
		},
		{
			name: "unknown match fails closed",
			nft: func(f *nftFixture) {
				f.in = append(f.in, expr(nftMatch("==", nftJSON{"payload": nftJSON{"base": "nh", "offset": 96, "len": 32}}, "0xcb007132"), tcpDport("==", 853), nftAccept))
			},
			wantReasons: []string{csmDNSOpenToEveryone},
		},
		{
			name: "negated source fails closed",
			nft: func(f *nftFixture) {
				f.in = append(f.in, expr(nftMatch("!=", nftPayload("ip", "saddr"), "203.0.113.50"), tcpDport("==", 853), nftAccept))
			},
			wantReasons: []string{csmDNSOpenToEveryone},
		},
		{
			name: "jump to another chain is unsupported",
			nft: func(f *nftFixture) {
				f.in = append(f.in, expr(nftMatch("==", nftMeta("l4proto"), "tcp"), nftJSON{"jump": nftJSON{"target": "extra"}}))
			},
			wantReasons: []string{"unsupported csm input rule"},
		},
		{
			name: "set referenced but absent",
			nft: func(f *nftFixture) {
				delete(f.sets, "allowed_ips6")
			},
			wantReasons: []string{"csm firewall rules unreadable"},
		},
		{
			name: "unsupported set element",
			nft: func(f *nftFixture) {
				f.sets["allowed_ips"] = []any{nftJSON{"concat": []string{"a", "b"}}}
			},
			wantReasons: []string{"csm firewall rules unreadable"},
		},
		{
			name:        "csm table absent",
			nft:         func(f *nftFixture) { f.noTable = true },
			wantReasons: []string{"csm firewall rules not loaded"},
			wantDrifted: true,
		},
		{
			name:        "live rules unreadable",
			nftErr:      true,
			wantReasons: []string{"csm firewall rules unreadable"},
		},
		{
			name:        "live rules not JSON",
			rawNFT:      "Error: syntax error",
			wantReasons: []string{"csm firewall rules unreadable"},
		},
		{
			name:        "config unreadable",
			configErr:   true,
			wantReasons: []string{"csm config unreadable"},
		},
		{
			name:        "config without a firewall section",
			rawConfig:   `{"infra_ips": []}`,
			wantReasons: []string{"csm config unreadable"},
		},
		{
			name:      "config warnings before the document",
			rawConfig: "warning: something\n" + mustJSON(t, goodCSMConfig()),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := goodCSMConfig()
			if tc.cfg != nil {
				tc.cfg(cfg)
			}
			configOut := tc.rawConfig
			if configOut == "" {
				configOut = mustJSON(t, cfg)
			}
			nft := goodNFT()
			if tc.nft != nil {
				tc.nft(nft)
			}
			caps := csmTCPInAllowCapability + "\n"
			if tc.caps != "" {
				caps = tc.caps
			}
			daemon := &fakeCSM{loaded: []byte(csmDNSGolden)}
			loaded, err := daemon.status()
			require.NoError(t, err)
			status := string(loaded)
			if tc.status != "" {
				status = tc.status
			}
			run := func(_ context.Context, argv, _ []string) ([]byte, error) {
				switch strings.Join(argv, " ") {
				case csmCallCaps:
					return []byte(caps), nil
				case csmBinaryPath + " config show --json":
					if tc.configErr {
						return nil, errors.New("exit status 1")
					}
					return []byte(configOut), nil
				case csmCallStatus:
					if tc.statusErr {
						return []byte("csm: daemon not running"), errors.New("exit status 1")
					}
					return []byte(status), nil
				}
				t.Fatalf("unexpected command %q", argv)
				return nil, nil
			}
			readRules := func(context.Context) ([]byte, error) {
				if tc.nftErr {
					return nil, errors.New("nft: permission denied")
				}
				if tc.rawNFT != "" {
					return []byte(tc.rawNFT), nil
				}
				return nft.marshal(t), nil
			}
			local := tc.local
			if local == nil {
				local = []netip.Addr{dnsLocal4, dnsLocal6}
			}

			peers := tc.peers
			if peers == nil {
				peers = []netip.Addr{dnsPeer6, dnsPeer4}
			}
			got, err := VerifyCSMDNSPeers(context.Background(), peers, local, run, readRules)
			require.NoError(t, err)
			wantWarnings := append([]string{trustedWarning}, tc.wantWarnings...)
			assert.Equal(t, dnscluster.CSMEnforcement{
				OK:       len(tc.wantReasons) == 0,
				Reasons:  tc.wantReasons,
				Warnings: slices.Sorted(slices.Values(wantWarnings)),
				Drifted:  tc.wantDrifted,
			}, got)
		})
	}
}

func TestCSMDNSVerifyCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	run := func(ctx context.Context, _, _ []string) ([]byte, error) { return nil, ctx.Err() }
	readRules := func(ctx context.Context) ([]byte, error) { return nil, ctx.Err() }
	_, err := VerifyCSMDNSPeers(ctx, []netip.Addr{dnsPeer4}, []netip.Addr{dnsLocal4}, run, readRules)
	require.ErrorIs(t, err, context.Canceled)
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	body, err := json.Marshal(v)
	require.NoError(t, err)
	return string(body)
}

func mentions(r nftJSON, s string) bool {
	body, _ := json.Marshal(r)
	return strings.Contains(string(body), `"`+s+`"`)
}

func TestCSMDNSVerificationRegressions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*nftFixture)
		want   string
	}{
		{"input drop before peer", func(f *nftFixture) { f.in = append([]nftJSON{expr(tcpDport("==", 853), nftDrop)}, f.in...) }, csmDNSPeerRuleInactive},
		{"output reject before peer", func(f *nftFixture) {
			f.out = append([]nftJSON{expr(tcpDport("==", 853), nftJSON{"reject": nil})}, f.out...)
		}, csmDNSPeerRuleInactive},
		{"accept policy with output reject", func(f *nftFixture) { f.outPolicy = "accept"; f.out = []nftJSON{expr(tcpDport("==", 853), nftDrop)} }, csmDNSPeerRuleInactive},
		{"limited peer accept", func(f *nftFixture) {
			f.in[5] = expr(nftMatch("==", nftPayload("ip", "saddr"), "192.0.2.10"), tcpDport("==", 853), nftJSON{"limit": nftJSON{"rate": 1}}, nftAccept)
		}, csmDNSPeerRuleInactive},
		{"contradictory source matches", func(f *nftFixture) {
			f.in[5] = expr(nftMatch("==", nftPayload("ip", "saddr"), "192.0.2.11"), nftMatch("==", nftPayload("ip", "saddr"), "192.0.2.10"), tcpDport("==", 853), nftAccept)
		}, csmDNSPeerRuleInactive},
		{"arbitrary set is not trusted", func(f *nftFixture) {
			f.sets["custom"] = []any{"203.0.113.50"}
			f.in = append(f.in, expr(nftMatch("==", nftPayload("ip", "saddr"), "@custom"), tcpDport("==", 853), nftAccept))
		}, "firewall rule 203.0.113.50 admits 853 from non-peers"},
		{"unknown protocol set", func(f *nftFixture) {
			f.in = append(f.in, expr(nftMatch("==", nftMeta("l4proto"), "@protocols"), nftAccept))
		}, csmDNSAcceptsAnyTCP},
		{"unknown conntrack set", func(f *nftFixture) { f.in = append(f.in, expr(nftMatch("in", nftCT("state"), "@states"), nftAccept)) }, csmDNSAcceptsAnyTCP},
		{"untracked connections", func(f *nftFixture) { f.in = append(f.in, expr(nftMatch("in", nftCT("state"), "untracked"), nftAccept)) }, csmDNSAcceptsAnyTCP},
		{"verdict map", func(f *nftFixture) {
			f.in = append(f.in, expr(nftJSON{"vmap": nftJSON{"key": nftPayload("tcp", "dport"), "data": "@verdicts"}}))
		}, "unsupported csm input rule"},
		{"userspace queue", func(f *nftFixture) {
			f.in = append(f.in, expr(tcpDport("==", 853), nftJSON{"queue": nftJSON{"num": 0}}))
		}, "unsupported csm input rule"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := goodNFT()
			tc.mutate(f)
			v := csmDNSVerifier{peers: []netip.Addr{dnsPeer4, dnsPeer6}, local4: true, local6: true}
			v.checkRuleset(f.marshal(t))
			assert.Contains(t, v.reasons, tc.want)
		})
	}
}

func TestCSMDNSConfigLocalFamilies(t *testing.T) {
	for _, tc := range []struct {
		name           string
		local4, local6 bool
		tcp4, tcp6     []int
		blocked        bool
	}{
		{"IPv4 ignores IPv6 ports", true, false, []int{22}, []int{853}, false},
		{"IPv6 override ignores IPv4 ports", false, true, []int{853}, []int{22}, false},
		{"IPv6 inherits IPv4 ports", false, true, []int{853}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := goodCSMConfig()
			cfg.Firewall["tcp_in"], cfg.Firewall["tcp6_in"] = tc.tcp4, tc.tcp6
			v := csmDNSVerifier{peers: []netip.Addr{dnsPeer4, dnsPeer6}, local4: tc.local4, local6: tc.local6}
			v.checkConfig([]byte(mustJSON(t, cfg)))
			assert.Equal(t, tc.blocked, slices.Contains(v.reasons, csmDNSOpenToEveryone))
		})
	}
}

func TestCSMDNSApplyRecoveryBoundaries(t *testing.T) {
	t.Run("rehash has durable recovery record before signing", func(t *testing.T) {
		path := dnsFragmentPath(t)
		fake := newFakeCSM(path)
		run := func(ctx context.Context, argv, env []string) ([]byte, error) {
			if strings.Join(argv, " ") == csmCallRehash {
				rec, err := readCSMDNSRollback(path)
				require.NoError(t, err)
				require.NotNil(t, rec)
				assert.True(t, rec.Signed, "a crash during rehash must retry authorization")
			}
			return fake.run(ctx, argv, env)
		}
		_, err := ApplyCSMDNSPeers(context.Background(), []netip.Addr{dnsPeer4}, path, run)
		require.NoError(t, err)
	})
	t.Run("canceled restart can restore running policy", func(t *testing.T) {
		path := dnsFragmentPath(t)
		require.NoError(t, os.WriteFile(path, []byte(csmDNSGolden), 0640))
		fake := newFakeCSM(path)
		fake.loaded = []byte(csmDNSGolden)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		first := true
		run := func(ctx context.Context, argv, env []string) ([]byte, error) {
			if strings.Join(argv, " ") == csmCallRestart && first {
				first = false
				cancel()
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return fake.run(ctx, argv, env)
		}
		_, err := ApplyCSMDNSPeers(ctx, []netip.Addr{dnsPeer4}, path, run)
		require.ErrorIs(t, err, context.Canceled)
		assert.NotContains(t, err.Error(), "restoring previous DNS peer rules")
		assert.NoFileExists(t, path+".rollback")
	})
}

func TestCSMDNSApplyRejectsStaleLoadedPeers(t *testing.T) {
	for _, peers := range [][]netip.Addr{nil, {dnsPeer4}} {
		t.Run(fmt.Sprint(peers), func(t *testing.T) {
			path := dnsFragmentPath(t)
			fake := newFakeCSM(path)
			fake.loaded = []byte(csmDNSGolden)
			require.NoError(t, setCSMDNSFragment(path, len(peers) > 0, renderCSMDNSFragment(peers)))
			changed, err := ApplyCSMDNSPeers(context.Background(), peers, path, fake.run)
			require.NoError(t, err)
			assert.True(t, changed)
			assert.Equal(t, renderCSMDNSFragment(peers), fake.loaded)
		})
	}
}

func TestCSMDNSIPv6ExtensionHeadersDoNotHideTCP(t *testing.T) {
	for _, protocol := range []any{0, 43, 44, 51, 60, "ah"} {
		t.Run(fmt.Sprint(protocol), func(t *testing.T) {
			f := goodNFT()
			f.in = append(f.in, expr(nftMatch("==", nftPayload("ip6", "nexthdr"), protocol), nftAccept))
			v := csmDNSVerifier{peers: []netip.Addr{dnsPeer4, dnsPeer6}, local6: true}
			v.checkRuleset(f.marshal(t))
			assert.NotEmpty(t, v.reasons, "IPv6 extension headers can carry TCP")
		})
	}
}

func TestCSMDNSLoadedStatusMustBeReadable(t *testing.T) {
	for _, output := range []string{"", "warning: daemon is starting", "Status: UNKNOWN\n"} {
		t.Run(output, func(t *testing.T) {
			run := func(context.Context, []string, []string) ([]byte, error) { return []byte(output), nil }
			loaded, err := csmDNSRulesLoaded(context.Background(), run, nil)
			require.NoError(t, err)
			assert.False(t, loaded)
		})
	}
}

func TestCSMDNSLoadedStatusWithDuplicatePeers(t *testing.T) {
	fake := &fakeCSM{loaded: []byte(csmDNSGolden)}
	loaded, err := csmDNSRulesLoaded(t.Context(), fake.run, []netip.Addr{dnsPeer4, dnsPeer4, dnsPeer6})
	require.NoError(t, err)
	assert.True(t, loaded)
}

func TestCSMDNSVerifyRejectsInvalidLocalAddresses(t *testing.T) {
	for _, local := range [][]netip.Addr{nil, {{}}, {netip.IPv6Unspecified()}, {dnsLocal6.WithZone("eth0")}} {
		t.Run(fmt.Sprint(local), func(t *testing.T) {
			run := func(context.Context, []string, []string) ([]byte, error) {
				t.Fatal("invalid input must not run commands")
				return nil, nil
			}
			read := func(context.Context) ([]byte, error) { t.Fatal("invalid input must not read rules"); return nil, nil }
			_, err := VerifyCSMDNSPeers(context.Background(), []netip.Addr{dnsPeer4}, local, run, read)
			require.Error(t, err)
		})
	}
}

func TestCSMDNSPeerRequiresConsistentFamily(t *testing.T) {
	f := goodNFT()
	f.in[5] = expr(nftMatch("==", nftMeta("nfproto"), "ipv6"), nftMatch("==", nftPayload("ip", "saddr"), "192.0.2.10"), tcpDport("==", 853), nftAccept)
	v := csmDNSVerifier{peers: []netip.Addr{dnsPeer4}, local4: true}
	v.checkRuleset(f.marshal(t))
	assert.Contains(t, v.reasons, csmDNSPeerRuleInactive)
}

func TestCSMDNSRemovalMustReachDaemon(t *testing.T) {
	path := dnsFragmentPath(t)
	require.NoError(t, os.WriteFile(path, []byte(csmDNSGolden), 0640))
	fake := newFakeCSM(path)
	fake.loaded = []byte(csmDNSGolden)
	run := func(ctx context.Context, argv, env []string) ([]byte, error) {
		if strings.Join(argv, " ") == csmCallRestart {
			return nil, nil // A successful systemctl exit is not proof of loaded policy.
		}
		return fake.run(ctx, argv, env)
	}
	changed, err := ApplyCSMDNSPeers(context.Background(), nil, path, run)
	require.ErrorContains(t, err, "not active after restart")
	assert.False(t, changed)
	body, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, csmDNSGolden, string(body))
	assert.NoFileExists(t, path+".rollback")
}

func TestCSMDNSUnknownStatementsCannotProveSafePorts(t *testing.T) {
	for _, inbound := range []bool{true, false} {
		t.Run(fmt.Sprint(inbound), func(t *testing.T) {
			f := goodNFT()
			rule := expr(tcpDport("==", 22), nftJSON{"mangle": nftJSON{
				"key": nftPayload("tcp", "dport"), "value": 853,
			}}, nftAccept)
			want := csmDNSPeerRuleInactive
			if inbound {
				f.in = append([]nftJSON{rule}, f.in...)
				want = "unsupported csm input rule"
			} else {
				rule = expr(nftJSON{"mangle": nftJSON{
					"key": nftPayload("tcp", "dport"), "value": 22,
				}}, tcpDport("==", 22), nftAccept)
				f.out = append([]nftJSON{rule}, f.out...)
			}
			v := csmDNSVerifier{peers: []netip.Addr{dnsPeer4}, local4: true}
			v.checkRuleset(f.marshal(t))
			assert.Contains(t, v.reasons, want)
		})
	}
}

func TestCSMServiceActive(t *testing.T) {
	exitErr := exec.Command("false").Run()
	var exit *exec.ExitError
	require.ErrorAs(t, exitErr, &exit)
	for _, tc := range []struct {
		name    string
		err     error
		cancel  bool
		want    bool
		wantErr bool
	}{
		{name: "active"},
		{name: "inactive or failed", err: exitErr, want: false},
		{name: "systemctl missing", err: exec.ErrNotFound, wantErr: true},
		{name: "cut short", err: exitErr, cancel: true, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.cancel {
				cancel()
			}
			var argv []string
			active, err := CSMServiceActive(ctx, func(_ context.Context, a, _ []string) ([]byte, error) {
				argv = a
				return nil, tc.err
			})
			assert.Equal(t, []string{"systemctl", "is-active", "--quiet", "csm.service"}, argv)
			if tc.wantErr {
				require.Error(t, err)
				assert.False(t, active)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.err == nil, active)
		})
	}
}
