package knot_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/dnscluster"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/dns/knot"
)

const (
	selfID   = "11111111-1111-4111-8111-111111111111"
	pubID    = "22222222-2222-4222-8222-222222222222"
	pub2ID   = "44444444-4444-4444-8444-444444444444"
	priID    = "33333333-3333-4333-8333-333333333333"
	selfHex  = "11111111111141118111111111111111"
	pubHex   = "22222222222242228222222222222222"
	pub2Hex  = "44444444444444448444444444444444"
	priHex   = "33333333333343338333333333333333"
	selfKey  = "phc-" + selfHex + "-g1"
	priKey   = "phc-" + priHex + "-g1"
	keyBytes = "0123456789abcdef0123456789abcdef"
)

var (
	pinA = bytes.Repeat([]byte{0xa1}, 32)
	pinB = bytes.Repeat([]byte{0xb2}, 32)
)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func addrs(s ...string) []netip.Addr {
	out := make([]netip.Addr, len(s))
	for i, a := range s {
		out[i] = netip.MustParseAddr(a)
	}
	return out
}

// primarySnapshot makes this node a primary published by the given peers.
func primarySnapshot(publishers ...string) *dnscluster.Snapshot {
	s := &dnscluster.Snapshot{
		NodeID:     selfID,
		Keys:       map[string][]byte{selfKey: []byte(keyBytes)},
		Peers:      map[string]dnscluster.Peer{},
		Primary:    &dnscluster.PrimaryRole{Key: selfKey, Publishers: publishers},
		LocalAddrs: addrs("192.0.2.10", "2001:db8::10"),
	}
	for i, id := range publishers {
		s.Peers[id] = dnscluster.Peer{
			NodeID: id,
			Addrs:  addrs(fmt.Sprintf("192.0.2.%d", 20+i), fmt.Sprintf("2001:db8::%d", 20+i)),
			Pins:   [][]byte{pinA},
		}
	}
	return s
}

// publisherSnapshot makes this node a publisher of priID's zones.
func publisherSnapshot(zones ...string) *dnscluster.Snapshot {
	s := &dnscluster.Snapshot{
		NodeID:      selfID,
		Keys:        map[string][]byte{priKey: []byte(keyBytes)},
		Peers:       map[string]dnscluster.Peer{priID: {NodeID: priID, Addrs: addrs("198.51.100.5"), Pins: [][]byte{pinB}}},
		Upstreams:   map[string]string{priID: priKey},
		Secondaries: map[string]string{},
		LocalAddrs:  addrs("192.0.2.10"),
	}
	for _, z := range zones {
		s.Secondaries[z] = priID
	}
	return s
}

// memOwnership is an in-memory OwnershipStore recording every write.
type memOwnership struct {
	cur    dnscluster.OwnedObjects
	writes []dnscluster.OwnedObjects
	err    error
}

func (m *memOwnership) Owned() (dnscluster.OwnedObjects, error) { return m.cur, nil }

func (m *memOwnership) SetOwned(o dnscluster.OwnedObjects) error {
	if m.err != nil {
		return m.err
	}
	m.cur = o
	m.writes = append(m.writes, o)
	return nil
}

// fakeConf models Knot's confdb for conf-read, conf-set, conf-unset and
// one configuration transaction. Zone and key identifiers and key
// references are printed with a trailing dot, as Knot prints dnames.
type fakeConf struct {
	state map[string]map[string]map[string][]string
	txn   map[string]map[string]map[string][]string
	fail  func(args []string) *platform.CmdResult
}

var multiValued = map[string]bool{"address": true, "via": true, "cert-key": true, "notify": true, "acl": true, "master": true, "listen": true}

func newFakeConf() *fakeConf {
	return &fakeConf{state: map[string]map[string]map[string][]string{
		"server":   {"": {"listen": {"192.0.2.10@53"}}},
		"remote":   {"backup": {"address": {"192.0.2.99@53"}}},
		"acl":      {"ops": {"address": {"192.0.2.98"}, "action": {"transfer"}}},
		"template": {"default": {"storage": {"/srv/knot"}, "file": {"%s.zone"}, "semantic-checks": {"off"}}},
		"zone":     {},
		"key":      {},
	}}
}

func (f *fakeConf) addZone(zone string, items map[string][]string) {
	if items == nil {
		items = map[string][]string{}
	}
	f.state["zone"][zone] = items
}

func clone(in map[string]map[string]map[string][]string) map[string]map[string]map[string][]string {
	out := map[string]map[string]map[string][]string{}
	for s, ids := range in {
		out[s] = map[string]map[string][]string{}
		for id, items := range ids {
			out[s][id] = map[string][]string{}
			for k, v := range items {
				out[s][id][k] = slices.Clone(v)
			}
		}
	}
	return out
}

func dname(section, id string) string {
	if section == "zone" || section == "key" {
		return id + "."
	}
	return id
}

// target parses "sec[id].item", "sec[id]" or "server.item".
func target(arg string) (section, id, item string) {
	if rest, ok := strings.CutPrefix(arg, "server."); ok {
		return "server", "", rest
	}
	section, rest, _ := strings.Cut(arg, "[")
	id, item, _ = strings.Cut(rest, "]")
	return section, strings.TrimSuffix(id, "."), strings.TrimPrefix(item, ".")
}

func (f *fakeConf) render(section, id, item string, values []string) string {
	if item == "key" {
		values = slices.Clone(values)
		for i := range values {
			values[i] += "."
		}
	}
	if section == "server" {
		return fmt.Sprintf("server.%s = %s\n", item, strings.Join(values, " "))
	}
	return fmt.Sprintf("%s[%s].%s = %s\n", section, dname(section, id), item, strings.Join(values, " "))
}

func (f *fakeConf) run(args []string) (platform.CmdResult, error) {
	if f.fail != nil {
		if res := f.fail(args); res != nil {
			return *res, nil
		}
	}
	ok := platform.CmdResult{Stdout: "OK"}
	switch args[0] {
	case "conf-begin":
		if f.txn != nil {
			return platform.CmdResult{ExitCode: 1, Stdout: "error: (too many transactions)"}, nil
		}
		f.txn = clone(f.state)
		return ok, nil
	case "conf-commit":
		if f.txn == nil {
			return platform.CmdResult{ExitCode: 1, Stdout: "error: (no active transaction)"}, nil
		}
		f.state, f.txn = f.txn, nil
		return ok, nil
	case "conf-abort":
		f.txn = nil
		return ok, nil
	case "conf-read":
		return f.read(args[1]), nil
	case "conf-set", "conf-unset":
		if f.txn == nil {
			return platform.CmdResult{ExitCode: 1, Stdout: "error: (no active transaction)"}, nil
		}
		section, id, item := target(args[1])
		ids := f.txn[section]
		if ids == nil {
			ids = map[string]map[string][]string{}
			f.txn[section] = ids
		}
		if args[0] == "conf-unset" {
			if item == "" {
				delete(ids, id)
			} else {
				delete(ids[id], item)
			}
			return ok, nil
		}
		if item == "" {
			if ids[id] == nil {
				ids[id] = map[string][]string{}
			}
			return ok, nil
		}
		if ids[id] == nil {
			return platform.CmdResult{ExitCode: 1, Stdout: "error: (invalid identifier) " + args[1]}, nil
		}
		if multiValued[item] {
			ids[id][item] = append(ids[id][item], args[2:]...)
		} else {
			ids[id][item] = slices.Clone(args[2:])
		}
		return ok, nil
	}
	return platform.CmdResult{}, nil
}

func (f *fakeConf) read(arg string) platform.CmdResult {
	if !strings.ContainsAny(arg, "[.") {
		var b strings.Builder
		for _, id := range slices.Sorted(maps.Keys(f.state[arg])) {
			if arg == "server" {
				for _, item := range slices.Sorted(maps.Keys(f.state[arg][id])) {
					b.WriteString(f.render(arg, id, item, f.state[arg][id][item]))
				}
				continue
			}
			field := "id"
			if arg == "zone" {
				field = "domain"
			}
			fmt.Fprintf(&b, "%s.%s = %s\n", arg, field, dname(arg, id))
			for _, item := range slices.Sorted(maps.Keys(f.state[arg][id])) {
				b.WriteString(f.render(arg, id, item, f.state[arg][id][item]))
			}
		}
		return platform.CmdResult{Stdout: b.String()}
	}
	section, id, item := target(arg)
	items, ok := f.state[section][id]
	if !ok && section != "server" {
		return platform.CmdResult{ExitCode: 1, Stdout: "error: (invalid identifier) " + arg}
	}
	if item == "" {
		return platform.CmdResult{Stdout: fmt.Sprintf("%s.id = %s\n", section, dname(section, id))}
	}
	if v := items[item]; len(v) > 0 {
		return platform.CmdResult{Stdout: f.render(section, id, item, v)}
	}
	return platform.CmdResult{}
}

func newClusterProvisioner(t *testing.T, conf *fakeConf, owned *memOwnership) (*knot.Provisioner, *platform.MockExecutor) {
	t.Helper()
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", conf.run)
	exec.RegisterInputFunc("knotc", conf.runInput)
	return knot.NewProvisioner(exec).WithOwnershipStore(owned).WithTenantZones(func(string) (bool, error) { return false, nil }), exec
}

// runInput answers knotc reading commands from its standard input, as the
// interactive client does: one answer line per command and exit 0 even when
// a command fails.
func (f *fakeConf) runInput(stdin string, args []string) (platform.CmdResult, error) {
	if len(args) != 0 {
		return platform.CmdResult{}, fmt.Errorf("knotc with arguments does not read its input: %v", args)
	}
	var out strings.Builder
	for line := range strings.Lines(stdin) {
		res, err := f.run(strings.Fields(line))
		if err != nil {
			return platform.CmdResult{}, err
		}
		if res.ExitCode != 0 {
			out.WriteString(strings.TrimSpace(res.Stdout+" "+res.Stderr) + "\n")
			continue
		}
		out.WriteString("OK\n")
	}
	return platform.CmdResult{Stdout: out.String()}, nil
}

// calls lists each knotc command, including those read from its standard
// input.
func calls(exec *platform.MockExecutor) []string {
	var out []string
	for _, h := range exec.History() {
		if len(h.Args) == 0 && h.Stdin != "" {
			for line := range strings.Lines(h.Stdin) {
				out = append(out, strings.TrimSpace(line))
			}
			continue
		}
		out = append(out, strings.Join(h.Args, " "))
	}
	return out
}

func mutations(exec *platform.MockExecutor) []string {
	var out []string
	for _, c := range calls(exec) {
		if strings.HasPrefix(c, "conf-set ") || strings.HasPrefix(c, "conf-unset ") {
			out = append(out, c)
		}
	}
	return out
}

func count(list []string, want string) int {
	n := 0
	for _, s := range list {
		if s == want {
			n++
		}
	}
	return n
}

func TestApplyClusterRendersPrimary(t *testing.T) {
	conf := newFakeConf()
	conf.addZone("example.com", nil)
	conf.addZone("legacy.example.com", map[string][]string{"template": {"default"}})
	owned := &memOwnership{}
	p, exec := newClusterProvisioner(t, conf, owned)

	res, got, err := p.ApplyCluster(t.Context(), primarySnapshot(pubID), []string{"example.com", "legacy.example.com", "new.example.com"}, dnscluster.OwnedObjects{})
	require.NoError(t, err)
	assert.True(t, res.Changed)
	assert.Empty(t, res.Conflicts)

	muts := mutations(exec)
	for _, want := range []string{
		"conf-set key[" + selfKey + "]",
		"conf-set key[" + selfKey + "].algorithm hmac-sha256",
		"conf-set key[" + selfKey + "].secret " + b64([]byte(keyBytes)),
		"conf-set remote[phc-notify-" + pubHex + "].address 192.0.2.20@853 2001:db8::20@853",
		"conf-set remote[phc-notify-" + pubHex + "].key " + selfKey,
		"conf-set remote[phc-notify-" + pubHex + "].tls on",
		"conf-set remote[phc-notify-" + pubHex + "].cert-key " + b64(pinA),
		"conf-set remote[phc-notify-" + pubHex + "].via 192.0.2.10 2001:db8::10",
		"conf-set acl[phc-xfr-" + pubHex + "].address 192.0.2.20 2001:db8::20",
		"conf-set acl[phc-xfr-" + pubHex + "].key " + selfKey,
		"conf-set acl[phc-xfr-" + pubHex + "].cert-key " + b64(pinA),
		"conf-set acl[phc-xfr-" + pubHex + "].protocol tls",
		"conf-set acl[phc-xfr-" + pubHex + "].action transfer",
		"conf-set template[phc-primary].notify phc-notify-" + pubHex,
		"conf-set template[phc-primary].acl phc-xfr-" + pubHex,
		"conf-set template[phc-primary].serial-policy unixtime",
		// Copied from template[default], or the shared default when unset.
		"conf-set template[phc-primary].storage /srv/knot",
		"conf-set template[phc-primary].file %s.zone",
		"conf-set template[phc-primary].journal-content changes",
		"conf-set template[phc-primary].semantic-checks off",
		"conf-set zone[example.com].template phc-primary",
		"conf-set zone[legacy.example.com].template phc-primary",
		"conf-set server.automatic-acl off",
	} {
		assert.Equal(t, 1, count(muts, want), want)
	}
	for _, m := range muts {
		assert.NotContains(t, m, "listen", "the listener belongs to the applier")
		assert.NotContains(t, m, "zone-max-size")
		assert.NotContains(t, m, "journal-max-usage")
		assert.NotContains(t, m, "new.example.com", "ensureZone binds zones it creates")
		assert.NotContains(t, m, "template[default]")
		assert.NotContains(t, m, "remote[backup]")
		assert.NotContains(t, m, "acl[ops]")
	}
	c := calls(exec)
	assert.Equal(t, 1, count(c, "conf-begin"))
	assert.Equal(t, 1, count(c, "conf-commit"))

	wantObjects := []string{"acl[phc-xfr-" + pubHex + "]", "key[" + selfKey + "]", "remote[phc-notify-" + pubHex + "]", "template[phc-primary]"}
	assert.Equal(t, wantObjects, got.Objects)
	assert.Equal(t, []string{"example.com", "legacy.example.com"}, got.PrimaryZones)
	assert.Empty(t, got.Pending)
	// Creation intent is durable before the commit, ownership after it.
	require.Len(t, owned.writes, 2)
	assert.Equal(t, wantObjects, owned.writes[0].Pending.Objects)
	assert.Equal(t, []string{"example.com", "legacy.example.com"}, owned.writes[0].Pending.PrimaryZones)
	assert.Empty(t, owned.writes[0].Objects)
	assert.Equal(t, got, owned.cur)
}

// Host bootstrap puts its rate limit on the default template of a static
// node. Knot allows global-module there alone and applies it to every zone,
// so phc-primary loses nothing and the node can publish. The cluster apply,
// unbind and finalize leave the setting where it is.
func TestClusterLeavesTheRateLimitOfStaticNodes(t *testing.T) {
	conf := newFakeConf()
	conf.state["template"]["default"]["global-module"] = []string{"mod-rrl/static"}
	conf.addZone("example.com", nil)
	owned := &memOwnership{}
	var muts []string
	step := func(run func(p *knot.Provisioner)) {
		p, exec := newClusterProvisioner(t, conf, owned)
		run(p)
		muts = append(muts, mutations(exec)...)
	}

	var first, second dnscluster.OwnedObjects
	step(func(p *knot.Provisioner) {
		var err error
		_, first, err = p.ApplyCluster(t.Context(), primarySnapshot(pubID, pub2ID), []string{"example.com"}, dnscluster.OwnedObjects{})
		require.NoError(t, err)
	})
	one := primarySnapshot(pubID)
	step(func(p *knot.Provisioner) {
		var err error
		_, second, err = p.ApplyCluster(t.Context(), one, []string{"example.com"}, first)
		require.NoError(t, err)
	})
	step(func(p *knot.Provisioner) { require.NoError(t, p.FinalizeCluster(t.Context(), one, second)) })
	step(func(p *knot.Provisioner) {
		_, _, err := p.ApplyCluster(t.Context(), publisherSnapshot("tenant.example"), nil, owned.cur)
		require.NoError(t, err)
	})

	require.NotEmpty(t, muts)
	for _, m := range muts {
		assert.NotContains(t, m, "mod-rrl")
		assert.NotContains(t, m, "global-module")
		assert.NotContains(t, m, "template[default]")
	}
	assert.Equal(t, []string{"mod-rrl/static"}, conf.state["template"]["default"]["global-module"])
}

// Tenant primaries move from template[default] to phc-primary, which
// carries only the settings bootstrap puts on the default. Anything else an
// operator set there, signing above all, would be lost on those zones, so
// the primary role is refused and nothing is rebound or created.
func TestApplyClusterRefusesPrimaryOnExtendedDefaultTemplate(t *testing.T) {
	for _, extra := range []map[string][]string{
		{"dnssec-signing": {"on"}},
		{"dnssec-signing": {"on"}, "dnssec-policy": {"ops"}},
		{"module": {"mod-synthrecord/ops"}},
		{"global-module": {"mod-rrl/ops"}},
		{"global-module": {"mod-rrl/static", "mod-cookies/ops"}},
		{"zonefile-sync": {"-1"}, "zonefile-load": {"difference"}, "journal-max-usage": {"100M"}},
	} {
		conf := newFakeConf()
		var names []string
		for item, v := range extra {
			conf.state["template"]["default"][item] = v
			names = append(names, item)
		}
		slices.Sort(names)
		t.Run(strings.Join(names, ","), func(t *testing.T) {
			conf.addZone("example.com", nil)
			owned := &memOwnership{}
			p, exec := newClusterProvisioner(t, conf, owned)
			_, _, err := p.ApplyCluster(t.Context(), primarySnapshot(pubID), []string{"example.com"}, dnscluster.OwnedObjects{})
			require.ErrorIs(t, err, dnscluster.ErrDefaultTemplate)
			assert.ErrorContains(t, err, strings.Join(names, ", "))
			assert.Empty(t, mutations(exec), "nothing is rebound or created")
			assert.Empty(t, owned.writes)
			assert.Empty(t, conf.state["zone"]["example.com"]["template"])
		})
	}

	t.Run("a publisher role is not affected", func(t *testing.T) {
		conf := newFakeConf()
		conf.state["template"]["default"]["dnssec-signing"] = []string{"on"}
		owned := &memOwnership{}
		p, exec := newClusterProvisioner(t, conf, owned)
		_, _, err := p.ApplyCluster(t.Context(), publisherSnapshot("tenant.example"), nil, dnscluster.OwnedObjects{})
		require.NoError(t, err)
		for _, m := range mutations(exec) {
			assert.NotContains(t, m, "dnssec", "signing is never copied into a secondary template")
		}
	})
}

func TestApplyClusterRendersPublisher(t *testing.T) {
	conf := newFakeConf()
	owned := &memOwnership{}
	p, exec := newClusterProvisioner(t, conf, owned)

	res, got, err := p.ApplyCluster(t.Context(), publisherSnapshot("example.net", "example.org"), nil, dnscluster.OwnedObjects{})
	require.NoError(t, err)
	assert.Equal(t, []string{"example.net", "example.org"}, res.Added)

	muts := mutations(exec)
	tmpl := "template[phc-sec-" + priHex + "]"
	for _, want := range []string{
		"conf-set remote[phc-master-" + priHex + "].address 198.51.100.5@853",
		"conf-set remote[phc-master-" + priHex + "].key " + priKey,
		"conf-set remote[phc-master-" + priHex + "].tls on",
		"conf-set remote[phc-master-" + priHex + "].cert-key " + b64(pinB),
		"conf-set remote[phc-master-" + priHex + "].via 192.0.2.10",
		"conf-set acl[phc-notify-" + priHex + "].address 198.51.100.5",
		"conf-set acl[phc-notify-" + priHex + "].action notify",
		"conf-set acl[phc-notify-" + priHex + "].protocol tls",
		"conf-set " + tmpl + ".master phc-master-" + priHex,
		"conf-set " + tmpl + ".acl phc-notify-" + priHex,
		"conf-set " + tmpl + ".storage /srv/knot",
		// A peer's zone cannot grow past the cap on this publisher.
		"conf-set " + tmpl + ".zone-max-size 67108864",
		"conf-set " + tmpl + ".journal-max-usage 67108864",
		"conf-set zone[example.net]",
		"conf-set zone[example.net].template phc-sec-" + priHex,
		"conf-set zone[example.org].template phc-sec-" + priHex,
	} {
		assert.Equal(t, 1, count(muts, want), want)
	}
	for _, c := range calls(exec) {
		assert.NotContains(t, c, "serial-policy")
		assert.NotContains(t, c, "dnssec-signing")
		assert.False(t, strings.HasPrefix(c, "zone-"), "no seeded SOA and no refresh inside the apply: %s", c)
	}
	assert.Equal(t, []string{"example.net", "example.org"}, got.SecondaryZones)

	// A secondary's effective template makes it secondary for CreateZone.
	created, err := p.CreateZone(t.Context(), "example.net")
	require.NoError(t, err)
	assert.False(t, created)
	for _, c := range calls(exec) {
		assert.NotContains(t, c, "SOA", "a secondary is never seeded")
	}
}

func TestApplyClusterRepairsSecondaryLimits(t *testing.T) {
	for _, tc := range []struct {
		name string
		next *dnscluster.Snapshot
	}{
		{"active", publisherSnapshot("example.net")},
		{"awaiting purge", &dnscluster.Snapshot{NodeID: selfID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := newFakeConf()
			owned := &memOwnership{}
			p, _ := newClusterProvisioner(t, conf, owned)
			_, first, err := p.ApplyCluster(t.Context(), publisherSnapshot("example.net"), nil, owned.cur)
			require.NoError(t, err)

			// A template from before the upgrade, with one setting overridden.
			const id = "phc-sec-" + priHex
			delete(conf.state["template"][id], "zone-max-size")
			conf.state["template"][id]["journal-max-usage"] = []string{"134217728"}
			p, exec := newClusterProvisioner(t, conf, owned)
			applied, err := p.ClusterPolicyApplied(t.Context(), tc.next, nil)
			require.NoError(t, err)
			assert.False(t, applied)

			res, second, err := p.ApplyCluster(t.Context(), tc.next, nil, first)
			require.NoError(t, err)
			assert.True(t, res.Changed)
			assert.Equal(t, first, second)
			assert.Equal(t, []string{
				"conf-unset template[" + id + "].journal-max-usage",
				"conf-set template[" + id + "].journal-max-usage 67108864",
				"conf-set template[" + id + "].zone-max-size 67108864",
			}, mutations(exec))
			res, _, err = p.ApplyCluster(t.Context(), tc.next, nil, second)
			require.NoError(t, err)
			assert.False(t, res.Changed)
			if len(tc.next.Upstreams) == 0 {
				assert.Equal(t, []string{"example.net"}, res.Removed)
				require.NoError(t, p.PurgeSecondary(t.Context(), "example.net", second))
				require.NoError(t, p.FinalizeCluster(t.Context(), tc.next, owned.cur))
				assert.NotContains(t, conf.state["template"], id)
			}
		})
	}
}

func TestApplyClusterRetriesLostSecondaryLimit(t *testing.T) {
	for _, item := range []string{"zone-max-size", "journal-max-usage"} {
		t.Run(item, func(t *testing.T) {
			conf := newFakeConf()
			owned := &memOwnership{}
			p, _ := newClusterProvisioner(t, conf, owned)
			_, first, err := p.ApplyCluster(t.Context(), publisherSnapshot("example.net"), nil, owned.cur)
			require.NoError(t, err)

			// The upstream has gone, but the zone keeps serving until purge.
			// Simulate a successful write that is absent from the readback.
			const id = "phc-sec-" + priHex
			delete(conf.state["template"][id], item)
			conf.fail = func(args []string) *platform.CmdResult {
				if args[0] == "conf-set" && args[1] == "template["+id+"]."+item {
					return &platform.CmdResult{Stdout: "OK"}
				}
				return nil
			}
			empty := &dnscluster.Snapshot{NodeID: selfID}
			_, _, err = p.ApplyCluster(t.Context(), empty, nil, first)
			require.ErrorContains(t, err, "changes left")
			assert.Equal(t, first, owned.cur)

			conf.fail = nil
			res, _, err := p.ApplyCluster(t.Context(), empty, nil, owned.cur)
			require.NoError(t, err)
			assert.True(t, res.Changed)
			assert.Equal(t, []string{"67108864"}, conf.state["template"][id][item])
			assert.Equal(t, []string{"example.net"}, res.Removed)
		})
	}
}

func TestApplyClusterRepairsRetainedSecondaryTemplate(t *testing.T) {
	conf := newFakeConf()
	owned := &memOwnership{}
	p, _ := newClusterProvisioner(t, conf, owned)
	_, first, err := p.ApplyCluster(t.Context(), publisherSnapshot(), nil, owned.cur)
	require.NoError(t, err)

	// Operator references keep an old upstream's template in use even
	// after the last cluster-managed zone has gone.
	const id = "phc-sec-" + priHex
	conf.addZone("one.example", map[string][]string{"template": {id}})
	conf.addZone("two.example", map[string][]string{"template": {id}})
	empty := &dnscluster.Snapshot{NodeID: selfID}
	require.NoError(t, p.FinalizeCluster(t.Context(), empty, first))
	require.Contains(t, conf.state["template"], id)
	delete(conf.state["template"][id], "zone-max-size")
	delete(conf.state["template"][id], "journal-max-usage")

	p, exec := newClusterProvisioner(t, conf, owned)
	res, got, err := p.ApplyCluster(t.Context(), empty, nil, owned.cur)
	require.NoError(t, err)
	assert.True(t, res.Changed)
	assert.Empty(t, got.SecondaryZones)
	assert.Equal(t, []string{
		"conf-set template[" + id + "].journal-max-usage 67108864",
		"conf-set template[" + id + "].zone-max-size 67108864",
	}, mutations(exec))
	res, _, err = p.ApplyCluster(t.Context(), empty, nil, got)
	require.NoError(t, err)
	assert.False(t, res.Changed)
}

func TestApplyClusterSecondaryLimitOverrides(t *testing.T) {
	for _, tc := range []struct {
		item, value string
		conflict    bool
	}{
		{"zone-max-size", "67108865", true},
		{"journal-max-usage", "128M", true},
		{"zone-max-size", "1G", true},
		{"journal-max-usage", "18446744073709551615K", true},
		{"zone-max-size", "invalid", true},
		{"journal-max-usage", "0", true},
		{"zone-max-size", "67108864", false},
		{"journal-max-usage", "32M", false},
		{"zone-max-size", "65536K", false},
	} {
		t.Run(tc.item+"-"+tc.value, func(t *testing.T) {
			conf := newFakeConf()
			owned := &memOwnership{}
			p, _ := newClusterProvisioner(t, conf, owned)
			s := publisherSnapshot("example.net", "example.org")
			_, first, err := p.ApplyCluster(t.Context(), s, nil, owned.cur)
			require.NoError(t, err)
			conf.state["zone"]["example.net"][tc.item] = []string{tc.value}

			p, exec := newClusterProvisioner(t, conf, owned)
			res, _, err := p.ApplyCluster(t.Context(), s, nil, first)
			require.NoError(t, err)
			if tc.conflict {
				assert.Equal(t, []dnscluster.Conflict{{Zone: "example.net", Reason: "zone overrides secondary size limits"}}, res.Conflicts)
			} else {
				assert.Empty(t, res.Conflicts)
			}
			applied, err := p.ClusterPolicyApplied(t.Context(), s, nil)
			require.NoError(t, err)
			assert.Equal(t, !tc.conflict, applied)
			assert.Empty(t, mutations(exec), "operator settings must survive")
		})
	}
}

func TestApplyClusterRechecksSecondaryLimitsAfterCommit(t *testing.T) {
	conf := newFakeConf()
	owned := &memOwnership{}
	p, _ := newClusterProvisioner(t, conf, owned)
	s := publisherSnapshot("example.net")
	conf.fail = func(args []string) *platform.CmdResult {
		if args[0] == "conf-read" && args[1] == "zone" {
			// An operator changed the zone between commit and readback.
			if zone := conf.state["zone"]["example.net"]; zone != nil {
				zone["zone-max-size"] = []string{"134217728"}
			}
		}
		return nil
	}
	_, _, err := p.ApplyCluster(t.Context(), s, nil, owned.cur)
	require.ErrorContains(t, err, "conflicts changed")
	conf.fail = nil
	res, _, err := p.ApplyCluster(t.Context(), s, nil, owned.cur)
	require.NoError(t, err)
	assert.Equal(t, []dnscluster.Conflict{{Zone: "example.net", Reason: "zone overrides secondary size limits"}}, res.Conflicts)
	assert.Empty(t, owned.cur.Pending)
}

func TestApplyClusterIdenticalSecondApplyIsNoop(t *testing.T) {
	for name, snap := range map[string]func() *dnscluster.Snapshot{
		"primary":   func() *dnscluster.Snapshot { return primarySnapshot(pubID, pub2ID) },
		"publisher": func() *dnscluster.Snapshot { return publisherSnapshot("example.net") },
		"staged":    func() *dnscluster.Snapshot { return publisherSnapshot() },
	} {
		t.Run(name, func(t *testing.T) {
			conf := newFakeConf()
			conf.addZone("example.com", nil)
			owned := &memOwnership{}
			p, _ := newClusterProvisioner(t, conf, owned)
			_, first, err := p.ApplyCluster(t.Context(), snap(), []string{"example.com"}, dnscluster.OwnedObjects{})
			require.NoError(t, err)

			p2, exec := newClusterProvisioner(t, conf, owned)
			res, second, err := p2.ApplyCluster(t.Context(), snap(), []string{"example.com"}, first)
			require.NoError(t, err)
			assert.False(t, res.Changed)
			assert.Equal(t, first, second)
			assert.NotContains(t, calls(exec), "conf-begin")
		})
	}
}

// An upstream staged before any of its zones is confirmed creates its key,
// remote, ACL and template once, binds no zone, and leaves cleanly.
func TestApplyClusterStagedUpstreamWithoutZones(t *testing.T) {
	conf := newFakeConf()
	owned := &memOwnership{}
	p, exec := newClusterProvisioner(t, conf, owned)
	res, first, err := p.ApplyCluster(t.Context(), publisherSnapshot(), nil, dnscluster.OwnedObjects{})
	require.NoError(t, err)
	assert.True(t, res.Changed)
	assert.Empty(t, res.Added)
	assert.Empty(t, first.SecondaryZones)
	tmpl := "phc-sec-" + priHex
	assert.ElementsMatch(t, []string{
		"key[" + priKey + "]", "remote[phc-master-" + priHex + "]", "acl[phc-notify-" + priHex + "]", "template[" + tmpl + "]",
	}, first.Objects)
	for _, c := range mutations(exec) {
		assert.False(t, strings.HasPrefix(c, "conf-set zone["), "no zone is bound: %s", c)
	}
	assert.Equal(t, []string{"phc-master-" + priHex}, conf.state["template"][tmpl]["master"])

	// Finalize keeps every object the snapshot still needs.
	p, exec = newClusterProvisioner(t, conf, owned)
	require.NoError(t, p.FinalizeCluster(t.Context(), publisherSnapshot(), first))
	assert.NotContains(t, calls(exec), "conf-begin")

	// The upstream goes away: every object it created is removed.
	empty := &dnscluster.Snapshot{NodeID: selfID}
	p, _ = newClusterProvisioner(t, conf, owned)
	_, second, err := p.ApplyCluster(t.Context(), empty, nil, owned.cur)
	require.NoError(t, err)
	p, _ = newClusterProvisioner(t, conf, owned)
	require.NoError(t, p.FinalizeCluster(t.Context(), empty, second))
	assert.Empty(t, owned.cur.Objects)
	assert.Empty(t, conf.state["key"])
	assert.NotContains(t, conf.state["template"], tmpl)
	assert.NotContains(t, conf.state["remote"], "phc-master-"+priHex)
	assert.NotContains(t, conf.state["acl"], "phc-notify-"+priHex)
}

func TestApplyClusterRemovedPeerRevokedThenFinalized(t *testing.T) {
	conf := newFakeConf()
	owned := &memOwnership{}
	p, _ := newClusterProvisioner(t, conf, owned)
	_, first, err := p.ApplyCluster(t.Context(), primarySnapshot(pubID, pub2ID), nil, dnscluster.OwnedObjects{})
	require.NoError(t, err)

	p, exec := newClusterProvisioner(t, conf, owned)
	one := primarySnapshot(pubID)
	_, second, err := p.ApplyCluster(t.Context(), one, nil, first)
	require.NoError(t, err)
	muts := mutations(exec)
	assert.Contains(t, muts, "conf-unset template[phc-primary].acl")
	assert.Contains(t, muts, "conf-set template[phc-primary].acl phc-xfr-"+pubHex)
	assert.Equal(t, []string{"phc-xfr-" + pubHex}, conf.state["template"]["phc-primary"]["acl"], "the removed peer has no transfer access")
	assert.Equal(t, []string{"phc-notify-" + pubHex}, conf.state["template"]["phc-primary"]["notify"])
	assert.Contains(t, conf.state["acl"], "phc-xfr-"+pub2Hex, "objects stay until the firewall revokes the peer")
	assert.Contains(t, second.Objects, "acl[phc-xfr-"+pub2Hex+"]")

	p, exec = newClusterProvisioner(t, conf, owned)
	require.NoError(t, p.FinalizeCluster(t.Context(), one, second))
	assert.ElementsMatch(t, []string{"conf-unset acl[phc-xfr-" + pub2Hex + "]", "conf-unset remote[phc-notify-" + pub2Hex + "]"}, mutations(exec))
	assert.NotContains(t, conf.state["acl"], "phc-xfr-"+pub2Hex)
	assert.NotContains(t, owned.cur.Objects, "acl[phc-xfr-"+pub2Hex+"]")
	assert.Contains(t, conf.state["remote"], "backup")
	assert.Contains(t, conf.state["acl"], "ops")
	assert.Contains(t, conf.state["template"], "default")

	// Nothing left to remove: no transaction.
	p, exec = newClusterProvisioner(t, conf, owned)
	require.NoError(t, p.FinalizeCluster(t.Context(), one, owned.cur))
	assert.NotContains(t, calls(exec), "conf-begin")
}

func TestApplyClusterLocalTenantPrimaryConflict(t *testing.T) {
	conf := newFakeConf()
	conf.addZone("example.com", nil)
	owned := &memOwnership{}
	p, _ := newClusterProvisioner(t, conf, owned)
	_, first, err := p.ApplyCluster(t.Context(), primarySnapshot(pubID), []string{"example.com"}, dnscluster.OwnedObjects{})
	require.NoError(t, err)

	// The panel asks for example.com as a secondary of another primary and
	// no longer gives this node a primary role.
	snap := publisherSnapshot("example.com", "example.net")
	p, _ = newClusterProvisioner(t, conf, owned)
	res, second, err := p.ApplyCluster(t.Context(), snap, []string{"example.com"}, first)
	require.NoError(t, err)
	assert.Equal(t, []dnscluster.Conflict{{Zone: "example.com", Reason: "local tenant primary"}}, res.Conflicts)
	assert.Equal(t, []string{"example.net"}, res.Added)
	assert.Equal(t, []string{"phc-primary"}, conf.state["zone"]["example.com"]["template"])
	assert.Equal(t, []string{"example.com"}, second.PrimaryZones)

	p, _ = newClusterProvisioner(t, conf, owned)
	require.NoError(t, p.FinalizeCluster(t.Context(), snap, second))
	for _, kept := range []string{"template", "acl", "remote", "key"} {
		assert.NotEmpty(t, conf.state[kept], kept)
	}
	assert.Contains(t, conf.state["template"], "phc-primary")
	assert.Contains(t, conf.state["acl"], "phc-xfr-"+pubHex, "the conflict keeps the ACLs its primary role uses")
	assert.Contains(t, conf.state["key"], selfKey)
}

func TestApplyClusterZoneConflicts(t *testing.T) {
	conf := newFakeConf()
	conf.addZone("unmanaged.example", nil)
	conf.addZone("operator.example", map[string][]string{"template": {"ops"}})
	conf.addZone("override.example", map[string][]string{"acl": {"ops"}})
	conf.state["template"]["ops"] = map[string][]string{}
	owned := &memOwnership{}
	p, exec := newClusterProvisioner(t, conf, owned)

	snap := primarySnapshot(pubID)
	pub := publisherSnapshot("unmanaged.example")
	snap.Keys[priKey] = pub.Keys[priKey]
	snap.Peers[priID] = pub.Peers[priID]
	snap.Upstreams, snap.Secondaries = pub.Upstreams, pub.Secondaries
	res, got, err := p.ApplyCluster(t.Context(), snap, []string{"operator.example", "override.example"}, dnscluster.OwnedObjects{})
	require.NoError(t, err)
	assert.Equal(t, []dnscluster.Conflict{
		{Zone: "operator.example", Reason: "zone uses operator template"},
		{Zone: "override.example", Reason: "zone uses operator template"},
		{Zone: "unmanaged.example", Reason: "unmanaged zone exists"},
	}, res.Conflicts)
	for _, m := range mutations(exec) {
		assert.NotContains(t, m, "zone[")
	}
	assert.Empty(t, got.PrimaryZones)
	assert.Empty(t, got.SecondaryZones)
}

func TestApplyClusterRemovesOnlyAgentOwnedZoneOverrides(t *testing.T) {
	conf := newFakeConf()
	owned := &memOwnership{}
	p, _ := newClusterProvisioner(t, conf, owned)
	_, first, err := p.ApplyCluster(t.Context(), primarySnapshot(pubID), nil, dnscluster.OwnedObjects{})
	require.NoError(t, err)

	conf.addZone("example.com", map[string][]string{"acl": {"phc-xfr-" + pubHex}, "notify": {"phc-notify-" + pubHex}})
	p, exec := newClusterProvisioner(t, conf, owned)
	res, _, err := p.ApplyCluster(t.Context(), primarySnapshot(pubID), []string{"example.com"}, first)
	require.NoError(t, err)
	assert.Empty(t, res.Conflicts)
	assert.Equal(t, []string{
		"conf-unset zone[example.com].acl",
		"conf-unset zone[example.com].notify",
		"conf-set zone[example.com].template phc-primary",
	}, mutations(exec))
}

func TestApplyClusterUnbindsOnlyZonesItBound(t *testing.T) {
	conf := newFakeConf()
	conf.addZone("example.com", nil)
	conf.addZone("other.example", map[string][]string{"template": {"default"}})
	owned := &memOwnership{}
	p, _ := newClusterProvisioner(t, conf, owned)
	_, first, err := p.ApplyCluster(t.Context(), primarySnapshot(pubID), []string{"example.com"}, dnscluster.OwnedObjects{})
	require.NoError(t, err)

	empty := &dnscluster.Snapshot{NodeID: selfID}
	p, exec := newClusterProvisioner(t, conf, owned)
	_, second, err := p.ApplyCluster(t.Context(), empty, []string{"example.com"}, first)
	require.NoError(t, err)
	assert.Equal(t, []string{"conf-unset zone[example.com].template"}, mutations(exec))
	assert.Equal(t, []string{"default"}, conf.state["zone"]["other.example"]["template"])
	assert.Empty(t, second.PrimaryZones)

	p, _ = newClusterProvisioner(t, conf, owned)
	require.NoError(t, p.FinalizeCluster(t.Context(), empty, second))
	assert.Empty(t, owned.cur.Objects)
	assert.Empty(t, conf.state["key"])
	assert.NotContains(t, conf.state["template"], "phc-primary")
}

func TestApplyClusterErrorAbortsAndKeepsOwnership(t *testing.T) {
	conf := newFakeConf()
	conf.fail = func(args []string) *platform.CmdResult {
		if args[0] == "conf-set" && strings.HasPrefix(args[1], "acl[") {
			return &platform.CmdResult{ExitCode: 1, Stdout: "error: (invalid value)"}
		}
		return nil
	}
	start := dnscluster.OwnedObjects{ObjectSet: dnscluster.ObjectSet{SecondaryZones: []string{"old.example"}}}
	conf.addZone("old.example", map[string][]string{"template": {"phc-sec-x"}})
	owned := &memOwnership{cur: start}
	p, exec := newClusterProvisioner(t, conf, owned)
	_, got, err := p.ApplyCluster(t.Context(), primarySnapshot(pubID), nil, start)
	require.Error(t, err)
	assert.Equal(t, start, got)
	assert.Equal(t, start, owned.cur, "pending intent is cleared after a clean abort")
	c := calls(exec)
	assert.Equal(t, "conf-abort", c[len(c)-1])
	assert.Empty(t, conf.state["key"])
}

func TestApplyClusterNeverExposesTSIGSecrets(t *testing.T) {
	secret := b64([]byte(keyBytes))
	for _, step := range []string{"conf-set", "conf-commit"} {
		t.Run(step, func(t *testing.T) {
			var logs bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })

			conf := newFakeConf()
			conf.fail = func(args []string) *platform.CmdResult {
				if args[0] == step && (step == "conf-commit" || strings.HasSuffix(args[1], ".secret")) {
					return &platform.CmdResult{
						ExitCode: 1,
						Stdout:   "error: (invalid data) key[" + selfKey + "].secret = " + secret,
						Stderr:   "invalid secret: " + secret,
					}
				}
				return nil
			}
			p, exec := newClusterProvisioner(t, conf, &memOwnership{})
			_, _, err := p.ApplyCluster(t.Context(), primarySnapshot(pubID), nil, dnscluster.OwnedObjects{})
			require.Error(t, err)
			assert.NotContains(t, err.Error(), secret)
			if step == "conf-set" {
				assert.ErrorContains(t, err, "did not acknowledge")
			} else {
				assert.ErrorContains(t, err, "exit 1")
			}
			assert.NotContains(t, logs.String(), secret)
			for _, h := range exec.History() {
				for _, arg := range h.Args {
					assert.False(t, strings.Contains(arg, secret), "TSIG value reached argv")
				}
			}
			assert.Equal(t, "conf-abort", calls(exec)[len(exec.History())-1])
		})
	}

	// A failed key read must not echo the confdb secrets either.
	conf := newFakeConf()
	conf.fail = func(args []string) *platform.CmdResult {
		if args[0] == "conf-read" && args[1] == "key" {
			return &platform.CmdResult{ExitCode: 1, Stdout: "key[x].secret = " + secret}
		}
		return nil
	}
	p, _ := newClusterProvisioner(t, conf, &memOwnership{})
	_, _, err := p.ApplyCluster(t.Context(), primarySnapshot(pubID), nil, dnscluster.OwnedObjects{})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), secret)
}

// A TSIG secret never appears on a command line, where other processes on
// the host can read it, nor in a knotc history file: it goes to knotc on its
// standard input with HOME pointing nowhere.
func TestApplyClusterPassesTSIGSecretsOnStdin(t *testing.T) {
	secret := b64([]byte(keyBytes))
	conf := newFakeConf()
	p, exec := newClusterProvisioner(t, conf, &memOwnership{})
	_, _, err := p.ApplyCluster(t.Context(), primarySnapshot(pubID), nil, dnscluster.OwnedObjects{})
	require.NoError(t, err)

	var viaStdin int
	for _, h := range exec.History() {
		for _, a := range h.Args {
			assert.NotContains(t, a, secret, "secret on the command line: %v", h.Args)
		}
		if strings.Contains(h.Stdin, secret) {
			viaStdin++
			assert.Empty(t, h.Args)
			assert.Equal(t, "conf-set key["+selfKey+"].secret "+secret+"\n", h.Stdin)
			assert.Contains(t, h.Env, "HOME=/dev/null")
		}
	}
	assert.Equal(t, 1, viaStdin)
	assert.Equal(t, []string{"hmac-sha256"}, conf.state["key"][selfKey]["algorithm"])
	assert.Equal(t, []string{secret}, conf.state["key"][selfKey]["secret"])
}

func TestApplyClusterRejectsUnownedPrefixCollision(t *testing.T) {
	conf := newFakeConf()
	conf.state["acl"]["phc-xfr-"+pubHex] = map[string][]string{"action": {"transfer"}}
	p, exec := newClusterProvisioner(t, conf, &memOwnership{})
	_, _, err := p.ApplyCluster(t.Context(), primarySnapshot(pubID), nil, dnscluster.OwnedObjects{})
	require.ErrorIs(t, err, knot.ErrUnownedObject)
	assert.NotContains(t, calls(exec), "conf-begin")
}

func TestApplyClusterRecoversPendingIntent(t *testing.T) {
	conf := newFakeConf()
	owned := &memOwnership{}
	p, _ := newClusterProvisioner(t, conf, owned)
	_, first, err := p.ApplyCluster(t.Context(), primarySnapshot(pubID), nil, dnscluster.OwnedObjects{})
	require.NoError(t, err)

	// A crash after commit left the objects pending, plus a zone whose
	// creation never committed.
	crashed := dnscluster.OwnedObjects{Pending: dnscluster.ObjectSet{Objects: first.Objects, SecondaryZones: []string{"lost.example"}}}
	owned.cur = crashed
	p, exec := newClusterProvisioner(t, conf, owned)
	res, got, err := p.ApplyCluster(t.Context(), primarySnapshot(pubID), nil, crashed)
	require.NoError(t, err)
	assert.False(t, res.Changed)
	assert.NotContains(t, calls(exec), "conf-begin")
	assert.Equal(t, first, got)
	assert.Equal(t, first, owned.cur)
}

func TestApplyClusterRechecksDurableOwnership(t *testing.T) {
	conf := newFakeConf()
	owned := &memOwnership{cur: dnscluster.OwnedObjects{ObjectSet: dnscluster.ObjectSet{SecondaryZones: []string{"example.net"}}}}
	p, exec := newClusterProvisioner(t, conf, owned)
	_, _, err := p.ApplyCluster(t.Context(), primarySnapshot(pubID), nil, dnscluster.OwnedObjects{})
	require.ErrorIs(t, err, knot.ErrOwnershipChanged)
	require.ErrorIs(t, p.PurgeSecondary(t.Context(), "example.net", dnscluster.OwnedObjects{}), knot.ErrOwnershipChanged)
	require.ErrorIs(t, p.FinalizeCluster(t.Context(), primarySnapshot(pubID), dnscluster.OwnedObjects{}), knot.ErrOwnershipChanged)
	assert.NotContains(t, calls(exec), "conf-begin")

	_, _, err = knot.NewProvisioner(exec).ApplyCluster(t.Context(), primarySnapshot(pubID), nil, dnscluster.OwnedObjects{})
	require.ErrorIs(t, err, knot.ErrNoOwnershipStore)
}

func TestPurgeSecondary(t *testing.T) {
	setup := func(t *testing.T) (*fakeConf, *memOwnership, dnscluster.OwnedObjects) {
		conf := newFakeConf()
		owned := &memOwnership{}
		p, _ := newClusterProvisioner(t, conf, owned)
		_, got, err := p.ApplyCluster(t.Context(), publisherSnapshot("example.net"), nil, dnscluster.OwnedObjects{})
		require.NoError(t, err)
		return conf, owned, got
	}

	t.Run("purges and removes the exact zone", func(t *testing.T) {
		conf, owned, got := setup(t)
		p, exec := newClusterProvisioner(t, conf, owned)
		require.NoError(t, p.PurgeSecondary(t.Context(), "example.net", got))
		c := calls(exec)
		i := slices.Index(c, "-b zone-freeze example.net.")
		require.GreaterOrEqual(t, i, 0)
		// The zone stays frozen until it is gone, or a refresh would
		// write its file again.
		assert.Equal(t, []string{
			"conf-begin",
			"-b zone-freeze example.net.",
			"-f -b zone-purge example.net. +expire +zonefile +journal +timers",
			"conf-unset zone[example.net]",
			"conf-commit",
		}, c[i-1:])
		assert.NotContains(t, conf.state["zone"], "example.net")
		assert.Empty(t, owned.cur.SecondaryZones)
		assert.Empty(t, owned.cur.Purging)
		assert.Equal(t, []string{"example.net"}, owned.writes[len(owned.writes)-2].Purging, "purge intent precedes the purge")

		// A retry after the configuration is gone only drops ownership.
		owned.cur.SecondaryZones = []string{"example.net"}
		p, exec = newClusterProvisioner(t, conf, owned)
		require.NoError(t, p.PurgeSecondary(t.Context(), "example.net", owned.cur))
		assert.NotContains(t, strings.Join(calls(exec), "\n"), "zone-purge")
		assert.Empty(t, owned.cur.SecondaryZones)
	})

	t.Run("thaws the zone when removal fails", func(t *testing.T) {
		conf, owned, got := setup(t)
		conf.fail = func(args []string) *platform.CmdResult {
			if args[0] == "-f" {
				return &platform.CmdResult{ExitCode: 1, Stdout: "error: (operation failed)"}
			}
			return nil
		}
		p, exec := newClusterProvisioner(t, conf, owned)
		require.Error(t, p.PurgeSecondary(t.Context(), "example.net", got))
		c := calls(exec)
		assert.Equal(t, []string{"conf-abort", "-b zone-thaw example.net."}, c[len(c)-2:])
		assert.Contains(t, conf.state["zone"], "example.net")
		assert.Equal(t, []string{"example.net"}, owned.cur.Purging, "the purge is retried")
		assert.Equal(t, []string{"example.net"}, owned.cur.SecondaryZones)
	})

	t.Run("refuses zones it must not purge", func(t *testing.T) {
		conf, owned, got := setup(t)
		conf.addZone("primary.example", map[string][]string{"template": {"phc-primary"}})
		bound := got
		bound.SecondaryZones = append(slices.Clone(got.SecondaryZones), "primary.example")
		owned.cur = bound
		for _, tc := range []struct {
			zone   string
			owned  dnscluster.OwnedObjects
			tenant bool
		}{
			{zone: "other.example", owned: bound},
			{zone: "primary.example", owned: bound},
			{zone: "example.net", owned: bound, tenant: true},
		} {
			p, exec := newClusterProvisioner(t, conf, owned)
			p.WithTenantZones(func(z string) (bool, error) { return tc.tenant && z == tc.zone, nil })
			require.ErrorIs(t, p.PurgeSecondary(t.Context(), tc.zone, tc.owned), knot.ErrNotOwnedSecondary, tc.zone)
			assert.NotContains(t, strings.Join(calls(exec), "\n"), "zone-purge", tc.zone)
		}
		assert.Contains(t, conf.state["zone"], "example.net")
	})
}

func TestApplyClusterReportsRemovedSecondaries(t *testing.T) {
	conf := newFakeConf()
	owned := &memOwnership{}
	p, _ := newClusterProvisioner(t, conf, owned)
	_, first, err := p.ApplyCluster(t.Context(), publisherSnapshot("example.net", "example.org"), nil, dnscluster.OwnedObjects{})
	require.NoError(t, err)

	p, exec := newClusterProvisioner(t, conf, owned)
	res, second, err := p.ApplyCluster(t.Context(), publisherSnapshot("example.org"), nil, first)
	require.NoError(t, err)
	assert.Equal(t, []string{"example.net"}, res.Removed)
	assert.False(t, res.Changed)
	assert.NotContains(t, calls(exec), "conf-begin", "a removed secondary keeps serving until its purge")
	assert.Equal(t, first, second)
}

func TestRefreshZone(t *testing.T) {
	exec := newMockExecutor()
	require.NoError(t, knot.NewProvisioner(exec).RefreshZone(t.Context(), "example.net"))
	assert.Equal(t, []string{"zone-refresh example.net."}, calls(exec))
	require.Error(t, knot.NewProvisioner(exec).RefreshZone(t.Context(), "bad zone"))
}

func TestCreateZoneBindsPrimaryTemplate(t *testing.T) {
	t.Run("new zone in the same transaction", func(t *testing.T) {
		exec := newMockExecutor()
		p := knot.NewProvisioner(exec).WithPrimaryTemplate(func() (string, error) { return "phc-primary", nil })
		created, err := p.CreateZone(t.Context(), "example.com")
		require.NoError(t, err)
		require.True(t, created)
		c := calls(exec)
		i := slices.Index(c, "conf-set zone[example.com]")
		require.Positive(t, i)
		assert.Equal(t, []string{"conf-begin", "conf-set zone[example.com]", "conf-set zone[example.com].template phc-primary", "conf-commit"}, c[i-1:i+3])
	})

	t.Run("no template leaves the default", func(t *testing.T) {
		exec := newMockExecutor()
		p := knot.NewProvisioner(exec).WithPrimaryTemplate(func() (string, error) { return "", nil })
		_, err := p.CreateZone(t.Context(), "example.com")
		require.NoError(t, err)
		assert.NotContains(t, strings.Join(calls(exec), "\n"), ".template")
	})

	t.Run("callback failure fails the zone", func(t *testing.T) {
		exec := newMockExecutor()
		p := knot.NewProvisioner(exec).WithPrimaryTemplate(func() (string, error) { return "", errors.New("state unreadable") })
		_, err := p.CreateZone(t.Context(), "example.com")
		require.ErrorContains(t, err, "state unreadable")
		assert.Contains(t, calls(exec), "conf-abort")
	})

	for _, tc := range []struct {
		name, current string
		bind          bool
	}{
		{"existing zone on the implicit default", "", true},
		{"existing zone on the default", "default", true},
		{"existing zone on an operator template", "ops", false},
		{"existing zone already bound", "phc-primary", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := newFakeConf()
			items := map[string][]string{}
			if tc.current != "" {
				items["template"] = []string{tc.current}
			}
			conf.addZone("example.com", items)
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
				if args[0] == "zone-read" {
					return platform.CmdResult{Stdout: "example.com. 3600 SOA example.com. hostmaster.example.com. 7 3600 600 1209600 60"}, nil
				}
				return conf.run(args)
			})
			p := knot.NewProvisioner(exec).WithPrimaryTemplate(func() (string, error) { return "phc-primary", nil })
			_, err := p.CreateZone(t.Context(), "example.com")
			require.NoError(t, err)
			if tc.bind {
				assert.Equal(t, []string{"conf-set zone[example.com].template phc-primary"}, mutations(exec))
			} else {
				assert.Empty(t, mutations(exec))
			}
		})
	}
}

func TestApplyClusterKeepsZoneNewerThanManagedList(t *testing.T) {
	conf := newFakeConf()
	owned := &memOwnership{}
	p, _ := newClusterProvisioner(t, conf, owned)
	_, first, err := p.ApplyCluster(t.Context(), primarySnapshot(pubID), nil, dnscluster.OwnedObjects{})
	require.NoError(t, err)

	// ensureZone bound a new tenant zone after the caller read its list.
	conf.addZone("new.example.com", map[string][]string{"template": {"phc-primary"}})
	p, exec := newClusterProvisioner(t, conf, owned)
	_, _, err = p.ApplyCluster(t.Context(), primarySnapshot(pubID), nil, first)
	require.NoError(t, err)
	assert.Empty(t, mutations(exec))

	// Without the primary role it is unbound like the recorded ones.
	p, exec = newClusterProvisioner(t, conf, owned)
	_, _, err = p.ApplyCluster(t.Context(), &dnscluster.Snapshot{NodeID: selfID}, nil, owned.cur)
	require.NoError(t, err)
	assert.Equal(t, []string{"conf-unset zone[new.example.com].template"}, mutations(exec))
}

func TestFinalizeClusterKeepsObjectsOperatorsReference(t *testing.T) {
	conf := newFakeConf()
	owned := &memOwnership{}
	p, _ := newClusterProvisioner(t, conf, owned)
	_, first, err := p.ApplyCluster(t.Context(), primarySnapshot(pubID, pub2ID), nil, dnscluster.OwnedObjects{})
	require.NoError(t, err)
	conf.state["remotes"] = map[string]map[string][]string{"group": {"remote": {"backup", "phc-notify-" + pub2Hex}}}

	one := primarySnapshot(pubID)
	p, _ = newClusterProvisioner(t, conf, owned)
	_, second, err := p.ApplyCluster(t.Context(), one, nil, first)
	require.NoError(t, err)
	p, exec := newClusterProvisioner(t, conf, owned)
	require.NoError(t, p.FinalizeCluster(t.Context(), one, second))
	// Knot would refuse the commit and, on 3.4, keep the transaction open.
	assert.Equal(t, []string{"conf-unset acl[phc-xfr-" + pub2Hex + "]"}, mutations(exec))
	assert.Contains(t, owned.cur.Objects, "remote[phc-notify-"+pub2Hex+"]")
}

// A conf-read that fails for any reason but absence is unknown state: the
// zone must not be seeded as a primary nor have its template replaced.
func TestCreateZoneFailsClosedOnUnreadableConfiguration(t *testing.T) {
	for _, tc := range []struct{ zone, failing string }{
		{"example.net", "zone[example.net].template"},              // cluster secondary: master is on its template
		{"example.net", "template[phc-sec-" + priHex + "].master"}, // cluster secondary
		{"example.com", "zone[example.com].template"},              // primary on an operator template
	} {
		failing := tc.failing
		t.Run(failing, func(t *testing.T) {
			conf := newFakeConf()
			conf.addZone("example.net", map[string][]string{"template": {"phc-sec-" + priHex}})
			conf.state["template"]["phc-sec-"+priHex] = map[string][]string{"master": {"phc-master-" + priHex}}
			conf.addZone("example.com", map[string][]string{"template": {"ops"}})
			conf.state["template"]["ops"] = map[string][]string{}
			conf.fail = func(args []string) *platform.CmdResult {
				if args[0] == "conf-read" && args[1] == failing {
					return &platform.CmdResult{ExitCode: 1, Stdout: "error: failed to connect to socket"}
				}
				return nil
			}
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
				if args[0] == "zone-read" {
					return platform.CmdResult{Stdout: "example.com. 3600 SOA example.com. hostmaster.example.com. 7 3600 600 1209600 60"}, nil
				}
				return conf.run(args)
			})
			p := knot.NewProvisioner(exec).WithPrimaryTemplate(func() (string, error) { return "phc-primary", nil })
			_, err := p.CreateZone(t.Context(), tc.zone)
			require.ErrorContains(t, err, "failed to connect to socket")
			for _, c := range calls(exec) {
				assert.False(t, strings.HasPrefix(c, "zone-"), "no SOA read or seed: %s", c)
			}
			assert.Empty(t, mutations(exec), "no template replaced")
		})
	}
}

func TestApplyClusterRecordsZoneBoundByEnsureZone(t *testing.T) {
	conf := newFakeConf()
	owned := &memOwnership{}
	p, _ := newClusterProvisioner(t, conf, owned)
	_, first, err := p.ApplyCluster(t.Context(), primarySnapshot(pubID), nil, dnscluster.OwnedObjects{})
	require.NoError(t, err)

	// ensureZone binds a new tenant zone; the next apply changes nothing
	// in Knot but records the binding.
	conf.addZone("new.example.com", map[string][]string{"template": {"phc-primary"}})
	p, exec := newClusterProvisioner(t, conf, owned)
	res, second, err := p.ApplyCluster(t.Context(), primarySnapshot(pubID), []string{"new.example.com"}, first)
	require.NoError(t, err)
	assert.False(t, res.Changed)
	assert.NotContains(t, calls(exec), "conf-begin")
	assert.Equal(t, []string{"new.example.com"}, second.PrimaryZones)
	assert.Equal(t, second, owned.cur)

	// It is unbound when it leaves management, with the role still on.
	p, exec = newClusterProvisioner(t, conf, owned)
	_, third, err := p.ApplyCluster(t.Context(), primarySnapshot(pubID), nil, second)
	require.NoError(t, err)
	assert.Equal(t, []string{"conf-unset zone[new.example.com].template"}, mutations(exec))
	assert.Empty(t, third.PrimaryZones)
}

func TestClusterPolicyAppliedOnlyReads(t *testing.T) {
	conf := newFakeConf()
	conf.addZone("example.com", nil)
	owned := &memOwnership{}
	p, exec := newClusterProvisioner(t, conf, owned)
	managed := []string{"example.com"}

	applied, err := p.ClusterPolicyApplied(t.Context(), primarySnapshot(pubID), managed)
	require.NoError(t, err)
	assert.False(t, applied, "old policy: nothing applied yet")

	_, _, err = p.ApplyCluster(t.Context(), primarySnapshot(pubID), managed, dnscluster.OwnedObjects{})
	require.NoError(t, err)
	applied, err = p.ClusterPolicyApplied(t.Context(), primarySnapshot(pubID), managed)
	require.NoError(t, err)
	assert.True(t, applied, "new policy in force")
	applied, err = p.ClusterPolicyApplied(t.Context(), primarySnapshot(), managed)
	require.NoError(t, err)
	assert.False(t, applied, "the publisher is still admitted: revocation not in force")

	// A commit that reported failure but went through still counts as new.
	conf.fail = func(args []string) *platform.CmdResult {
		switch {
		case args[0] == "conf-commit":
			conf.state, conf.txn = conf.txn, nil
			return &platform.CmdResult{ExitCode: 1, Stdout: "error: (reload failed)"}
		case args[0] == "conf-abort" && conf.txn == nil:
			return &platform.CmdResult{ExitCode: 1, Stdout: "error: (no active transaction)"}
		}
		return nil
	}
	_, _, err = p.ApplyCluster(t.Context(), primarySnapshot(), managed, owned.cur)
	require.Error(t, err)
	conf.fail = nil
	applied, err = p.ClusterPolicyApplied(t.Context(), primarySnapshot(), managed)
	require.NoError(t, err)
	assert.True(t, applied, "a commit that went through despite its error is the new policy")

	conf.fail = func(args []string) *platform.CmdResult {
		if args[0] == "conf-read" && args[1] == "remote" {
			return &platform.CmdResult{ExitCode: 1, Stdout: "error: (connection refused)"}
		}
		return nil
	}
	_, err = p.ClusterPolicyApplied(t.Context(), primarySnapshot(), managed)
	assert.Error(t, err, "unreadable means unknown")

	before, begins := len(mutations(exec)), count(calls(exec), "conf-begin")
	conf.fail = nil
	_, err = p.ClusterPolicyApplied(t.Context(), primarySnapshot(pubID), managed)
	require.NoError(t, err)
	assert.Len(t, mutations(exec), before, "the check never writes")
	assert.Equal(t, begins, count(calls(exec), "conf-begin"), "nor opens a transaction")
}
