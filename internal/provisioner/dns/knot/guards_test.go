package knot_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
	"github.com/pidginhost/phpanel-server-agent/internal/knotctl"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
)

const (
	ownedSecondary = "sec.example.net"
	managedPrimary = "pri.example.com"
	boundPrimary   = "new.example.com" // bound to phc-primary, not yet recorded
	plainZone      = "plain.example.org"
	legacySecond   = "legacy.example.org" // operator secondary, not the cluster's
)

// fakeRoles is the cluster ownership view. Every check also records whether
// a cluster apply could have run at that moment: it tries the configuration
// slot ApplyCluster takes.
type fakeRoles struct {
	mu        sync.Mutex
	managed   map[string]bool
	secondary map[string]bool
	err       error
	checks    int
	unlocked  []string
}

func newFakeRoles() *fakeRoles {
	return &fakeRoles{managed: map[string]bool{managedPrimary: true}, secondary: map[string]bool{ownedSecondary: true}}
}

func (r *fakeRoles) observe(zone string) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if release, err := knotctl.Transactions.Conf(ctx); err == nil {
		release()
		r.unlocked = append(r.unlocked, zone)
	}
}

func (r *fakeRoles) IsManaged(zone string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checks++
	r.observe(zone)
	return r.managed[zone], r.err
}

func (r *fakeRoles) IsSecondary(zone string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checks++
	r.observe(zone)
	return r.secondary[zone], r.err
}

func soaLine(zone string) string {
	z := strings.TrimSuffix(zone, ".") + "."
	return z + " 3600 SOA " + z + " hostmaster." + z + " 7 3600 600 1209600 60"
}

// guardEnv is a node with an owned secondary, a recorded managed primary, a
// primary ensureZone just bound, a plain zone and an operator secondary.
func guardEnv(t *testing.T, roles knot.ZoneRoles) (*knot.Provisioner, *fakeConf, *platform.MockExecutor) {
	t.Helper()
	conf := newFakeConf()
	conf.state["template"]["phc-sec-"+priHex] = map[string][]string{"master": {"phc-master-" + priHex}}
	conf.addZone(ownedSecondary, map[string][]string{"template": {"phc-sec-" + priHex}})
	conf.addZone(managedPrimary, map[string][]string{"template": {"phc-primary"}})
	conf.addZone(boundPrimary, map[string][]string{"template": {"phc-primary"}})
	conf.addZone(plainZone, nil)
	conf.addZone(legacySecond, map[string][]string{"master": {"backup"}})
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		switch args[0] {
		case "zone-status":
			if args[1] == ownedSecondary+"." || args[1] == legacySecond+"." {
				return platform.CmdResult{Stdout: "[" + args[1] + "] role: slave | serial: 7\n"}, nil
			}
			return platform.CmdResult{Stdout: "[" + args[1] + "] role: master | serial: 7\n"}, nil
		case "zone-read":
			return platform.CmdResult{Stdout: soaLine(args[1])}, nil
		}
		return conf.run(args)
	})
	exec.Register("keymgr", platform.CmdResult{}, nil)
	p := knot.NewProvisioner(exec).WithPrimaryTemplate(func() (string, error) { return "phc-primary", nil })
	if roles != nil {
		p.WithZoneRoles(roles)
	}
	return p, conf, exec
}

// writes lists the knotc calls that open a transaction or change a zone.
func writes(exec *platform.MockExecutor) []string {
	var out []string
	for _, h := range exec.History() {
		for _, a := range h.Args {
			if slices.Contains([]string{"conf-begin", "conf-set", "conf-unset", "zone-begin", "zone-set", "zone-unset",
				"zone-purge", "zone-freeze", "zone-sign", "zone-reload", "zone-key-rollover", "zone-ksk-submitted"}, a) {
				out = append(out, strings.Join(h.Args, " "))
				break
			}
		}
	}
	return out
}

type writer struct {
	name string
	run  func(ctx context.Context, p *knot.Provisioner, zone string) error
}

var promoteCfg = knot.PrimaryZoneConfig{NotifyRemotes: []string{"backup"}, ACL: "ops"}

// writers are the provisioner entry points that change one zone on request.
var writers = []writer{
	{"CreateZone", func(ctx context.Context, p *knot.Provisioner, z string) error {
		_, err := p.CreateZone(ctx, z)
		return err
	}},
	{"SyncRecords", func(ctx context.Context, p *knot.Provisioner, z string) error {
		return p.SyncRecords(ctx, z, []provisioner.DNSRecord{{Name: "www", Type: "A", Data: "192.0.2.7", TTL: 300}})
	}},
	{"DeleteZone", func(ctx context.Context, p *knot.Provisioner, z string) error { return p.DeleteZone(ctx, z) }},
	{"PromoteZone", func(ctx context.Context, p *knot.Provisioner, z string) error {
		return p.PromoteZone(ctx, z, promoteCfg)
	}},
	{"SetDNSSEC", func(ctx context.Context, p *knot.Provisioner, z string) error {
		_, err := p.SetDNSSEC(ctx, z, true, "")
		return err
	}},
	{"RotateDNSSECKey", func(ctx context.Context, p *knot.Provisioner, z string) error {
		return p.RotateDNSSECKey(ctx, z, "zsk")
	}},
	{"ConfirmDNSSECKSKSubmitted", func(ctx context.Context, p *knot.Provisioner, z string) error {
		return p.ConfirmDNSSECKSKSubmitted(ctx, z, 0)
	}},
}

func TestWritersRefuseOwnedSecondary(t *testing.T) {
	for _, w := range writers {
		t.Run(w.name, func(t *testing.T) {
			roles := newFakeRoles()
			p, _, exec := guardEnv(t, roles)
			err := w.run(t.Context(), p, ownedSecondary)
			want := dnscluster.ErrSecondaryZone
			if w.name == "PromoteZone" {
				want = dnscluster.ErrManagedZone
			}
			require.ErrorIs(t, err, want)
			assert.Empty(t, writes(exec), "nothing written to the copy")
			assert.Positive(t, roles.checks)
			assert.Empty(t, roles.unlocked, "the role check holds the lock a cluster apply takes")
		})
	}
}

func TestWritersFailClosedOnUnreadableOwnership(t *testing.T) {
	for _, w := range writers {
		t.Run(w.name, func(t *testing.T) {
			roles := newFakeRoles()
			roles.err = errors.New("ownership unreadable")
			p, _, exec := guardEnv(t, roles)
			err := w.run(t.Context(), p, plainZone)
			require.ErrorContains(t, err, "ownership unreadable")
			assert.Empty(t, writes(exec))
		})
	}
}

// A primary the cluster publishes stays writable for its records and DNSSEC;
// only manual promotion and manual deletion are refused.
func TestManagedPrimaryAllowsTenantWritesOnly(t *testing.T) {
	for _, zone := range []string{managedPrimary, boundPrimary} {
		for _, w := range writers {
			t.Run(zone+"/"+w.name, func(t *testing.T) {
				p, _, exec := guardEnv(t, newFakeRoles())
				err := w.run(t.Context(), p, zone)
				switch w.name {
				case "PromoteZone", "DeleteZone":
					require.ErrorIs(t, err, dnscluster.ErrManagedZone)
					assert.Empty(t, writes(exec))
				default:
					require.NoError(t, err)
				}
			})
		}
	}
}

// ensureZone binds a new zone to phc-primary before the next cluster apply
// records it; manual promotion and deletion must already see it as managed.
func TestZoneBoundByEnsureZoneIsManagedAtOnce(t *testing.T) {
	roles := newFakeRoles()
	p, conf, _ := guardEnv(t, roles)
	created, err := p.CreateZone(t.Context(), "fresh.example.com")
	require.NoError(t, err)
	require.True(t, created)
	require.Equal(t, []string{"phc-primary"}, conf.state["zone"]["fresh.example.com"]["template"])
	assert.False(t, roles.managed["fresh.example.com"], "ownership does not list it yet")

	require.ErrorIs(t, p.PromoteZone(t.Context(), "fresh.example.com", promoteCfg), dnscluster.ErrManagedZone)
	require.ErrorIs(t, p.DeleteZone(t.Context(), "fresh.example.com"), dnscluster.ErrManagedZone)
	assert.Contains(t, conf.state["zone"], "fresh.example.com")
}

func TestPromoteZoneStillPromotesOperatorSecondary(t *testing.T) {
	p, conf, _ := guardEnv(t, newFakeRoles())
	require.NoError(t, p.PromoteZone(t.Context(), legacySecond, promoteCfg))
	assert.NotContains(t, conf.state["zone"][legacySecond], "master")
	assert.Equal(t, []string{"ops"}, conf.state["zone"][legacySecond]["acl"])
}

func TestProvisionSkipsOwnedSecondary(t *testing.T) {
	p, conf, exec := guardEnv(t, newFakeRoles())
	_, err := p.Provision(t.Context(), &provisioner.TenantInfo{
		ID: "t1", Username: "alice",
		Domains: []provisioner.DomainInfo{
			{Name: ownedSecondary, DNSRecords: []provisioner.DNSRecord{{Name: "www", Type: "A", Data: "192.0.2.7", TTL: 300}}},
			{Name: "other.example.com"},
		},
	})
	require.ErrorIs(t, err, dnscluster.ErrSecondaryZone)
	for _, c := range writes(exec) {
		assert.NotContains(t, c, ownedSecondary, "no record or config written to the copy")
	}
	assert.Contains(t, conf.state["zone"], "other.example.com", "the tenant's other domains are still provisioned")
}

func TestTenantDeletionKeepsOwnedSecondary(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(ctx context.Context, p *knot.Provisioner, ti *provisioner.TenantInfo) (*provisioner.Result, error)
	}{
		{"Deprovision", func(ctx context.Context, p *knot.Provisioner, ti *provisioner.TenantInfo) (*provisioner.Result, error) {
			return p.Deprovision(ctx, ti)
		}},
		{"removed domain", func(ctx context.Context, p *knot.Provisioner, ti *provisioner.TenantInfo) (*provisioner.Result, error) {
			ti.RemovedDomains, ti.Domains = ti.Domains, nil
			return p.Provision(ctx, ti)
		}},
		{"removed domain while suspended", func(ctx context.Context, p *knot.Provisioner, ti *provisioner.TenantInfo) (*provisioner.Result, error) {
			ti.RemovedDomains, ti.Domains = ti.Domains, nil
			return p.Suspend(ctx, ti)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roles := newFakeRoles()
			p, conf, exec := guardEnv(t, roles)
			_, err := tc.run(t.Context(), p, &provisioner.TenantInfo{ID: "t1", Username: "alice",
				Domains: []provisioner.DomainInfo{{Name: ownedSecondary}, {Name: managedPrimary}}})
			require.NoError(t, err)
			assert.Contains(t, conf.state["zone"], ownedSecondary, "the copy keeps serving")
			assert.NotContains(t, conf.state["zone"], managedPrimary, "tenant deletion removes its own primary")
			for _, c := range writes(exec) {
				assert.NotContains(t, c, ownedSecondary, "no purge and no conf-unset of the copy")
			}
			assert.Empty(t, roles.unlocked)
		})
	}
}

// A cluster apply turning a zone into an owned secondary while a writer
// waits for the lock: the writer must see the new role.
func TestRoleChangeRacingWriter(t *testing.T) {
	for _, w := range writers {
		t.Run(w.name, func(t *testing.T) {
			roles := newFakeRoles()
			p, _, exec := guardEnv(t, roles)
			hold, err := knotctl.Transactions.Conf(t.Context())
			require.NoError(t, err)
			release := sync.OnceFunc(hold)
			t.Cleanup(release)
			done := make(chan error, 1)
			go func() { done <- w.run(context.Background(), p, plainZone) }()
			select {
			case err := <-done:
				t.Fatalf("writer did not wait for the cluster apply: %v", err)
			case <-time.After(50 * time.Millisecond):
			}
			roles.mu.Lock()
			roles.secondary[plainZone] = true
			roles.mu.Unlock()
			release()
			err = <-done
			if w.name == "PromoteZone" {
				require.ErrorIs(t, err, dnscluster.ErrManagedZone)
			} else {
				require.ErrorIs(t, err, dnscluster.ErrSecondaryZone)
			}
			assert.Empty(t, writes(exec))
		})
	}
}

// While a first primary policy is unverified, provisioning fails with a
// retryable error and never binds the default template.
func TestProvisionWaitsForUnverifiedPrimaryPolicy(t *testing.T) {
	p, conf, exec := guardEnv(t, newFakeRoles())
	p.WithPrimaryTemplate(func() (string, error) { return "", dnscluster.ErrPolicyUnverified })
	_, err := p.Provision(t.Context(), &provisioner.TenantInfo{ID: "t1", Username: "alice",
		Domains: []provisioner.DomainInfo{{Name: "fresh.example.com"}}})
	require.ErrorIs(t, err, dnscluster.ErrPolicyUnverified)
	assert.NotContains(t, conf.state["zone"], "fresh.example.com")
	assert.NotContains(t, calls(exec), "zone-begin fresh.example.com.", "no SOA seeded")
}

// Without a role view the provisioner keeps its standalone behaviour.
func TestNoZoneRolesKeepsStandaloneBehaviour(t *testing.T) {
	p, conf, _ := guardEnv(t, nil)
	require.NoError(t, p.DeleteZone(t.Context(), managedPrimary))
	assert.NotContains(t, conf.state["zone"], managedPrimary)
}
