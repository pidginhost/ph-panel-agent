package knot_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
)

// newMockExecutor returns a MockExecutor whose default response for
// every knotc invocation is ExitCode 0 — except the `conf-read
// zone[<name>]` probe used by CreateZone, which returns ExitCode 1
// ("zone is not in the static config yet") so CreateZone proceeds
// past its idempotency short-circuit.
func newMockExecutor() *platform.MockExecutor {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) >= 2 && args[0] == "conf-read" && strings.HasPrefix(args[1], "zone[") {
			return platform.CmdResult{ExitCode: 1, Stderr: "error: (item not found)"}, nil
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	return exec
}

func TestKnotProvisionerName(t *testing.T) {
	p := knot.NewProvisioner(newMockExecutor())
	assert.Equal(t, "dns", p.Name())
}

func TestKnotProvisionCreatesZones(t *testing.T) {
	exec := newMockExecutor()
	p := knot.NewProvisioner(exec)

	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		Domains: []provisioner.DomainInfo{
			{Name: "example.com"},
			{Name: "blog.example.com"},
		},
	}

	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 2, result.Changed)

	// Per domain:
	//   conf-read (1) + CreateZone txn (conf-begin/set/commit = 3) +
	//   seedDefaultSOA (zone-begin + zone-set SOA + zone-set NS + zone-commit = 4) +
	//   SyncRecords (zone-status + zone-read = 2) = 10 calls.
	// 2 domains → 20 calls.
	history := exec.History()
	assert.Len(t, history, 20)

	// First domain.
	assert.Equal(t, []string{"conf-read", "zone[example.com]"}, history[0].Args)
	assert.Equal(t, []string{"conf-begin"}, history[1].Args)
	assert.Equal(t, []string{"conf-set", "zone[example.com]"}, history[2].Args)
	assert.Equal(t, []string{"conf-commit"}, history[3].Args)
	// SOA seed transaction so Knot has a valid apex before any
	// SyncRecords commit; without it zone-commit fails with no SOA.
	// zone-set arg layout: <zone> <fqdn> <ttl> <type> <data>
	assert.Equal(t, []string{"zone-begin", "example.com."}, history[4].Args)
	assert.Equal(t, "zone-set", history[5].Args[0])
	assert.Equal(t, "SOA", history[5].Args[4])
	assert.Equal(t, "zone-set", history[6].Args[0])
	assert.Equal(t, "NS", history[6].Args[4])
	assert.Equal(t, []string{"zone-commit", "example.com."}, history[7].Args)
	assert.Equal(t, []string{"zone-status", "example.com."}, history[8].Args)
	assert.Equal(t, []string{"zone-read", "example.com."}, history[9].Args)

	// Second domain: same shape.
	assert.Equal(t, []string{"conf-read", "zone[blog.example.com]"}, history[10].Args)
	assert.Equal(t, []string{"conf-begin"}, history[11].Args)
	assert.Equal(t, []string{"conf-set", "zone[blog.example.com]"}, history[12].Args)
	assert.Equal(t, []string{"conf-commit"}, history[13].Args)
	assert.Equal(t, []string{"zone-begin", "blog.example.com."}, history[14].Args)
	assert.Equal(t, "SOA", history[15].Args[4])
	assert.Equal(t, "NS", history[16].Args[4])
	assert.Equal(t, []string{"zone-commit", "blog.example.com."}, history[17].Args)
	assert.Equal(t, []string{"zone-status", "blog.example.com."}, history[18].Args)
	assert.Equal(t, []string{"zone-read", "blog.example.com."}, history[19].Args)
}

// TestKnotCreateZone_IdempotentWhenAlreadyConfigured guards H7: a
// second Provision pass over an already-configured zone must not run
// the conf-set transaction at all (Knot >=3.3 rejects duplicates and
// the reconciler's loop would abort at the first zone otherwise).
func TestKnotCreateZone_IdempotentWhenAlreadyConfigured(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) >= 2 && args[0] == "conf-read" {
			if args[1] == "zone[example.com]" {
				return platform.CmdResult{ExitCode: 0, Stdout: args[1]}, nil
			}
			return platform.CmdResult{}, nil // Knot prints nothing for an unset item
		}
		if len(args) == 4 && args[0] == "zone-read" && args[2] == "@" && args[3] == "SOA" {
			return platform.CmdResult{ExitCode: 0, Stdout: "example.com. 3600 SOA example.com. hostmaster.example.com. 7 3600 600 1209600 60"}, nil
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	p := knot.NewProvisioner(exec)

	created, err := p.CreateZone(context.Background(), "example.com")
	require.NoError(t, err)
	require.False(t, created, "an already-configured zone is not drift and must not be reported as created")

	history := exec.History()
	require.Len(t, history, 5, "CreateZone on an existing primary must stop after verifying its SOA")
	assert.Equal(t, []string{"conf-read", "zone[example.com]"}, history[0].Args)
	// The master can come from the zone or from its effective template.
	assert.Equal(t, []string{"conf-read", "zone[example.com].master"}, history[1].Args)
	assert.Equal(t, []string{"conf-read", "zone[example.com].template"}, history[2].Args)
	assert.Equal(t, []string{"conf-read", "template[default].master"}, history[3].Args)
	assert.Equal(t, []string{"zone-read", "example.com.", "@", "SOA"}, history[4].Args)
}

func TestKnotCreateZoneRepairsConfiguredZoneWithoutSOA(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) >= 2 && args[0] == "conf-read" {
			if args[1] == "zone[example.com]" {
				return platform.CmdResult{ExitCode: 0, Stdout: args[1]}, nil
			}
			return platform.CmdResult{}, nil // Knot prints nothing for an unset item
		}
		if len(args) >= 1 && args[0] == "zone-read" {
			return platform.CmdResult{ExitCode: 0}, nil
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	p := knot.NewProvisioner(exec)

	changed, err := p.CreateZone(context.Background(), "example.com")
	require.NoError(t, err)
	assert.True(t, changed, "seeding an incomplete configured zone is a real change")

	calls := make([]string, 0)
	for _, call := range exec.History() {
		calls = append(calls, strings.Join(call.Args, " "))
	}
	assert.Contains(t, calls, "zone-set example.com. example.com. 3600 SOA example.com. hostmaster.example.com. 1 3600 600 1209600 60")
	assert.Contains(t, calls, "zone-commit example.com.")
}

func TestKnotCreateZoneMigratesLegacyBootstrapSOA(t *testing.T) {
	tests := []struct {
		name       string
		serial     string
		nextSerial string
		prefix     string
	}{
		{name: "ordinary serial", serial: "42", nextSerial: "43", prefix: "[example.com.] "},
		{name: "serial wrap", serial: "4294967295", nextSerial: "1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			legacySOA := fmt.Sprintf("%sexample.com. 3600 SOA example.com. hostmaster.example.com. %s 3600 600 604800 3600", tt.prefix, tt.serial)
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
				switch {
				case len(args) >= 2 && args[0] == "conf-read" && args[1] == "zone[example.com]":
					return platform.CmdResult{ExitCode: 0, Stdout: args[1]}, nil
				case len(args) >= 2 && args[0] == "conf-read":
					return platform.CmdResult{}, nil // Knot prints nothing for an unset item
				case len(args) == 4 && (args[0] == "zone-read" || args[0] == "zone-get"):
					return platform.CmdResult{ExitCode: 0, Stdout: legacySOA}, nil
				default:
					return platform.CmdResult{ExitCode: 0}, nil
				}
			})

			changed, err := knot.NewProvisioner(exec).CreateZone(context.Background(), "example.com")
			require.NoError(t, err)
			assert.True(t, changed, "repairing the legacy negative-cache TTL is real drift")

			calls := make([]string, 0)
			for _, call := range exec.History() {
				calls = append(calls, strings.Join(call.Args, " "))
			}
			assert.Contains(t, calls, "zone-get example.com. @ SOA",
				"the SOA must be rechecked inside the transaction before it is replaced")
			assert.Contains(t, calls, "zone-unset example.com. example.com. SOA")
			expectedSet := fmt.Sprintf("zone-set example.com. example.com. 3600 SOA example.com. hostmaster.example.com. %s 3600 600 1209600 60", tt.nextSerial)
			assert.Contains(t, calls, expectedSet,
				"the replacement must carry a newer serial so secondaries transfer it")
			for _, call := range calls {
				assert.NotContains(t, call, "zone-serial-set",
					"migration must work with distro Knot releases older than 3.5.1")
			}
			assert.Contains(t, calls, "zone-commit example.com.")
		})
	}
}

func TestKnotCreateZonePreservesNonLegacySOA(t *testing.T) {
	tests := []struct {
		name string
		soa  string
	}{
		{
			name: "already current",
			soa:  "example.com. 3600 SOA example.com. hostmaster.example.com. 42 3600 600 1209600 60",
		},
		{
			name: "operator managed primary",
			soa:  "example.com. 3600 SOA ns1.example.net. dns.example.net. 42 3600 600 604800 3600",
		},
		{
			name: "operator managed timers",
			soa:  "example.com. 3600 SOA example.com. hostmaster.example.com. 42 7200 900 1209600 3600",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
				switch {
				case len(args) >= 2 && args[0] == "conf-read" && args[1] == "zone[example.com]":
					return platform.CmdResult{ExitCode: 0, Stdout: args[1]}, nil
				case len(args) >= 2 && args[0] == "conf-read":
					return platform.CmdResult{}, nil // Knot prints nothing for an unset item
				case len(args) == 4 && args[0] == "zone-read":
					return platform.CmdResult{ExitCode: 0, Stdout: tt.soa}, nil
				case len(args) >= 1 && args[0] == "zone-begin":
					t.Fatalf("non-legacy SOA must not be changed: %v", args)
				}
				return platform.CmdResult{ExitCode: 0}, nil
			})

			changed, err := knot.NewProvisioner(exec).CreateZone(context.Background(), "example.com")
			require.NoError(t, err)
			assert.False(t, changed)
		})
	}
}

func TestKnotCreateZoneDoesNotOverwriteConcurrentSOAChange(t *testing.T) {
	const legacySOA = "example.com. 3600 SOA example.com. hostmaster.example.com. 42 3600 600 604800 3600"
	const operatorSOA = "example.com. 3600 SOA ns1.example.net. dns.example.net. 43 3600 600 604800 3600"
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		switch {
		case len(args) >= 2 && args[0] == "conf-read" && args[1] == "zone[example.com]":
			return platform.CmdResult{ExitCode: 0, Stdout: args[1]}, nil
		case len(args) >= 2 && args[0] == "conf-read":
			return platform.CmdResult{}, nil // Knot prints nothing for an unset item
		case len(args) == 4 && args[0] == "zone-read":
			return platform.CmdResult{ExitCode: 0, Stdout: legacySOA}, nil
		case len(args) == 4 && args[0] == "zone-get":
			return platform.CmdResult{ExitCode: 0, Stdout: operatorSOA}, nil
		case len(args) >= 1 && (args[0] == "zone-unset" || args[0] == "zone-set"):
			t.Fatalf("concurrently changed SOA must not be overwritten: %v", args)
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})

	changed, err := knot.NewProvisioner(exec).CreateZone(context.Background(), "example.com")
	require.NoError(t, err)
	assert.False(t, changed)

	history := exec.History()
	require.NotEmpty(t, history)
	assert.Equal(t, []string{"zone-abort", "example.com."}, history[len(history)-1].Args)
}

func TestKnotCreateZoneRejectsMalformedSOA(t *testing.T) {
	tests := []struct {
		name    string
		soa     string
		wantErr string
	}{
		{name: "truncated", soa: "example.com. 3600 SOA present", wantErr: "malformed SOA record"},
		{name: "non-numeric minimum", soa: "example.com. 3600 SOA example.com. hostmaster.example.com. 42 3600 600 604800 nope", wantErr: "invalid SOA minimum"},
		{name: "multiple records", soa: "example.com. 3600 SOA example.com. hostmaster.example.com. 42 3600 600 604800 60\nexample.com. 3600 SOA example.com. hostmaster.example.com. 43 3600 600 604800 60", wantErr: "multiple SOA records"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
				switch {
				case len(args) >= 2 && args[0] == "conf-read" && args[1] == "zone[example.com]":
					return platform.CmdResult{ExitCode: 0, Stdout: args[1]}, nil
				case len(args) >= 2 && args[0] == "conf-read":
					return platform.CmdResult{}, nil // Knot prints nothing for an unset item
				case len(args) == 4 && args[0] == "zone-read":
					return platform.CmdResult{ExitCode: 0, Stdout: tt.soa}, nil
				case len(args) >= 1 && args[0] == "zone-begin":
					t.Fatalf("malformed SOA must not enter a write transaction: %v", args)
				}
				return platform.CmdResult{ExitCode: 0}, nil
			})

			changed, err := knot.NewProvisioner(exec).CreateZone(context.Background(), "example.com")
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
			assert.False(t, changed)
		})
	}
}

func TestKnotCreateZoneAbortsFailedSOAMigration(t *testing.T) {
	const legacySOA = "example.com. 3600 SOA example.com. hostmaster.example.com. 42 3600 600 604800 3600"
	tests := []struct {
		name        string
		failCommand string
		stderr      string
		wantErr     string
	}{
		{name: "transaction read", failCommand: "zone-get", wantErr: "zone-get example.com. @ SOA failed"},
		{name: "unset", failCommand: "zone-unset", wantErr: "zone-unset SOA failed"},
		{name: "replacement", failCommand: "zone-set", wantErr: "zone-set SOA failed"},
		{name: "commit", failCommand: "zone-commit", wantErr: "zone-commit example.com. failed"},
		{
			name:        "commit lost transaction",
			failCommand: "zone-commit",
			stderr:      "no active transaction",
			wantErr:     "zone-commit example.com. failed",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
				stderr := tt.stderr
				if stderr == "" {
					stderr = "boom"
				}
				switch {
				case len(args) >= 2 && args[0] == "conf-read" && args[1] == "zone[example.com]":
					return platform.CmdResult{ExitCode: 0, Stdout: args[1]}, nil
				case len(args) >= 2 && args[0] == "conf-read":
					return platform.CmdResult{}, nil // Knot prints nothing for an unset item
				case len(args) >= 1 && args[0] == tt.failCommand:
					return platform.CmdResult{ExitCode: 1, Stderr: stderr}, nil
				case len(args) == 4 && (args[0] == "zone-read" || args[0] == "zone-get"):
					return platform.CmdResult{ExitCode: 0, Stdout: legacySOA}, nil
				default:
					return platform.CmdResult{ExitCode: 0}, nil
				}
			})

			changed, err := knot.NewProvisioner(exec).CreateZone(context.Background(), "example.com")
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
			assert.False(t, changed)

			history := exec.History()
			require.NotEmpty(t, history)
			assert.Equal(t, []string{"zone-abort", "example.com."}, history[len(history)-1].Args)
		})
	}
}

func TestKnotCreateZoneDoesNotSeedConfiguredSecondaryWithoutSOA(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		switch {
		case len(args) >= 2 && args[0] == "conf-read" && args[1] == "zone[example.com]":
			return platform.CmdResult{ExitCode: 0, Stdout: args[1]}, nil
		case len(args) >= 2 && args[0] == "conf-read" && args[1] == "zone[example.com].master":
			return platform.CmdResult{ExitCode: 0, Stdout: "primary-ns"}, nil
		case len(args) >= 1 && args[0] == "zone-status":
			t.Fatal("secondary detection must use durable config while the initial transfer is pending")
		case len(args) >= 1 && (args[0] == "zone-read" || args[0] == "zone-set"):
			t.Fatalf("configured secondary must not be seeded before its transfer: %v", args)
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	p := knot.NewProvisioner(exec)

	changed, err := p.CreateZone(context.Background(), "example.com")
	require.NoError(t, err)
	assert.False(t, changed)

	history := exec.History()
	require.Len(t, history, 2)
	assert.Equal(t, []string{"conf-read", "zone[example.com]"}, history[0].Args)
	assert.Equal(t, []string{"conf-read", "zone[example.com].master"}, history[1].Args)
}

func TestKnotDeprovisionRemovesZones(t *testing.T) {
	exec := newMockExecutor()
	p := knot.NewProvisioner(exec)

	tenant := &provisioner.TenantInfo{
		ID:       "t2",
		Username: "bob",
		Domains: []provisioner.DomainInfo{
			{Name: "bob.example.com"},
		},
	}

	result, err := p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)

	// The zone is already absent: no purge or conf-unset is needed.
	history := exec.History()
	require.Len(t, history, 3)
	assert.Equal(t, []string{"conf-begin"}, history[0].Args)
	assert.Equal(t, []string{"conf-read", "zone[bob.example.com]"}, history[1].Args)
	assert.Equal(t, []string{"conf-commit"}, history[2].Args)
}

// conf-unset leaves the zone file, journal and timers behind, and a re-added
// zone would load the old records. A configured zone is frozen and purged
// before its configuration is removed: only a configured zone's file can be
// purged. DNSSEC keys stay (no +kaspdb) so a re-add keeps the parent DS valid.
func TestKnotDeleteZonePurgesConfiguredZone(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		return platform.CmdResult{ExitCode: 0}, nil
	})
	p := knot.NewProvisioner(exec)

	require.NoError(t, p.DeleteZone(context.Background(), "bob.example.com"))

	var calls [][]string
	for _, call := range exec.History() {
		calls = append(calls, call.Args)
	}
	assert.Equal(t, [][]string{
		{"conf-begin"},
		{"conf-read", "zone[bob.example.com]"},
		{"-b", "zone-freeze", "bob.example.com."},
		{"-f", "-b", "zone-purge", "bob.example.com.", "+expire", "+zonefile", "+journal", "+timers"},
		{"-b", "zone-thaw", "bob.example.com."},
		{"conf-unset", "zone[bob.example.com]"},
		{"conf-commit"},
	}, calls)
}

// A failed purge keeps the zone configured, so a retry can still find and
// purge its file. The zone is thawed either way: a frozen zone that is
// re-added would hold every later change.
func TestKnotDeleteZoneKeepsConfigurationWhenPurgeFails(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) >= 3 && args[2] == "zone-purge" {
			return platform.CmdResult{ExitCode: 1, Stderr: "error: (operation failed)"}, nil
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	p := knot.NewProvisioner(exec)

	err := p.DeleteZone(context.Background(), "bob.example.com")
	require.ErrorContains(t, err, "zone-purge")

	var calls []string
	for _, call := range exec.History() {
		calls = append(calls, strings.Join(call.Args, " "))
	}
	assert.Contains(t, calls, "-b zone-thaw bob.example.com.")
	assert.NotContains(t, calls, "conf-unset zone[bob.example.com]")
}

func TestKnotProvisionCleansRemovedDomains(t *testing.T) {
	exec := newMockExecutor()
	p := knot.NewProvisioner(exec)

	tenant := &provisioner.TenantInfo{
		ID:       "t3",
		Username: "carol",
		Domains: []provisioner.DomainInfo{
			{Name: "carol.example.com"},
		},
		RemovedDomains: []provisioner.DomainInfo{
			{Name: "old.carol.example.com"},
		},
	}

	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	// 1 domain created + 1 domain removed = 2 changes
	assert.Equal(t, 2, result.Changed)

	history := exec.History()
	// DeleteZone (begin + conf-read + commit) + CreateZone conf-read (1) + conf txn (3) +
	// seedDefaultSOA (zone-begin + 2 zone-set + zone-commit = 4) +
	// SyncRecords zone-status + zone-read (2) = 13 calls
	require.Len(t, history, 13)

	// The removed domain is already absent, so nothing is purged or unset.
	assert.Equal(t, []string{"conf-begin"}, history[0].Args)
	assert.Equal(t, []string{"conf-read", "zone[old.carol.example.com]"}, history[1].Args)
	assert.Equal(t, []string{"conf-commit"}, history[2].Args)

	// CreateZone idempotency probe — zone is not in config, so we
	// proceed with the real conf-* transaction.
	assert.Equal(t, []string{"conf-read", "zone[carol.example.com]"}, history[3].Args)
	assert.Equal(t, []string{"conf-begin"}, history[4].Args)
	assert.Equal(t, []string{"conf-set", "zone[carol.example.com]"}, history[5].Args)
	assert.Equal(t, []string{"conf-commit"}, history[6].Args)
	// Seed-SOA transaction.
	assert.Equal(t, []string{"zone-begin", "carol.example.com."}, history[7].Args)
	assert.Equal(t, "SOA", history[8].Args[4])
	assert.Equal(t, "NS", history[9].Args[4])
	assert.Equal(t, []string{"zone-commit", "carol.example.com."}, history[10].Args)
	// SyncRecords starts.
	assert.Equal(t, []string{"zone-status", "carol.example.com."}, history[11].Args)
	assert.Equal(t, []string{"zone-read", "carol.example.com."}, history[12].Args)
}

// Zones stay up while a tenant is suspended, but a removed domain must not:
// a suspended tenant's Domain DELETE, or one carried in the same change as a
// resume, reaches dns only as that pass. Kept zones are left alone.
func TestKnotSuspendAndResumeDeleteRemovedZones(t *testing.T) {
	for name, pass := range map[string]func(*knot.Provisioner, context.Context, *provisioner.TenantInfo) (*provisioner.Result, error){
		"suspend": (*knot.Provisioner).Suspend,
		"resume":  (*knot.Provisioner).Resume,
	} {
		t.Run(name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
				return platform.CmdResult{ExitCode: 0}, nil
			})
			p := knot.NewProvisioner(exec)

			result, err := pass(p, context.Background(), &provisioner.TenantInfo{
				ID: "t3", Username: "carol",
				Domains:        []provisioner.DomainInfo{{Name: "kept.example.com"}},
				RemovedDomains: []provisioner.DomainInfo{{Name: "gone.example.com"}},
			})
			require.NoError(t, err)
			assert.Equal(t, 1, result.Changed)

			var calls [][]string
			for _, call := range exec.History() {
				calls = append(calls, call.Args)
			}
			assert.Equal(t, [][]string{
				{"conf-begin"},
				{"conf-read", "zone[gone.example.com]"},
				{"-b", "zone-freeze", "gone.example.com."},
				{"-f", "-b", "zone-purge", "gone.example.com.", "+expire", "+zonefile", "+journal", "+timers"},
				{"-b", "zone-thaw", "gone.example.com."},
				{"conf-unset", "zone[gone.example.com]"},
				{"conf-commit"},
			}, calls)
		})
	}
}

func TestKnotZoneExists(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{ExitCode: 0, Stdout: "[example.com.] type: slave | serial: 2024010101 | next-event: none | auto-dnssec: off"}, nil)
	p := knot.NewProvisioner(exec)

	exists, err := p.ZoneExists(context.Background(), "example.com")
	require.NoError(t, err)
	assert.True(t, exists)

	history := exec.History()
	require.Len(t, history, 1)
	assert.Equal(t, []string{"zone-status", "example.com."}, history[0].Args)
}

func TestKnotZoneExistsNotFound(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{ExitCode: 1, Stderr: "error: (no such zone found)"}, nil)
	p := knot.NewProvisioner(exec)

	exists, err := p.ZoneExists(context.Background(), "missing.com")
	require.NoError(t, err)
	assert.False(t, exists)
}

func TestKnotListZones(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{
		ExitCode: 0,
		Stdout:   "[example.com.] type: master | serial: 2024010101\n[blog.com.] type: master | serial: 2024020202\n",
	}, nil)
	p := knot.NewProvisioner(exec)

	zones, err := p.ListZones(context.Background())
	require.NoError(t, err)
	assert.Len(t, zones, 2)
	assert.Equal(t, "example.com", zones[0].Name)
	assert.Equal(t, uint32(2024010101), zones[0].Serial)
	assert.Equal(t, "blog.com", zones[1].Name)
}

// TestParseZoneStatusParsesKnot35RoleField guards the Knot 3.5 output
// format. Knot 3.5 (Ubuntu 26.04, Debian 13) prints the role under a
// `role:` key — e.g. `[zone.] role: master | serial: 338` — where
// earlier releases used `type:`. Parsing only `type:` leaves Role
// blank and misclassifies every secondary as standalone.
func TestParseZoneStatusParsesKnot35RoleField(t *testing.T) {
	zones := knot.ParseZoneStatus("[example.com.] role: master | serial: 338\n[blog.com.] role: slave | serial: 12\n")
	require.Len(t, zones, 2)
	assert.Equal(t, "example.com", zones[0].Name)
	assert.Equal(t, "master", zones[0].Role)
	assert.Equal(t, uint32(338), zones[0].Serial)
	assert.Equal(t, "blog.com", zones[1].Name)
	assert.Equal(t, "slave", zones[1].Role)
}

func TestParseZoneStatusRoleFieldBoundaries(t *testing.T) {
	tests := []struct {
		name   string
		status string
		role   string
	}{
		{
			name:   "catalog role does not mask zone role",
			status: "[example.com.] catalog-role: member | role:\tslave | serial: 12",
			role:   "slave",
		},
		{
			name:   "role text in another value is ignored",
			status: "[example.com.] event: role: slave | type: master | serial: 12",
			role:   "master",
		},
		{
			name:   "legacy type accepts repeated whitespace",
			status: "[example.com.] type:   slave | serial: 12",
			role:   "slave",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			zones := knot.ParseZoneStatus(tt.status)
			require.Len(t, zones, 1)
			assert.Equal(t, tt.role, zones[0].Role)
		})
	}
}

// TestKnotSyncRecordsSkipsSecondaryZoneKnot35Role verifies secondary
// detection against the live Knot 3.5 `role: slave` output. Without the
// fix the zone is treated as primary and SyncRecords issues zone-read /
// zone edits that Knot rejects on a secondary.
func TestKnotSyncRecordsSkipsSecondaryZoneKnot35Role(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) >= 2 && args[0] == "zone-status" {
			return platform.CmdResult{
				ExitCode: 0,
				Stdout:   fmt.Sprintf("[%s] role: slave | serial: 338", args[1]),
			}, nil
		}
		if len(args) >= 1 && args[0] == "zone-read" {
			t.Fatal("zone-read should not be called on a secondary zone")
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	p := knot.NewProvisioner(exec)

	err := p.SyncRecords(context.Background(), "example.com", []provisioner.DNSRecord{
		{Name: "@", Type: "A", Data: "1.2.3.4", TTL: 3600},
	})
	require.NoError(t, err)
}

func TestKnotSyncRecordsSkipsSecondaryZone(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) >= 2 && args[0] == "zone-status" {
			return platform.CmdResult{
				ExitCode: 0,
				Stdout:   fmt.Sprintf("[%s] type: slave | serial: 2024010101", args[1]),
			}, nil
		}
		if len(args) >= 1 && args[0] == "zone-read" {
			t.Fatal("zone-read should not be called on a secondary zone")
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	p := knot.NewProvisioner(exec)

	err := p.SyncRecords(context.Background(), "example.com", []provisioner.DNSRecord{
		{Name: "@", Type: "A", Data: "1.2.3.4", TTL: 3600},
	})
	require.NoError(t, err)
}

func TestKnotSyncRecordsWorksOnPrimaryZone(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) >= 2 && args[0] == "zone-status" {
			return platform.CmdResult{
				ExitCode: 0,
				Stdout:   fmt.Sprintf("[%s] type: master | serial: 2024010101", args[1]),
			}, nil
		}
		if len(args) >= 1 && args[0] == "zone-read" {
			return platform.CmdResult{ExitCode: 0, Stdout: ""}, nil
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	p := knot.NewProvisioner(exec)

	err := p.SyncRecords(context.Background(), "example.com", []provisioner.DNSRecord{
		{Name: "@", Type: "A", Data: "1.2.3.4", TTL: 3600},
	})
	require.NoError(t, err)

	history := exec.History()
	assert.Greater(t, len(history), 1, "knotc calls expected for primary zone")
}

// The SOA minimum is the negative-cache TTL (RFC 2308): resolvers cache
// "this name does not exist" for min(SOA TTL, SOA minimum). These zones
// serve ACME DNS-01 challenges, where a name is queried before it is
// created and destroyed straight after, so an hour of negative caching
// meant a failed attempt poisoned the very resolvers the next attempt
// checks -- observed live as repeated "propagation: time limit exceeded"
// against 8.8.8.8 and 1.1.1.1 while the record was present in Knot.
func TestSeededSOAUsesACMENegativeCacheTTL(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) >= 2 && args[0] == "conf-read" {
			return platform.CmdResult{ExitCode: 1, Stderr: "error: (invalid identifier)"}, nil
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})

	p := knot.NewProvisioner(exec)
	_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		ID: "t1", Username: "alice",
		Domains: []provisioner.DomainInfo{{Name: "example.com"}},
	})
	require.NoError(t, err)

	var soaArgs []string
	for _, rec := range exec.History() {
		if len(rec.Args) >= 5 && rec.Args[0] == "zone-set" && rec.Args[4] == "SOA" {
			soaArgs = rec.Args
		}
	}
	require.NotEmpty(t, soaArgs, "a freshly created zone must be seeded with an SOA")
	assert.Equal(t, []string{
		"zone-set", "example.com.", "example.com.", "3600", "SOA",
		"example.com. hostmaster.example.com. 1 3600 600 1209600 60",
	}, soaArgs)
}

const fleetMNAME = "ns1.fleet.example.net"

// existingPrimaryExec serves soa as the SOA of a configured primary
// example.com and fails the test on any SOA transaction when noWrite is set.
func existingPrimaryExec(t *testing.T, soa string, noWrite bool) *platform.MockExecutor {
	t.Helper()
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		switch {
		case len(args) >= 2 && args[0] == "conf-read" && args[1] == "zone[example.com]":
			return platform.CmdResult{ExitCode: 0, Stdout: args[1]}, nil
		case len(args) >= 2 && args[0] == "conf-read":
			return platform.CmdResult{}, nil // Knot prints nothing for an unset item
		case len(args) == 4 && (args[0] == "zone-read" || args[0] == "zone-get"):
			return platform.CmdResult{ExitCode: 0, Stdout: soa}, nil
		case noWrite && len(args) >= 1 && args[0] == "zone-begin":
			t.Fatalf("a current SOA must not open a zone transaction: %v", args)
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	return exec
}

func provisionZone(exec platform.Executor, mname string) (*provisioner.Result, error) {
	return knot.NewProvisioner(exec).Provision(context.Background(), &provisioner.TenantInfo{
		ID: "t1", Username: "alice",
		Domains: []provisioner.DomainInfo{{Name: "example.com", SOAMName: mname}},
	})
}

func TestSeedDefaultSOAUsesMNAME(t *testing.T) {
	exec := newMockExecutor()
	result, err := provisionZone(exec, fleetMNAME)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)
	assert.Contains(t, knotcCalls(exec.History()),
		"zone-set example.com. example.com. 3600 SOA ns1.fleet.example.net. hostmaster.example.com. 1 3600 600 1209600 60")
}

func TestCreateZoneRewritesMNAMEAndExpire(t *testing.T) {
	exec := existingPrimaryExec(t, "example.com. 3600 SOA example.com. hostmaster.example.com. 42 3600 600 604800 60", false)
	result, err := provisionZone(exec, fleetMNAME)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed, "an SOA rewrite is real drift")

	calls := knotcCalls(exec.History())
	assert.Contains(t, calls, "zone-get example.com. @ SOA",
		"the SOA must be rechecked inside the transaction before it is replaced")
	assert.Contains(t, calls, "zone-unset example.com. example.com. SOA")
	assert.Contains(t, calls,
		"zone-set example.com. example.com. 3600 SOA ns1.fleet.example.net. hostmaster.example.com. 43 3600 600 1209600 60")
	assert.Contains(t, calls, "zone-commit example.com.")
}

func TestCreateZoneSOAAlreadyCurrentNoWrite(t *testing.T) {
	const current = "example.com. 3600 SOA ns1.fleet.example.net. hostmaster.example.com. 42 3600 600 1209600 60"
	for _, mname := range []string{fleetMNAME, fleetMNAME + ".", "NS1.Fleet.Example.net", ""} {
		t.Run(mname, func(t *testing.T) {
			result, err := provisionZone(existingPrimaryExec(t, current, true), mname)
			require.NoError(t, err)
			assert.Equal(t, 0, result.Changed)
		})
	}
}

func TestCreateZoneSecondarySkipsSOA(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		switch {
		case len(args) >= 2 && args[0] == "conf-read" && args[1] == "zone[example.com]":
			return platform.CmdResult{ExitCode: 0, Stdout: args[1]}, nil
		case len(args) >= 2 && args[0] == "conf-read" && args[1] == "zone[example.com].master":
			return platform.CmdResult{ExitCode: 0, Stdout: "primary-ns"}, nil
		case len(args) >= 1 && args[0] == "zone-status":
			return platform.CmdResult{ExitCode: 0, Stdout: "[example.com.] role: slave"}, nil
		case len(args) == 4 && (args[0] == "zone-read" || args[0] == "zone-get"):
			t.Fatalf("a secondary's SOA comes from its primary and must not be read: %v", args)
		case len(args) >= 1 && (args[0] == "zone-begin" || args[0] == "zone-set" || args[0] == "zone-unset"):
			t.Fatalf("a secondary's SOA must not be written: %v", args)
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	result, err := provisionZone(exec, fleetMNAME)
	require.NoError(t, err)
	assert.Equal(t, 0, result.Changed)
}

func TestCreateZoneEmptyMNAMEKeepsZoneName(t *testing.T) {
	exec := existingPrimaryExec(t, "example.com. 3600 SOA example.com. hostmaster.example.com. 42 3600 600 604800 60", false)
	changed, err := knot.NewProvisioner(exec).CreateZone(context.Background(), "example.com")
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Contains(t, knotcCalls(exec.History()),
		"zone-set example.com. example.com. 3600 SOA example.com. hostmaster.example.com. 43 3600 600 1209600 60")
}

func TestCreateZoneSerialWraps(t *testing.T) {
	exec := existingPrimaryExec(t, "example.com. 3600 SOA example.com. hostmaster.example.com. 4294967295 3600 600 604800 60", false)
	_, err := provisionZone(exec, fleetMNAME)
	require.NoError(t, err)
	assert.Contains(t, knotcCalls(exec.History()),
		"zone-set example.com. example.com. 3600 SOA ns1.fleet.example.net. hostmaster.example.com. 1 3600 600 1209600 60",
		"serial 0 is skipped on wrap")
}

// Operator-edited SOAs stay outside desired state; only the agent's own
// SOA shape is converged to the fleet MNAME and expire.
func TestCreateZonePreservesOperatorSOAWithMNAME(t *testing.T) {
	for _, soa := range []string{
		"example.com. 3600 SOA ns1.example.net. dns.example.net. 42 3600 600 604800 60",
		"example.com. 3600 SOA example.com. hostmaster.example.com. 42 7200 900 604800 60",
	} {
		t.Run(soa, func(t *testing.T) {
			result, err := provisionZone(existingPrimaryExec(t, soa, true), fleetMNAME)
			require.NoError(t, err)
			assert.Equal(t, 0, result.Changed)
		})
	}
}

func TestProvisionRejectsInvalidMNAME(t *testing.T) {
	for _, mname := range []string{
		"ns1.example.com;rm",
		"ns1 example.com",
		"ns1..example.com",
		".",
		"-ns1.example.com",
		"ns1.example.com..",
		strings.Repeat("a", 64) + ".example.com",
		strings.Repeat("a.", 127) + "aa",
	} {
		t.Run(mname, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
				t.Fatalf("an invalid MNAME must be rejected before Knot is touched: %v", args)
				return platform.CmdResult{}, nil
			})
			_, err := provisionZone(exec, mname)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "invalid SOA MNAME")
		})
	}
}

// An invalid MNAME fails only its own zone: the tenant's other domains are
// still provisioned and the pass still reports the failure.
func TestProvisionInvalidMNAMEFailsOnlyThatZone(t *testing.T) {
	exec := newMockExecutor()
	_, err := knot.NewProvisioner(exec).Provision(context.Background(), &provisioner.TenantInfo{
		ID: "t1", Username: "alice",
		Domains: []provisioner.DomainInfo{
			{Name: "bad.example.com", SOAMName: "ns1 example.com"},
			{Name: "good.example.com", SOAMName: fleetMNAME},
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dns provisioning failed for 1 zone(s)")
	assert.Contains(t, err.Error(), "zone bad.example.com: invalid SOA MNAME")

	calls := knotcCalls(exec.History())
	for _, call := range calls {
		assert.NotContains(t, call, "bad.example.com", "nothing for the rejected zone may reach Knot")
	}
	assert.Contains(t, calls, "conf-set zone[good.example.com]")
	assert.Contains(t, calls,
		"zone-set good.example.com. good.example.com. 3600 SOA ns1.fleet.example.net. hostmaster.good.example.com. 1 3600 600 1209600 60")
}

func TestLegacySOAConvergesInOnePass(t *testing.T) {
	for _, mname := range []string{"", "ns1.example.net"} {
		t.Run(mname, func(t *testing.T) {
			soa := "example.com. 3600 SOA example.com. hostmaster.example.com. 42 3600 600 604800 3600"
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
				switch {
				case args[0] == "conf-read" && args[1] == "zone[example.com]":
					return platform.CmdResult{Stdout: args[1]}, nil
				case args[0] == "conf-read":
					return platform.CmdResult{}, nil // Knot prints nothing for an unset item
				case len(args) == 4 && (args[0] == "zone-read" || args[0] == "zone-get"):
					return platform.CmdResult{Stdout: soa}, nil
				case args[0] == "zone-set" && args[4] == "SOA":
					soa = args[2] + " " + args[3] + " SOA " + args[5]
				}
				return platform.CmdResult{}, nil
			})
			result, err := provisionZone(exec, mname)
			require.NoError(t, err)
			assert.Equal(t, 1, result.Changed)
			primary := "example.com."
			if mname != "" {
				primary = mname + "."
			}
			assert.Equal(t, "example.com. 3600 SOA "+primary+" hostmaster.example.com. 43 3600 600 1209600 60", soa)
			result, err = provisionZone(exec, mname)
			require.NoError(t, err)
			assert.Zero(t, result.Changed, "successful apply must converge without a second rewrite")
			commits := 0
			for _, call := range exec.History() {
				if call.Args[0] == "zone-commit" {
					commits++
				}
			}
			assert.Equal(t, 1, commits)
		})
	}
}
