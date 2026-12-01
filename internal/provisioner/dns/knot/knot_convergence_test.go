package knot_test

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
)

// The reconciler re-applies desired state every tick and treats a
// non-zero Changed as drift it just corrected — that is what gates the
// drift_fixed event and, in other provisioners, a service reload.
//
// This provisioner reported one change per domain on every pass, so a
// converged node emitted "reconciler corrected N drift changes" every
// five minutes forever. A second Provision over unchanged state must
// report nothing.
func TestProvisionIsQuietOnceConverged(t *testing.T) {
	// Mirrors Knot: a zone is absent until it has been conf-set, and
	// present from then on.
	configured := map[string]bool{}
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) >= 2 && args[0] == "conf-read" && strings.HasPrefix(args[1], "zone[") {
			zone := strings.TrimSuffix(strings.TrimPrefix(args[1], "zone["), "]")
			if configured[zone] {
				return platform.CmdResult{ExitCode: 0, Stdout: args[1]}, nil
			}
			// Knot exits non-zero for a zone it does not know.
			return platform.CmdResult{ExitCode: 1, Stderr: "error: (invalid identifier)"}, nil
		}
		if len(args) >= 2 && args[0] == "conf-set" && strings.HasPrefix(args[1], "zone[") {
			zone := strings.TrimSuffix(strings.TrimPrefix(args[1], "zone["), "]")
			configured[zone] = true
		}
		if len(args) == 4 && args[0] == "zone-read" && args[2] == "@" && args[3] == "SOA" {
			return platform.CmdResult{ExitCode: 0, Stdout: args[1] + " 3600 SOA " + args[1] + " hostmaster." + args[1] + " 7 3600 600 1209600 60"}, nil
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})

	p := knot.NewProvisioner(exec)
	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		Domains: []provisioner.DomainInfo{
			{Name: "example.com"},
			{Name: "blog.example.com"},
		},
	}

	first, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 2, first.Changed, "first pass creates both zones")

	second, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 0, second.Changed,
		"a converged node must report no drift; reporting some reloads services and emits an event every tick")
	assert.Empty(t, second.Messages,
		"a no-op pass must not claim it created zones")
}

func TestProvisionReportsRecordDriftForExistingZone(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		switch {
		case len(args) >= 2 && args[0] == "conf-read" && args[1] == "zone[example.com]":
			return platform.CmdResult{ExitCode: 0, Stdout: args[1]}, nil
		case len(args) >= 2 && args[0] == "conf-read":
			return platform.CmdResult{}, nil // Knot prints nothing for an unset item
		case len(args) >= 1 && args[0] == "zone-status":
			return platform.CmdResult{ExitCode: 0, Stdout: "[example.com.] role: master"}, nil
		case len(args) == 4 && args[0] == "zone-read" && args[2] == "@" && args[3] == "SOA":
			return platform.CmdResult{ExitCode: 0, Stdout: "[example.com.] example.com. 3600 SOA example.com. hostmaster.example.com. 1 3600 600 1209600 60"}, nil
		case len(args) >= 1 && args[0] == "zone-read":
			return platform.CmdResult{ExitCode: 0, Stdout: strings.Join([]string{
				"[example.com.] example.com. 3600 SOA example.com. hostmaster.example.com. 1 3600 600 1209600 60",
				"[example.com.] example.com. 3600 A 192.0.2.1",
			}, "\n")}, nil
		default:
			return platform.CmdResult{ExitCode: 0}, nil
		}
	})
	p := knot.NewProvisioner(exec)
	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		Domains: []provisioner.DomainInfo{{
			Name: "example.com",
			DNSRecords: []provisioner.DNSRecord{{
				Name: "@", Type: "A", Data: "192.0.2.2", TTL: 3600,
			}},
		}},
	}

	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed,
		"an applied record diff on an existing zone is corrected drift")
	assert.Contains(t, result.Messages, "records synced: example.com (1 records)")
}
