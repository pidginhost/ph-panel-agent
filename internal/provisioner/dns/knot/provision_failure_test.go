package knot_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
)

// A record-sync failure must surface as a Provision error. Zone creation
// succeeding does not make the provision successful: the orchestrator has
// to see the failure so an idempotent re-push re-syncs the records.
func TestKnotProvisionFailsWhenRecordSyncFails(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		// CreateZone idempotency probe: report "not configured" so it proceeds.
		if len(args) >= 2 && args[0] == "conf-read" && strings.HasPrefix(args[1], "zone[") {
			return platform.CmdResult{ExitCode: 1, Stderr: "error: (item not found)"}, nil
		}
		// zone-read is used only by SyncRecords; fail it to fail the sync.
		if len(args) >= 1 && args[0] == "zone-read" {
			return platform.CmdResult{ExitCode: 1, Stderr: "boom"}, nil
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	p := knot.NewProvisioner(exec)
	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "record sync")
	assert.Contains(t, err.Error(), "example.com")
}

// A sync failure on one domain must not abort the loop: the remaining
// domains are still provisioned, and the aggregated failure surfaces once
// every domain has been attempted.
func TestKnotProvisionAttemptsAllDomainsThenFails(t *testing.T) {
	var confSetZones []string
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) >= 2 && args[0] == "conf-read" && strings.HasPrefix(args[1], "zone[") {
			return platform.CmdResult{ExitCode: 1, Stderr: "error: (item not found)"}, nil
		}
		if len(args) >= 2 && args[0] == "conf-set" {
			confSetZones = append(confSetZones, args[1])
		}
		if len(args) >= 2 && args[0] == "zone-read" && args[1] == "fail.example.com." {
			return platform.CmdResult{ExitCode: 1, Stderr: "boom"}, nil
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	p := knot.NewProvisioner(exec)
	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		Domains: []provisioner.DomainInfo{
			{Name: "fail.example.com"},
			{Name: "ok.example.com"},
		},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "fail.example.com")
	// The second domain must still have been provisioned.
	assert.Contains(t, confSetZones, "zone[ok.example.com]")
}

func TestKnotProvisionJoinsRecordSyncFailuresAfterAttemptingEveryDomain(t *testing.T) {
	errFailOne := errors.New("fail-one sync")
	errFailTwo := errors.New("fail-two sync")
	syncFailures := map[string]error{
		"fail-one.example.com.": errFailOne,
		"fail-two.example.com.": errFailTwo,
	}
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) >= 2 && args[0] == "conf-read" && strings.HasPrefix(args[1], "zone[") {
			return platform.CmdResult{ExitCode: 1, Stderr: "error: (item not found)"}, nil
		}
		if len(args) >= 2 && args[0] == "zone-read" {
			if err := syncFailures[args[1]]; err != nil {
				return platform.CmdResult{}, err
			}
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	p := knot.NewProvisioner(exec)
	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		Domains: []provisioner.DomainInfo{
			{Name: "fail-one.example.com"},
			{Name: "ok.example.com"},
			{Name: "fail-two.example.com"},
		},
	}

	result, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Nil(t, result)
	assert.ErrorIs(t, err, errFailOne)
	assert.ErrorIs(t, err, errFailTwo)
	assert.Contains(t, err.Error(), "dns provisioning failed for 2 zone(s)")

	var joined interface{ Unwrap() []error }
	require.ErrorAs(t, err, &joined, "aggregated sync failures must remain inspectable as joined errors")
	assert.Len(t, joined.Unwrap(), 2)

	var zoneReads []string
	for _, call := range exec.History() {
		if len(call.Args) >= 2 && call.Args[0] == "zone-read" {
			zoneReads = append(zoneReads, call.Args[1])
		}
	}
	assert.Equal(t, []string{
		"fail-one.example.com.",
		"ok.example.com.",
		"fail-two.example.com.",
	}, zoneReads)
}

func TestKnotProvisionHardAbortsOnZoneLifecycleFailures(t *testing.T) {
	tests := []struct {
		name      string
		failArgs  []string
		tenant    *provisioner.TenantInfo
		forbidden []string
	}{
		{
			name:     "removed domain delete failure",
			failArgs: []string{"conf-unset", "zone[old.example.com]"},
			tenant: &provisioner.TenantInfo{
				ID:             "t1",
				Username:       "alice",
				RemovedDomains: []provisioner.DomainInfo{{Name: "old.example.com"}},
				Domains:        []provisioner.DomainInfo{{Name: "after-delete.example.com"}},
			},
			forbidden: []string{
				"conf-read zone[after-delete.example.com]",
				"zone-read after-delete.example.com.",
			},
		},
		{
			name:     "domain create failure",
			failArgs: []string{"conf-set", "zone[fail-create.example.com]"},
			tenant: &provisioner.TenantInfo{
				ID:       "t1",
				Username: "alice",
				Domains: []provisioner.DomainInfo{
					{Name: "fail-create.example.com"},
					{Name: "after-create.example.com"},
				},
			},
			forbidden: []string{
				"zone-read fail-create.example.com.",
				"conf-read zone[after-create.example.com]",
				"zone-read after-create.example.com.",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lifecycleErr := errors.New("lifecycle failed")
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
				if len(args) >= 2 && args[0] == "conf-read" && strings.HasPrefix(args[1], "zone[") {
					if tt.failArgs[0] == "conf-unset" && args[1] == tt.failArgs[1] {
						return platform.CmdResult{Stdout: args[1]}, nil
					}
					return platform.CmdResult{ExitCode: 1, Stderr: "error: (item not found)"}, nil
				}
				if stringSlicesEqual(args, tt.failArgs) {
					return platform.CmdResult{}, lifecycleErr
				}
				return platform.CmdResult{ExitCode: 0}, nil
			})
			p := knot.NewProvisioner(exec)

			result, err := p.Provision(context.Background(), tt.tenant)
			require.Error(t, err)
			assert.ErrorIs(t, err, lifecycleErr)
			assert.Nil(t, result)

			calls := knotcCalls(exec.History())
			for _, forbidden := range tt.forbidden {
				assert.NotContains(t, calls, forbidden)
			}
		})
	}
}

func knotcCalls(history []platform.CmdRecord) []string {
	calls := make([]string, 0, len(history))
	for _, call := range history {
		if call.Command == "knotc" {
			calls = append(calls, strings.Join(call.Args, " "))
		}
	}
	return calls
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
