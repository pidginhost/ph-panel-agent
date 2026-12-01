package knot_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
)

// staleKnot holds zone transactions an earlier process left open. Like
// Knot, it refuses a configuration transaction beside any zone transaction.
type staleKnot struct {
	mu         sync.Mutex
	open       map[string]bool
	zones      []string // zone-status order
	aborts     []string
	conf       bool
	confBegins int
	confAborts int
	// lostConfBegin opens the configuration transaction and then fails the
	// knotc call, as a caller canceled after knotd received the begin.
	lostConfBegin context.CancelFunc
	confAbortErr  error // the abort context's state when knotc ran
	confAbortLeft time.Duration
}

func (k *staleKnot) Run(ctx context.Context, _ string, args ...string) (platform.CmdResult, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if args[0] != "conf-abort" {
		if err := ctx.Err(); err != nil {
			return platform.CmdResult{}, err
		}
	}
	switch args[0] {
	case "conf-begin":
		k.confBegins++
		if k.conf || len(k.open) > 0 {
			return platform.CmdResult{ExitCode: 1, Stdout: "error: (too many transactions)"}, nil
		}
		k.conf = true
		if k.lostConfBegin != nil {
			k.lostConfBegin()
			k.lostConfBegin = nil
			return platform.CmdResult{}, context.Canceled
		}
	case "conf-commit":
		k.conf = false
	case "conf-abort":
		k.confAborts++
		k.confAbortErr = ctx.Err()
		deadline, _ := ctx.Deadline()
		k.confAbortLeft = time.Until(deadline)
		if !k.conf {
			return platform.CmdResult{ExitCode: 1, Stdout: "error: (no active transaction)"}, nil
		}
		k.conf = false
	case "conf-read":
		return platform.CmdResult{ExitCode: 1, Stdout: "error: (invalid identifier)"}, nil
	case "zone-begin":
		if k.open[args[1]] {
			return platform.CmdResult{ExitCode: 1, Stdout: "error: (too many transactions)"}, nil
		}
		k.open[args[1]] = true
	case "zone-commit":
		delete(k.open, args[1])
	case "zone-abort":
		k.aborts = append(k.aborts, args[1])
		if !k.open[args[1]] {
			return platform.CmdResult{ExitCode: 1, Stdout: "error: (no active transaction)"}, nil
		}
		delete(k.open, args[1])
	case "zone-status":
		var lines []string
		for _, z := range k.zones {
			if len(args) > 1 && args[1] != z {
				continue
			}
			txn := "none"
			if k.open[z] {
				txn = "open"
			}
			lines = append(lines, "["+z+"] role: master | serial: 1 | transaction: "+txn+" | freeze: no")
		}
		return platform.CmdResult{Stdout: strings.Join(lines, "\n")}, nil
	}
	return platform.CmdResult{}, nil
}

func tenantZones(zones ...string) func(string) (bool, error) {
	return func(z string) (bool, error) {
		return slices.Contains(zones, strings.ToLower(strings.TrimSuffix(z, "."))), nil
	}
}

// A transaction an interrupted update left on a tenant zone is aborted, and
// the record sync that found it converges.
func TestSyncRecordsRecoversStaleTenantTransaction(t *testing.T) {
	k := &staleKnot{open: map[string]bool{"tenant.example.": true}, zones: []string{"tenant.example."}}
	p := knot.NewProvisioner(k).WithTenantZones(tenantZones("tenant.example"))

	err := p.SyncRecords(t.Context(), "tenant.example", []provisioner.DNSRecord{{Name: "www", Type: "A", Data: "192.0.2.10", TTL: 300}})

	require.NoError(t, err)
	assert.Equal(t, []string{"tenant.example."}, k.aborts)
	assert.Empty(t, k.open, "the retried transaction is committed")
}

// An operator's zone keeps its open transaction: it may be an edit in
// progress. The sync fails instead.
func TestSyncRecordsLeavesOperatorTransaction(t *testing.T) {
	k := &staleKnot{open: map[string]bool{"operator.example.": true}, zones: []string{"operator.example."}}
	p := knot.NewProvisioner(k).WithTenantZones(tenantZones("tenant.example"))

	err := p.SyncRecords(t.Context(), "operator.example", []provisioner.DNSRecord{{Name: "www", Type: "A", Data: "192.0.2.10", TTL: 300}})

	require.ErrorContains(t, err, "too many transactions")
	assert.Empty(t, k.aborts)
	assert.True(t, k.open["operator.example."])
}

// At startup the agent aborts what an earlier process left open on tenant
// and agent-owned cluster zones, and only there.
func TestAbortStaleZoneTransactions(t *testing.T) {
	k := &staleKnot{
		open:  map[string]bool{"tenant.example.": true, "copy.example.": true, "operator.example.": true},
		zones: []string{"tenant.example.", "copy.example.", "operator.example.", "idle.example."},
	}
	owned := &memOwnership{cur: dnscluster.OwnedObjects{ObjectSet: dnscluster.ObjectSet{SecondaryZones: []string{"copy.example"}}}}
	p := knot.NewProvisioner(k).WithOwnershipStore(owned).WithTenantZones(tenantZones("tenant.example", "idle.example"))

	require.NoError(t, p.AbortStaleZoneTransactions(t.Context()))

	assert.ElementsMatch(t, []string{"tenant.example.", "copy.example."}, k.aborts)
	assert.Equal(t, map[string]bool{"operator.example.": true}, k.open)
}

// Without the tenant zone check (before the cluster applier is wired) no
// zone counts as the agent's, so nothing is aborted.
func TestAbortStaleZoneTransactionsWithoutOwnership(t *testing.T) {
	k := &staleKnot{open: map[string]bool{"tenant.example.": true}, zones: []string{"tenant.example."}}
	require.NoError(t, knot.NewProvisioner(k).AbortStaleZoneTransactions(t.Context()))
	assert.Empty(t, k.aborts)
	assert.True(t, k.open["tenant.example."])
}

// Leaked zone transactions blocked every conf-begin in the lab, so no new
// zone could be created. A refused conf-begin sweeps tenant and owned
// cluster zones and begins once more.
func TestConfigurationBeginRecoversStaleZoneTransactions(t *testing.T) {
	k := &staleKnot{open: map[string]bool{"tenant.example.": true}, zones: []string{"tenant.example."}}
	p := knot.NewProvisioner(k).WithTenantZones(tenantZones("tenant.example"))

	_, err := p.CreateZone(t.Context(), "new.example")
	require.NoError(t, err)

	assert.Equal(t, []string{"tenant.example."}, k.aborts)
	assert.Equal(t, 2, k.confBegins)
	assert.False(t, k.conf, "the retried transaction is committed")
}

// An operator zone's open transaction is not the agent's to abort; the
// configuration change fails after one retry.
func TestConfigurationBeginLeavesOperatorTransaction(t *testing.T) {
	k := &staleKnot{open: map[string]bool{"operator.example.": true}, zones: []string{"operator.example."}}
	p := knot.NewProvisioner(k).WithTenantZones(tenantZones("tenant.example"))

	_, err := p.CreateZone(t.Context(), "new.example")

	require.ErrorContains(t, err, "too many transactions")
	assert.Empty(t, k.aborts)
	assert.True(t, k.open["operator.example."])
	assert.Equal(t, 2, k.confBegins, "one retry")
	assert.Zero(t, k.confAborts, "Knot refused the begin, so there is nothing to abort")
}

// A conf-begin knotd received before the caller was canceled is aborted on
// a bounded context independent of the caller's.
func TestConfigurationBeginCanceledAfterSendIsAborted(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	k := &staleKnot{open: map[string]bool{}, lostConfBegin: cancel}
	p := knot.NewProvisioner(k)

	_, err := p.CreateZone(ctx, "new.example")

	require.ErrorIs(t, err, context.Canceled)
	assert.False(t, k.conf, "the transaction knotd opened must not outlive the canceled call")
	assert.Equal(t, 1, k.confAborts)
	assert.NoError(t, k.confAbortErr, "cleanup is independent of the caller's cancellation")
	assert.Positive(t, k.confAbortLeft, "cleanup must be bounded")
	assert.LessOrEqual(t, k.confAbortLeft, 5*time.Second)
	_, err = p.CreateZone(t.Context(), "new.example")
	require.NoError(t, err, "retry must converge")
}

// An interrupted OS process is not a daemon refusal, even without cancellation.
func TestConfigurationBeginKilledProcess(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		t.Run(fmt.Sprint(canceled), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			k := &staleKnot{open: map[string]bool{}}
			runner := transactionRunFunc(func(ctx context.Context, command string, args ...string) (platform.CmdResult, error) {
				res, err := k.Run(ctx, command, args...)
				if args[0] == "conf-begin" && err == nil && res.ExitCode == 0 {
					if canceled {
						cancel()
					}
					return platform.CmdResult{ExitCode: -1}, nil
				}
				return res, err
			})
			_, err := knot.NewProvisioner(runner).CreateZone(ctx, "new.example")
			require.Error(t, err)
			if canceled {
				require.ErrorIs(t, err, context.Canceled)
			}
			assert.False(t, k.conf)
			assert.Equal(t, 1, k.confAborts)
			assert.NoError(t, k.confAbortErr)
			assert.Positive(t, k.confAbortLeft)
		})
	}
}

func TestConfigurationRetryCanceledLeavesOperatorAlone(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	k := &staleKnot{conf: true}
	runner := transactionRunFunc(func(ctx context.Context, command string, args ...string) (platform.CmdResult, error) {
		if args[0] == "zone-status" {
			cancel()
		}
		return k.Run(ctx, command, args...)
	})
	_, err := knot.NewProvisioner(runner).CreateZone(ctx, "new.example")
	require.ErrorIs(t, err, context.Canceled)
	assert.True(t, k.conf)
	assert.Zero(t, k.confAborts)
	assert.Equal(t, 1, k.confBegins)
}

type transactionRunFunc func(context.Context, string, ...string) (platform.CmdResult, error)

func (f transactionRunFunc) Run(ctx context.Context, name string, args ...string) (platform.CmdResult, error) {
	return f(ctx, name, args...)
}
