package reconciler_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/reconciler"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

type outcomeProvisioner struct {
	recordingProvisioner
	apply func(context.Context, *provisioner.TenantInfo) (*provisioner.Result, error)
}

func (p *outcomeProvisioner) Provision(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	return p.apply(ctx, tenant)
}

func (p *outcomeProvisioner) Suspend(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	return p.apply(ctx, tenant)
}

func outcomeFixture(t *testing.T, p provisioner.Provisioner, tenants ...*agentv1.Tenant) (*orchestrator.Orchestrator, *state.Store) {
	t.Helper()
	reg := provisioner.NewRegistry()
	reg.Register(p)
	orch := orchestrator.New(reg, "/home", true, false, false)
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: tenants}))
	return orch, store
}

func TestReconcilerReportsApplyOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name        string
		status      string
		runtime     string
		changed     int
		wantChanges string
	}{
		{name: "provision failure", status: "active", wantChanges: "1"},
		{name: "suspend failure", status: "suspended", wantChanges: "1"},
		{name: "partial correction", status: "active", changed: 2, wantChanges: "3"},
		{name: "missing provisioner", status: "active", runtime: "php", wantChanges: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := &outcomeProvisioner{
					recordingProvisioner: recordingProvisioner{name: "system"},
					apply: func(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
						if tenant.ID == "bad" {
							return &provisioner.Result{Changed: tc.changed}, errors.New("apply failed")
						}
						return &provisioner.Result{Changed: 1}, nil
					},
				}
				orch, store := outcomeFixture(t, p,
					&agentv1.Tenant{Id: "bad", Username: "alice", Status: tc.status, Runtime: &agentv1.RuntimeConfig{Runtime: tc.runtime}},
					&agentv1.Tenant{Id: "good", Username: "bob", Status: "active"},
				)
				events := &captureEmitter{}
				r, err := reconciler.New(orch, store, time.Hour, events)
				require.NoError(t, err)
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan struct{})
				go func() { defer close(done); r.Run(ctx) }()
				defer func() { cancel(); <-done }()
				synctest.Wait()

				got := events.snapshot()
				require.Len(t, got, 2, "report the failed tenant and corrections, including later tenants")
				assert.Equal(t, "reconcile_failed", got[0].Type)
				assert.Equal(t, "warn", got[0].Severity)
				assert.Equal(t, "apply", got[0].Metadata["phase"])
				assert.Equal(t, "bad", got[0].Metadata["tenant"])
				assert.NotEmpty(t, got[0].Metadata["error"])
				assert.Equal(t, "drift_fixed", got[1].Type)
				assert.Equal(t, tc.wantChanges, got[1].Metadata["changes"])
				assert.Equal(t, tc.wantChanges, got[1].Metadata["provisioner.system"])
			})
		})
	}
}

func TestReconcilerReportsCorrectionsBeforeShutdown(t *testing.T) {
	for _, waiting := range []bool{false, true} {
		name := "during provision"
		if waiting {
			name = "waiting for tenant lock"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := &outcomeProvisioner{
					recordingProvisioner: recordingProvisioner{name: "system"},
					apply: func(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
						if tenant.ID == "busy" {
							<-ctx.Done()
							return nil, ctx.Err()
						}
						return &provisioner.Result{Changed: 1}, nil
					},
				}
				orch, store := outcomeFixture(t, p,
					&agentv1.Tenant{Id: "done", Username: "alice", Status: "active"},
					&agentv1.Tenant{Id: "busy", Username: "bob", Status: "active"},
				)
				if waiting {
					unlock, err := store.TenantLocks().Lock(context.Background(), "busy")
					require.NoError(t, err)
					defer unlock()
				}
				events := &captureEmitter{}
				r, err := reconciler.New(orch, store, time.Hour, events)
				require.NoError(t, err)
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan struct{})
				go func() { defer close(done); r.Run(ctx) }()
				defer func() { cancel(); <-done }()
				synctest.Wait()
				cancel()
				<-done

				got := events.snapshot()
				require.Len(t, got, 1, "shutdown is not a failure and must retain completed corrections")
				assert.Equal(t, "drift_fixed", got[0].Type)
				assert.Equal(t, "1", got[0].Metadata["changes"])
				assert.Equal(t, "1", got[0].Metadata["provisioner.system"])
			})
		})
	}
}

// Host checks re-assert host-level invariants on every pass, before and
// independent of tenants. Failure blocks tenant changes until a later pass
// restores the invariant.
func TestReconcilerRunsHostChecksEveryPass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var applied, passes atomic.Int32
		p := &outcomeProvisioner{
			recordingProvisioner: recordingProvisioner{name: "system"},
			apply: func(context.Context, *provisioner.TenantInfo) (*provisioner.Result, error) {
				applied.Add(1)
				return &provisioner.Result{}, nil
			},
		}
		orch, store := outcomeFixture(t, p, &agentv1.Tenant{Id: "t1", Username: "alice", Status: "active"})
		events := &captureEmitter{}
		r, err := reconciler.New(orch, store, time.Hour, events)
		require.NoError(t, err)
		r.AddHostCheck("distro php-fpm", func(context.Context) error {
			if passes.Add(1) <= 2 {
				return errors.New("mask failed")
			}
			return nil
		})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); r.Run(ctx) }()
		defer func() { cancel(); <-done }()
		synctest.Wait()
		time.Sleep(time.Hour + time.Second)
		synctest.Wait()

		assert.Equal(t, int32(2), passes.Load(), "the entry pass and the first tick")
		assert.Zero(t, applied.Load(), "a failed host check must block tenant changes")
		got := events.snapshot()
		require.Len(t, got, 2)
		for _, ev := range got {
			assert.Equal(t, "reconcile_failed", ev.Type)
			assert.Equal(t, "host", ev.Metadata["phase"])
			assert.Equal(t, "distro php-fpm", ev.Metadata["check"])
			assert.Contains(t, ev.Metadata["error"], "mask failed")
		}
		time.Sleep(time.Hour)
		synctest.Wait()
		assert.Equal(t, int32(3), passes.Load())
		assert.Equal(t, int32(1), applied.Load(), "tenant reconciliation resumes after recovery")
	})
}
