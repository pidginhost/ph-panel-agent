package reconciler_test

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/reconciler"
)

// ctxProvisioner records whether each Provision call could reach the CA.
type ctxProvisioner struct {
	recordingProvisioner
	deferred []bool
}

func (c *ctxProvisioner) Provision(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	c.mu.Lock()
	c.deferred = append(c.deferred, provisioner.CertificateIssuanceDeferred(ctx))
	c.mu.Unlock()
	return c.recordingProvisioner.Provision(ctx, tenant)
}

// A tenant whose certificate a panel apply left pending is re-applied as
// soon as it is queued, long before the next periodic pass, and that pass
// may contact the CA.
func TestReconcilerIssuesQueuedTenant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		prov := &ctxProvisioner{recordingProvisioner: recordingProvisioner{name: "system"}}
		orch, store := outcomeFixture(t, prov, &agentv1.Tenant{Id: "t1", Username: "alice", Status: "active"})

		emitter := &captureEmitter{}
		r, err := reconciler.New(orch, store, time.Hour, emitter)
		require.NoError(t, err)
		queue := provisioner.NewIssueQueue(4)
		r.SetIssueQueue(queue)

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			r.Run(ctx)
			close(done)
		}()
		defer func() {
			cancel()
			<-done
		}()

		synctest.Wait()
		require.Len(t, prov.getActions(), 1, "initial pass on entry")
		drift := emitter.snapshot()
		require.Len(t, drift, 1, "wait for the entire initial pass, including its event")

		queue.Add("t1")
		synctest.Wait()
		require.Len(t, prov.getActions(), 2, "queued tenant re-applied before the hourly tick")

		prov.mu.Lock()
		assert.Equal(t, []bool{false, false}, prov.deferred, "reconciler passes may issue certificates")
		prov.mu.Unlock()
		assert.Equal(t, drift, emitter.snapshot(), "issuing a queued certificate is not drift")

		queue.Add("t1")
		synctest.Wait()
		require.Len(t, prov.getActions(), 3, "and again when asked again")
	})
}

func TestQueuedIssuanceRunsHostChecks(t *testing.T) {
	for _, initiallyFailed := range []bool{false, true} {
		name := "host changes after initial pass"
		if initiallyFailed {
			name = "initial host check failed"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				prov := &recordingProvisioner{name: "system"}
				orch, store := outcomeFixture(t, prov, &agentv1.Tenant{Id: "t1", Username: "alice", Status: "active"})
				events := &captureEmitter{}
				r, err := reconciler.New(orch, store, time.Hour, events)
				require.NoError(t, err)
				queue := provisioner.NewIssueQueue(4)
				r.SetIssueQueue(queue)
				failed, checks := initiallyFailed, 0
				r.AddHostCheck("distro php-fpm", func(context.Context) error {
					checks++
					if failed {
						return assert.AnError
					}
					return nil
				})
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan struct{})
				go func() { defer close(done); r.Run(ctx) }()
				defer func() { cancel(); <-done }()
				synctest.Wait()
				require.Equal(t, 1, checks)
				before := len(prov.getActions())
				beforeEvents := len(events.snapshot())

				failed = true
				queue.Add("t1")
				synctest.Wait()
				assert.Equal(t, 2, checks, "each queued pass must check host invariants")
				assert.Len(t, prov.getActions(), before, "failed host checks block queued tenant changes")
				got := events.snapshot()
				require.Len(t, got, beforeEvents+1)
				assert.Equal(t, "reconcile_failed", got[len(got)-1].Type)
				assert.Equal(t, "host", got[len(got)-1].Metadata["phase"])

				failed = false
				queue.Add("t1")
				synctest.Wait()
				assert.Equal(t, 3, checks)
				assert.Len(t, prov.getActions(), before+1, "queued issuance resumes after host recovery")
				assert.Equal(t, got, events.snapshot(), "successful queued work is not drift")
			})
		})
	}
}
