package reconciler_test

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/reconciler"
)

// The pass after a start and the one a queued certificate asks for both
// leave an account alone that a static node cannot serve, and say why.
func TestReconcilerRefusesOnStaticNode(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &recordingProvisioner{name: "system"}
		orch, store := outcomeFixture(t, p,
			&agentv1.Tenant{Id: "bad", Username: "alice", Runtime: &agentv1.RuntimeConfig{Runtime: "php"}},
			// A suspended one stays closed, whatever else is stored for it.
			&agentv1.Tenant{Id: "closed", Username: "carol", Status: "suspended", Runtime: &agentv1.RuntimeConfig{Runtime: "php"}},
			&agentv1.Tenant{Id: "good", Username: "bob", Runtime: &agentv1.RuntimeConfig{Runtime: "static"}},
		)
		orch.WithStaticProfile()
		before, err := orchestrator.LoadDesiredState(store)
		require.NoError(t, err)
		events := &captureEmitter{}
		r, err := reconciler.New(orch, store, time.Hour, events)
		require.NoError(t, err)
		queue := provisioner.NewIssueQueue(1)
		r.SetIssueQueue(queue)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); r.Run(ctx) }()
		defer func() { cancel(); <-done }()
		synctest.Wait()
		queue.Add("bad")
		synctest.Wait()

		var failures []string
		for _, e := range events.snapshot() {
			if e.Type == "reconcile_failed" {
				assert.Equal(t, "bad", e.Metadata["tenant"])
				failures = append(failures, e.Metadata["error"])
			}
		}
		const want = `apply: static node: alice: runtime "php"`
		assert.Equal(t, []string{want, want}, failures)
		assert.Equal(t, []string{"suspend:carol", "provision:bob"}, p.getActions())
		after, err := orchestrator.LoadDesiredState(store)
		require.NoError(t, err)
		assert.Equal(t, before.String(), after.String())
	})
}
