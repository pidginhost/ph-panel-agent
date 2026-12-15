package provisioner_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

func TestDeferCertificateIssuance(t *testing.T) {
	assert.False(t, provisioner.CertificateIssuanceDeferred(context.Background()))
	assert.True(t, provisioner.CertificateIssuanceDeferred(provisioner.DeferCertificateIssuance(context.Background())))
}

func TestIssueQueueNeverBlocks(t *testing.T) {
	q := provisioner.NewIssueQueue(1)
	q.Add("a")
	q.Add("b") // full: dropped, the next periodic pass covers it
	q.Add("")
	assert.Equal(t, "a", <-q.C())
	select {
	case id := <-q.C():
		t.Fatalf("unexpected %q", id)
	default:
	}

	var nilQueue *provisioner.IssueQueue
	nilQueue.Add("a")
	assert.Nil(t, nilQueue.C())
}

// A caller may ask for the same tenant again and again while it waits. It
// takes one place, or the others' requests would be dropped.
func TestIssueQueueHoldsATenantOnce(t *testing.T) {
	q := provisioner.NewIssueQueue(2)
	for range 5 {
		q.Add("t1")
	}
	q.Add("t2")
	q.Add("t3")
	require.Equal(t, "t1", <-q.C())
	q.Taken("t1")
	// Its pass may have read the state already, so a request from now on
	// is a new one.
	q.Add("t1")
	q.Add("t1")
	require.Equal(t, "t2", <-q.C())
	q.Taken("t2")
	require.Equal(t, "t1", <-q.C())
	q.Taken("t1")
	require.Empty(t, q.C())

	// One that found no room is not taken for waiting.
	q.Add("t3")
	require.Equal(t, "t3", <-q.C())

	var none *provisioner.IssueQueue
	none.Taken("t1")
}
