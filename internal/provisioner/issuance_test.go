package provisioner_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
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
