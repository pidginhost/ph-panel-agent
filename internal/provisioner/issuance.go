package provisioner

import "context"

type deferIssuanceKey struct{}

// DeferCertificateIssuance marks ctx as a panel-driven apply. Certificate
// stages then do no CA work: a domain that needs a certificate is reported as
// pending and queued for background issuance instead. A CA round trip takes
// seconds to minutes and must not hold the tenant's change, which the panel
// waits on with a short deadline, nor fail it for a CA-side refusal.
func DeferCertificateIssuance(ctx context.Context) context.Context {
	return context.WithValue(ctx, deferIssuanceKey{}, true)
}

// CertificateIssuanceDeferred reports whether ctx came from
// DeferCertificateIssuance.
func CertificateIssuanceDeferred(ctx context.Context) bool {
	deferred, _ := ctx.Value(deferIssuanceKey{}).(bool)
	return deferred
}

// IssueQueue carries tenants the reconciler re-applies soon: those with
// certificates pending background issuance, which it issues on its own pass,
// and those whose static site an activation left for a pass to settle. Add
// never blocks; a dropped entry is picked up by the next periodic reconcile
// pass.
type IssueQueue struct {
	ch chan string
}

// NewIssueQueue returns a queue with room for size waiting tenants.
func NewIssueQueue(size int) *IssueQueue {
	if size < 1 {
		size = 1
	}
	return &IssueQueue{ch: make(chan string, size)}
}

// Add queues tenantID for background issuance. Safe on a nil queue.
func (q *IssueQueue) Add(tenantID string) {
	if q == nil || tenantID == "" {
		return
	}
	select {
	case q.ch <- tenantID:
	default:
	}
}

// C delivers queued tenant IDs. A nil queue returns a nil channel, which
// blocks forever in a select.
func (q *IssueQueue) C() <-chan string {
	if q == nil {
		return nil
	}
	return q.ch
}
