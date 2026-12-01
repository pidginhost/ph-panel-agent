package provisioner

import (
	"context"
	"sync"
)

// IssueResult is a CA's answer to one certificate order.
type IssueResult struct {
	Cert, Key []byte
	Err       error
}

// IssueBatch carries certificate orders out of a pass that holds a tenant
// lock. A DNS-01 order waits up to two minutes per name for its challenge
// record to propagate, and the tenant's own changes must not wait behind it.
// The certificate stage requests an order instead of running it and reports
// its names as pending; the reconciler releases the lock, runs the requested
// orders, and re-applies the tenant, whose certificate stage uses each
// result in place of asking the CA again. A batch lives for one tenant's
// reconcile. That pass reads the tenant as it
// is then, so a change made during the wait is never overwritten.
type IssueBatch struct {
	mu       sync.Mutex
	requests []issueRequest
	results  map[string]IssueResult
}

type issueRequest struct {
	key   string
	issue func(context.Context) ([]byte, []byte, error)
}

// NewIssueBatch returns an empty batch.
func NewIssueBatch() *IssueBatch {
	return &IssueBatch{results: make(map[string]IssueResult)}
}

type issueBatchKey struct{}

// WithIssueBatch makes certificate stages under ctx request their orders
// through b.
func WithIssueBatch(ctx context.Context, b *IssueBatch) context.Context {
	return context.WithValue(ctx, issueBatchKey{}, b)
}

// IssueBatchFrom returns the batch WithIssueBatch attached, or nil.
func IssueBatchFrom(ctx context.Context) *IssueBatch {
	b, _ := ctx.Value(issueBatchKey{}).(*IssueBatch)
	return b
}

// Result returns the result of the order named key, if one ran. Results
// stay for the batch's lifetime: a refused SAN order must still read as
// refused in the pass that takes its single-name fallback results.
func (b *IssueBatch) Result(key string) (IssueResult, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	res, ok := b.results[key]
	return res, ok
}

// Request adds the order named key for the next Run, once. key must
// identify the tenant, the challenge and the names.
func (b *IssueBatch) Request(key string, issue func(context.Context) ([]byte, []byte, error)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, r := range b.requests {
		if r.key == key {
			return
		}
	}
	b.requests = append(b.requests, issueRequest{key: key, issue: issue})
}

// Requested counts the orders waiting for Run.
func (b *IssueBatch) Requested() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.requests)
}

// Run runs the requested orders in request order, one at a time, and keeps
// their results. The caller holds no tenant lock. It starts no order once
// ctx has ended.
func (b *IssueBatch) Run(ctx context.Context) {
	b.mu.Lock()
	requests := b.requests
	b.requests = nil
	b.mu.Unlock()
	for _, r := range requests {
		if ctx.Err() != nil {
			return
		}
		cert, key, err := r.issue(ctx)
		b.mu.Lock()
		b.results[r.key] = IssueResult{Cert: cert, Key: key, Err: err}
		b.mu.Unlock()
	}
}
