package sites

import (
	"sync"
	"time"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
)

// resultTTL is how long the outcome of a deploy is kept for a caller that
// lost the answer; the panel repeats a call for an hour.
const resultTTL = 2 * time.Hour

type resultKey struct{ tenantID, site, releaseID string }

// result is what this process knows about one deploy: what it unpacked while
// the version is not live, then its answer.
type result struct {
	extracted *sitefs.Extracted
	response  *agentv1.DeploySiteResponse
	expires   time.Time
}

// finished returns the deploy's answer, nil while it has none.
func (r *result) finished() *agentv1.DeploySiteResponse {
	if r == nil {
		return nil
	}
	return r.response
}

// unpacked returns what an unfinished deploy extracted, or nil.
func (r *result) unpacked() *sitefs.Extracted {
	if r == nil || r.response != nil {
		return nil
	}
	return r.extracted
}

// results holds the deploys of the last resultTTL. They are lost with the
// process; the versions on disk then tell what was done.
type results struct {
	mu    sync.Mutex
	byKey map[resultKey]*result
	now   func() time.Time
}

func newResults() *results {
	return &results{byKey: map[resultKey]*result{}, now: time.Now}
}

func (r *results) get(key resultKey) *result {
	r.mu.Lock()
	defer r.mu.Unlock()
	got := r.byKey[key]
	if got == nil || !r.now().Before(got.expires) {
		return nil
	}
	return got
}

func (r *results) unpacked(key resultKey, x *sitefs.Extracted) { r.put(key, &result{extracted: x}) }

func (r *results) finish(key resultKey, resp *agentv1.DeploySiteResponse) {
	r.put(key, &result{response: resp})
}

func (r *results) put(key resultKey, got *result) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	for k, old := range r.byKey {
		if !now.Before(old.expires) {
			delete(r.byKey, k)
		}
	}
	got.expires = now.Add(resultTTL)
	r.byKey[key] = got
}

func (r *results) drop(key resultKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.byKey, key)
}
