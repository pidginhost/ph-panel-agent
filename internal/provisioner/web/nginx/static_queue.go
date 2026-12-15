package nginx

import (
	"slices"
	"sync"
	"time"
)

// staticReloadPace is how long after one group of changed site rules the
// next one may start: every reload starts new nginx workers while old ones
// with open connections stay in memory.
const staticReloadPace = 5 * time.Second

// staticQueue holds the activations that wait for their group. The first
// one leads: it waits out the pace and runs the group for all. Whoever
// joins, takes or supersedes holds the config lock; leaving needs only mu,
// so a caller can give up at any time.
type staticQueue struct {
	mu      sync.Mutex
	waiting []*staticMember
	leader  *staticMember
	// last is when the last group that counts for the pace ended.
	last time.Time
}

func (q *staticQueue) join(m *staticMember) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.waiting = append(q.waiting, m)
	q.appoint()
}

// appoint makes the first waiting member the leader if there is none. The
// caller holds mu.
func (q *staticQueue) appoint() {
	if q.leader == nil && len(q.waiting) > 0 {
		q.leader = q.waiting[0]
		q.leader.lead <- struct{}{}
	}
}

// drop removes the waiting members that gone names. The caller holds mu.
func (q *staticQueue) drop(gone func(*staticMember) bool) (dropped []*staticMember) {
	q.waiting = slices.DeleteFunc(q.waiting, func(m *staticMember) bool {
		if !gone(m) {
			return false
		}
		if q.leader == m {
			q.leader = nil
		}
		dropped = append(dropped, m)
		return true
	})
	q.appoint()
	return dropped
}

// leave removes m and reports whether it still waited; if not, its group
// has started and answers it.
func (q *staticQueue) leave(m *staticMember) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.drop(func(w *staticMember) bool { return w == m })) > 0
}

// supersede removes and returns the members that wait to activate a version
// of site.
func (q *staticQueue) supersede(site string) []*staticMember {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.drop(func(w *staticMember) bool { return w.Site == site })
}

// take starts the group: it empties the queue for its leader, and returns
// nothing to a member that no longer leads.
func (q *staticQueue) take(m *staticMember) []*staticMember {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.leader != m {
		return nil
	}
	group := q.waiting
	q.waiting, q.leader = nil, nil
	return group
}

// finish ends the group. later are the members left for the next one, ahead
// of any other; paced tells whether the group counts for the pace.
func (q *staticQueue) finish(later []*staticMember, paced bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if paced {
		q.last = time.Now()
	}
	q.waiting = append(later, q.waiting...)
	q.appoint()
}

// delay is how long the leader still waits.
func (q *staticQueue) delay() time.Duration {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.last.IsZero() {
		return 0
	}
	return staticReloadPace - time.Since(q.last)
}
