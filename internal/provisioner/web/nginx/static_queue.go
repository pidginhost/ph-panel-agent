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

// staticQueue holds the activations that wait for their group. One
// goroutine, runStaticGroups, runs the groups while any wait. Everything
// but leave is called with the config lock held, or by that goroutine;
// leaving needs only mu, so a caller can give up at any time.
type staticQueue struct {
	mu      sync.Mutex
	waiting []*staticMember
	// running is set while the goroutine runs. It ends in the same hold of
	// mu in which it finds nobody waiting, so no member is left without it.
	running bool
	// last is when the last group that counts for the pace ended.
	last time.Time
}

// join adds m and reports whether the caller must start the goroutine.
func (q *staticQueue) join(m *staticMember) (start bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.waiting = append(q.waiting, m)
	start, q.running = !q.running, true
	return start
}

// next tells the goroutine how long the next group has to wait; more is
// false when nobody waits, and the goroutine must end.
func (q *staticQueue) next() (wait time.Duration, more bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.running = len(q.waiting) > 0
	if q.last.IsZero() {
		return 0, q.running
	}
	return staticReloadPace - time.Since(q.last), q.running
}

// take starts a group with everyone who waits.
func (q *staticQueue) take() []*staticMember {
	q.mu.Lock()
	defer q.mu.Unlock()
	group := q.waiting
	q.waiting = nil
	return group
}

// postpone puts a member of the running group back in the queue. Nobody
// joins during the group, so it stays ahead of later calls. A caller that
// gave up before this found its member gone and waits for an answer, which
// this is then.
func (q *staticQueue) postpone(m *staticMember) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if err := m.ctx.Err(); err != nil {
		m.answer(err)
		return
	}
	m.over = true
	q.waiting = append(q.waiting, m)
}

// paced starts the wait for the next group.
func (q *staticQueue) paced() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.last = time.Now()
}

// leave removes m and reports whether it still waited; if not, its group
// has started and answers it.
func (q *staticQueue) leave(m *staticMember) bool {
	return len(q.remove(func(w *staticMember) bool { return w == m })) > 0
}

// supersede removes and returns the members that wait to activate a version
// of site.
func (q *staticQueue) supersede(site string) []*staticMember {
	return q.remove(func(w *staticMember) bool { return w.Site == site })
}

func (q *staticQueue) remove(gone func(*staticMember) bool) (removed []*staticMember) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.waiting = slices.DeleteFunc(q.waiting, func(m *staticMember) bool {
		if !gone(m) {
			return false
		}
		removed = append(removed, m)
		return true
	})
	return removed
}
