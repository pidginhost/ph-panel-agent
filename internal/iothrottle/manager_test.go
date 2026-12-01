package iothrottle

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// fakeMeter returns counters that grow by step bytes (write side) on every
// Read, so the Manager sees a steady rate. If panicOn > 0 it panics on that
// Read call to exercise the recover/thaw path.
type fakeMeter struct {
	mu       sync.Mutex
	cgid     uint64
	step     uint64
	calls    int
	panicOn  int
	writeAcc uint64
}

func (f *fakeMeter) Read() (map[uint64]TenantIO, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.panicOn > 0 && f.calls == f.panicOn {
		panic("fake meter boom")
	}
	f.writeAcc += f.step
	return map[uint64]TenantIO{f.cgid: {WriteBytes: f.writeAcc}}, nil
}

type pruningMeter struct {
	readings map[uint64]TenantIO
	deleted  []uint64
}

func (m *pruningMeter) Read() (map[uint64]TenantIO, error) {
	out := make(map[uint64]TenantIO, len(m.readings))
	for id, io := range m.readings {
		out[id] = io
	}
	return out, nil
}

func (m *pruningMeter) Delete(cgroupID uint64) error {
	m.deleted = append(m.deleted, cgroupID)
	return nil
}

// fakeActuator records freeze/thaw and tracks the live frozen set.
type fakeActuator struct {
	mu          sync.Mutex
	frozenSet   map[string]bool
	freezeCalls int
	thawCalls   int
}

func newFakeActuator() *fakeActuator { return &fakeActuator{frozenSet: map[string]bool{}} }

func (a *fakeActuator) freeze(tenant string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.frozenSet[tenant] = true
	a.freezeCalls++
	return nil
}
func (a *fakeActuator) thaw(tenant string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.frozenSet[tenant] = false
	a.thawCalls++
	return nil
}
func (a *fakeActuator) isFrozen(tenant string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.frozenSet[tenant]
}
func (a *fakeActuator) freezes() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.freezeCalls
}

func testConfig() Config {
	return Config{Enabled: true, Window: 20 * time.Millisecond, MaxFreeze: 5 * time.Millisecond, MaxFraction: 0.8}
}

func oneTenant() TenantSource {
	return func() []TenantBudget {
		// 1 MiB/s write budget; read unlimited. The fake meter drives writes.
		return []TenantBudget{{Name: "alice", CgroupID: 1, WriteBPS: 1 << 20}}
	}
}

func TestManager_FreezesOverBudgetThenThaws(t *testing.T) {
	// 10 MiB per 20ms window -> ~500 MiB/s, far over the 1 MiB/s budget.
	meter := &fakeMeter{cgid: 1, step: 10 << 20}
	act := newFakeActuator()
	m := NewManager(testConfig(), meter, act, oneTenant(), nil)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	<-done

	assert.Greater(t, act.freezes(), 0, "an over-budget tenant must be frozen at least once")
	assert.False(t, act.isFrozen("alice"), "tenant must not be left frozen after the manager stops")
}

func TestManager_WithinBudgetNeverFreezes(t *testing.T) {
	// 1 KiB per window -> well under 1 MiB/s.
	meter := &fakeMeter{cgid: 1, step: 1 << 10}
	act := newFakeActuator()
	m := NewManager(testConfig(), meter, act, oneTenant(), nil)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	<-done

	assert.Zero(t, act.freezes(), "a within-budget tenant must never be frozen")
}

func TestManager_DisabledNeverFreezes(t *testing.T) {
	meter := &fakeMeter{cgid: 1, step: 100 << 20}
	act := newFakeActuator()
	cfg := testConfig()
	cfg.Enabled = false
	m := NewManager(cfg, meter, act, oneTenant(), nil)

	m.tick(context.Background())

	assert.Zero(t, act.freezes(), "disabled throttle must not freeze tenants")
	assert.False(t, act.isFrozen("alice"))
}

func TestManager_PrunesInactiveMeterEntries(t *testing.T) {
	meter := &pruningMeter{
		readings: map[uint64]TenantIO{
			1:  {WriteBytes: 10},
			99: {WriteBytes: 20},
		},
	}
	act := newFakeActuator()
	cfg := testConfig()
	cfg.Enabled = false
	m := NewManager(cfg, meter, act, oneTenant(), nil)
	m.last[99] = TenantIO{WriteBytes: 15}

	m.tick(context.Background())

	assert.ElementsMatch(t, []uint64{uint64(99)}, meter.deleted)
	assert.NotContains(t, m.last, uint64(99), "inactive cgroup ids must not stay in the manager baseline")
	assert.Contains(t, m.last, uint64(1))
}

// Child entries are redundant: the tenant's counter already contains their
// bytes. Only the tenant counter should be retained in the baseline.
func TestManager_UsesHierarchicalTenantCounter(t *testing.T) {
	meter := &pruningMeter{readings: map[uint64]TenantIO{
		1: {WriteBytes: 10 << 20},
		2: {WriteBytes: 10 << 20},
	}}
	act := newFakeActuator()
	m := NewManager(testConfig(), meter, act, func() []TenantBudget {
		return []TenantBudget{{Name: "alice", CgroupID: 1, WriteBPS: 1 << 20}}
	}, nil)

	m.tick(context.Background())
	m.tick(context.Background())

	assert.Greater(t, act.freezes(), 0, "the command's writes must count against the tenant budget")
	assert.Contains(t, m.last, uint64(1))
	assert.NotContains(t, m.last, uint64(2))
}

func TestManager_ThawsOnCancelMidFreeze(t *testing.T) {
	// Long freeze slice so cancel lands while a tenant is frozen.
	cfg := Config{Enabled: true, Window: 20 * time.Millisecond, MaxFreeze: 5 * time.Second, MaxFraction: 0.9}
	meter := &fakeMeter{cgid: 1, step: 100 << 20}
	act := newFakeActuator()
	m := NewManager(cfg, meter, act, oneTenant(), nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()

	// Let it freeze, then cancel mid-slice.
	time.Sleep(60 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("manager did not stop promptly after cancel")
	}
	assert.False(t, act.isFrozen("alice"), "cancel mid-freeze must still thaw the tenant")
}

func TestManager_ThawsOnPanic(t *testing.T) {
	// Freeze on tick 1, panic on the 2nd meter read.
	meter := &fakeMeter{cgid: 1, step: 100 << 20, panicOn: 2}
	act := newFakeActuator()
	m := NewManager(testConfig(), meter, act, oneTenant(), nil)

	done := make(chan struct{})
	go func() { m.Run(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("manager did not recover from panic")
	}
	assert.False(t, act.isFrozen("alice"), "a panic must thaw every frozen tenant")
}

func TestManager_ClearsStaleFreezeOnStart(t *testing.T) {
	meter := &fakeMeter{cgid: 1, step: 0} // no I/O, so no new freezes
	act := newFakeActuator()
	act.frozenSet["alice"] = true // pretend a prior crash left it frozen
	m := NewManager(testConfig(), meter, act, oneTenant(), nil)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	<-done

	assert.False(t, act.isFrozen("alice"), "startup must clear a stale freeze")
	assert.GreaterOrEqual(t, act.thawCalls, 1)
}

func TestSaturatingSub(t *testing.T) {
	assert.Equal(t, uint64(5), saturatingSub(10, 5))
	assert.Equal(t, uint64(0), saturatingSub(5, 10)) // counter reset
	assert.Equal(t, uint64(0), saturatingSub(0, 0))
}
