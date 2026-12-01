package iothrottle

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// meterReader is the subset of the eBPF meter the Manager needs. The real
// Meter (Linux) satisfies it; tests inject a fake.
type meterReader interface {
	Read() (map[uint64]TenantIO, error)
}

type meterEntryDeleter interface {
	Delete(cgroupID uint64) error
}

// actuator freezes and thaws a tenant cgroup by name. The freezer satisfies
// it; tests inject a fake.
type actuator interface {
	freeze(tenant string) error
	thaw(tenant string) error
}

// TenantBudget binds a tenant cgroup name to its cgroup v2 id (the meter's
// key) and its logical read/write budgets in bytes/second. A zero budget on a
// direction means unlimited (never throttled on that direction).
type TenantBudget struct {
	Name     string
	CgroupID uint64
	ReadBPS  uint64
	WriteBPS uint64
}

// TenantSource returns the current set of tenants to consider each tick. It is
// re-read every window so provisioning and deprovisioning are picked up
// without restarting the Manager.
type TenantSource func() []TenantBudget

// Manager runs the soft I/O throttle control loop: each window it reads the
// meter, computes each tenant's logical I/O rate from the counter delta, and
// freezes over-budget tenants for a bounded slice. It guarantees no tenant is
// left frozen when it stops.
type Manager struct {
	cfg     Config
	meter   meterReader
	act     actuator
	tenants TenantSource
	log     *slog.Logger

	mu     sync.Mutex
	frozen map[string]struct{}
	last   map[uint64]TenantIO
}

// NewManager builds a Manager. cfg is filled with defaults; callers validate
// operator-supplied config separately via Config.Validate.
func NewManager(cfg Config, meter meterReader, act actuator, tenants TenantSource, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	return &Manager{
		cfg:     cfg.withDefaults(),
		meter:   meter,
		act:     act,
		tenants: tenants,
		log:     log,
		frozen:  make(map[string]struct{}),
		last:    make(map[uint64]TenantIO),
	}
}

// Run drives the control loop until ctx is cancelled. It thaws any cgroup it
// froze on exit, on panic, and clears stale freezes left by a prior crash
// before the first tick.
func (m *Manager) Run(ctx context.Context) {
	// Safety net: whatever happens, leave no tenant frozen.
	defer m.thawAll()
	defer func() {
		if r := recover(); r != nil {
			m.log.Error("iothrottle: control loop panicked; thawing all", "panic", r)
			m.thawAll()
		}
	}()

	// Clear any freeze a previous agent crash may have left set.
	for _, tb := range m.tenants() {
		if err := m.act.thaw(tb.Name); err != nil {
			m.log.Debug("iothrottle: stale-freeze clear failed (tenant may be gone)", "tenant", tb.Name, "error", err)
		}
	}

	ticker := time.NewTicker(m.cfg.Window)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.tick(ctx)
		}
	}
}

// tick runs one control window: measure, decide, freeze over-budget tenants
// for the largest needed slice, then thaw them.
func (m *Manager) tick(ctx context.Context) {
	readings, err := m.meter.Read()
	if err != nil {
		m.log.Warn("iothrottle: meter read failed", "error", err)
		return
	}

	budgets := m.tenants()
	active := activeCgroupIDs(budgets)
	m.pruneInactiveReadings(readings, active)
	if !m.cfg.Enabled {
		m.last = readings
		return
	}

	windowSecs := m.cfg.Window.Seconds()
	var froze []string
	var maxSleep time.Duration

	for _, tb := range budgets {
		// The kernel charges descendants to this counter before they can
		// exit. Adding live child counters here would double-count them.
		cur, prev := readings[tb.CgroupID], m.last[tb.CgroupID]
		readBytes := saturatingSub(cur.ReadBytes, prev.ReadBytes)
		writeBytes := saturatingSub(cur.WriteBytes, prev.WriteBytes)
		readRate := uint64(float64(readBytes) / windowSecs)
		writeRate := uint64(float64(writeBytes) / windowSecs)

		// Throttle per direction; a tenant over on either read or write is
		// frozen for the larger of the two needed slices.
		dRead := freezeDuration(readRate, tb.ReadBPS, m.cfg.Window, m.cfg.MaxFraction, m.cfg.MaxFreeze)
		dWrite := freezeDuration(writeRate, tb.WriteBPS, m.cfg.Window, m.cfg.MaxFraction, m.cfg.MaxFreeze)
		d := dRead
		if dWrite > d {
			d = dWrite
		}
		if d <= 0 {
			continue
		}
		if err := m.act.freeze(tb.Name); err != nil {
			m.log.Warn("iothrottle: freeze failed", "tenant", tb.Name, "error", err)
			continue
		}
		m.markFrozen(tb.Name)
		froze = append(froze, tb.Name)
		if d > maxSleep {
			maxSleep = d
		}
	}
	m.last = readings

	if maxSleep <= 0 {
		return
	}
	// Over-budget tenants share the window's largest needed slice. Wait it out,
	// but thaw immediately if the agent is shutting down.
	t := time.NewTimer(maxSleep)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
	for _, name := range froze {
		if err := m.act.thaw(name); err != nil {
			m.log.Warn("iothrottle: thaw failed", "tenant", name, "error", err)
			continue
		}
		m.unmarkFrozen(name)
	}
}

func (m *Manager) markFrozen(name string) {
	m.mu.Lock()
	m.frozen[name] = struct{}{}
	m.mu.Unlock()
}

func (m *Manager) unmarkFrozen(name string) {
	m.mu.Lock()
	delete(m.frozen, name)
	m.mu.Unlock()
}

// thawAll thaws every tenant the Manager currently believes is frozen. Best
// effort: errors are logged, not returned, because this runs on shutdown and
// panic paths where there is no caller to handle them.
func (m *Manager) thawAll() {
	m.mu.Lock()
	names := make([]string, 0, len(m.frozen))
	for name := range m.frozen {
		names = append(names, name)
	}
	m.mu.Unlock()
	for _, name := range names {
		if err := m.act.thaw(name); err != nil {
			m.log.Warn("iothrottle: thaw-all failed", "tenant", name, "error", err)
			continue
		}
		m.unmarkFrozen(name)
	}
}

func activeCgroupIDs(budgets []TenantBudget) map[uint64]struct{} {
	active := make(map[uint64]struct{}, len(budgets))
	for _, tb := range budgets {
		active[tb.CgroupID] = struct{}{}
	}
	return active
}

func (m *Manager) pruneInactiveReadings(readings map[uint64]TenantIO, active map[uint64]struct{}) {
	deleter, _ := m.meter.(meterEntryDeleter)
	for id := range readings {
		if _, ok := active[id]; ok {
			continue
		}
		delete(readings, id)
		delete(m.last, id)
		if deleter == nil {
			continue
		}
		if err := deleter.Delete(id); err != nil {
			m.log.Debug("iothrottle: prune inactive meter entry failed", "cgroup_id", id, "error", err)
		}
	}
}

// saturatingSub returns a-b, or 0 if b > a (counter reset when a cgroup id was
// recycled, or first reading).
func saturatingSub(a, b uint64) uint64 {
	if a < b {
		return 0
	}
	return a - b
}
