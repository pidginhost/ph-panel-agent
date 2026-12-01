package draftimap

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/phpanel-server-agent/internal/dav/store"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// Manager builds and caches one `*Wrapper` per authenticated tenant.
// The HTTP draft handler (Phase 6.1 B2) and the AgentDAV.Snapshot
// draft indexer (B4) both call `WrapperFor` per request to obtain
// the tenant-scoped wrapper.
//
// Manager is safe for concurrent use. Eviction is on-demand: an
// entry stays cached until the tenant identity disappears from the
// state store or 24h pass without a request. The wrapper itself
// dials IMAP per Save/Get/Delete/Index call, so cache eviction
// closes no live network connections.
type Manager struct {
	dialer Dialer
	sink   Sink
	logger *slog.Logger
	now    func() time.Time

	idleTTL time.Duration

	mu    sync.Mutex
	cache map[string]*managerEntry
}

type managerEntry struct {
	wrapper  *Wrapper
	identity state.TenantIdentity
	lastUsed time.Time
}

// ManagerOption customises Manager construction.
type ManagerOption func(*Manager)

// WithManagerLogger overrides the package default logger.
func WithManagerLogger(l *slog.Logger) ManagerOption {
	return func(m *Manager) {
		if l != nil {
			m.logger = l
		}
	}
}

// WithIdleTTL overrides the default 24h cache lifetime.
func WithIdleTTL(d time.Duration) ManagerOption {
	return func(m *Manager) {
		if d > 0 {
			m.idleTTL = d
		}
	}
}

// NewManager constructs a Manager. dialer is required; sink may be
// nil (the wrapper still works but events drop on the floor).
func NewManager(dialer Dialer, sink Sink, opts ...ManagerOption) (*Manager, error) {
	if dialer == nil {
		return nil, errors.New("draftimap: manager requires a dialer")
	}
	m := &Manager{
		dialer:  dialer,
		sink:    sink,
		logger:  slog.Default(),
		now:     time.Now,
		idleTTL: 24 * time.Hour,
		cache:   make(map[string]*managerEntry),
	}
	for _, opt := range opts {
		opt(m)
	}
	return m, nil
}

// WrapperFor returns the per-tenant Wrapper. The supplied identity
// MUST carry a non-empty TenantID + Username + HomeDir + positive
// uid/gid; the underlying Wrapper validation enforces the latter
// two, and Manager enforces the former.
func (m *Manager) WrapperFor(ctx context.Context, identity state.TenantIdentity) (*Wrapper, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(identity.TenantID) == "" {
		return nil, errors.New("draftimap: tenant identity has empty tenant_id")
	}
	if strings.TrimSpace(identity.Username) == "" || strings.TrimSpace(identity.HomeDir) == "" {
		return nil, errors.New("draftimap: tenant identity missing username or home_dir")
	}
	if identity.UID <= 0 || identity.GID <= 0 {
		return nil, fmt.Errorf("draftimap: tenant identity uid/gid must be positive (got uid=%d gid=%d)", identity.UID, identity.GID)
	}

	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()

	m.gcLocked(now)
	if entry, ok := m.cache[identity.TenantID]; ok {
		if sameManagerIdentity(entry.identity, identity) {
			entry.lastUsed = now
			return entry.wrapper, nil
		}
		delete(m.cache, identity.TenantID)
		m.logger.Debug("draftimap: evicted wrapper after tenant identity changed",
			"tenant_id", identity.TenantID,
		)
	}

	paths, err := store.PathsFor(identity.HomeDir)
	if err != nil {
		return nil, fmt.Errorf("draftimap: paths for tenant %s: %w", identity.TenantID, err)
	}
	wrapper, err := New(Config{
		Paths:    paths,
		Identity: identity,
		Dialer:   m.dialer,
		Sink:     m.sink,
		Now:      m.now,
	})
	if err != nil {
		return nil, fmt.Errorf("draftimap: build wrapper for tenant %s: %w", identity.TenantID, err)
	}
	m.cache[identity.TenantID] = &managerEntry{wrapper: wrapper, identity: identity, lastUsed: now}
	return wrapper, nil
}

// Evict removes a tenant from the cache. Used by external state
// reconciliation when a tenant disappears from the state store.
func (m *Manager) Evict(tenantID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.cache, tenantID)
}

// Size returns the cached wrapper count for tests + diagnostics.
func (m *Manager) Size() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.cache)
}

func (m *Manager) gcLocked(now time.Time) {
	if m.idleTTL <= 0 {
		return
	}
	for tid, entry := range m.cache {
		if now.Sub(entry.lastUsed) > m.idleTTL {
			delete(m.cache, tid)
			m.logger.Debug("draftimap: evicted idle wrapper",
				"tenant_id", tid,
				"idle", now.Sub(entry.lastUsed).String(),
			)
		}
	}
}

func sameManagerIdentity(a, b state.TenantIdentity) bool {
	return a.TenantID == b.TenantID &&
		a.Username == b.Username &&
		a.HomeDir == b.HomeDir &&
		a.UID == b.UID &&
		a.GID == b.GID
}
