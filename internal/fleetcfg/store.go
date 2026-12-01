// Package fleetcfg owns the panel-pushed, fleet-scoped settings the
// agent persists locally and exposes to other subsystems (today the
// ACME renewer; future fleet-level knobs slot in here).
//
// This is a leaf package: it depends on internal/state only. Callers
// (acme, server) import it without risking the cycle they would hit
// if FleetStore lived inside any consumer package.
package fleetcfg

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"

	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// fleetBucket is the bbolt bucket holding panel-pushed fleet config.
// Single key — "current" — overwritten on every SetFleetConfig push.
const (
	fleetBucket = "fleet_config"
	fleetKey    = "current"
)

// Settings is what the panel pushes via SetFleetConfig and what
// consumers read when deciding which fleet-level value to use.
// Each field is optional; an empty value means "fall back to the
// agent's local config" rather than "use empty".
type Settings struct {
	ACMEEmail string `json:"acme_email"`
	// AgentTargetVersion is the version string the agent's update
	// reconciler should converge on. Empty disables version
	// reconciliation entirely (the agent stays on whatever was
	// installed manually). Format matches the package version
	// shipped to mirrors.pidginhost.com (e.g. "0.8.2").
	AgentTargetVersion string `json:"agent_target_version"`
	// AgentUpdateChannel is "stable" or "beta". Today the agent's
	// `sources.list` / `yum.repos.d` is the gate that determines
	// what's installable; this field is recorded so future tools
	// (channel-switch CLI, channel-aware health UI) have it. The
	// reconciler does not act on it directly.
	AgentUpdateChannel string `json:"agent_update_channel"`
}

// Store persists Settings in bbolt. The store is goroutine-safe via
// an internal RW mutex so the renewer (read path) and the
// SetFleetConfig RPC (write path) cannot race on the in-memory cache.
//
// The store keeps an in-memory copy refreshed on every Set so the hot
// renewal path doesn't pay a bbolt round-trip per tick. On agent
// restart Open rehydrates the cache from disk before the renewer
// starts; a missing or unreadable record degrades to "no fleet
// override" rather than failing agent start.
type Store struct {
	store *state.Store

	mu       sync.RWMutex
	settings Settings

	// acmeEmailChanged holds one pending signal for the consumer that
	// must act on a new ACME email without polling.
	acmeEmailChanged chan struct{}
}

// Open constructs a store backed by `store`. Reads the persisted
// settings into the cache; an empty bucket leaves the cache
// zero-valued, which means "no fleet override".
func Open(store *state.Store) (*Store, error) {
	if store == nil {
		return nil, fmt.Errorf("fleetcfg: nil state store")
	}
	fs := &Store{store: store, acmeEmailChanged: make(chan struct{}, 1)}
	if err := fs.load(); err != nil {
		return nil, fmt.Errorf("load fleet settings: %w", err)
	}
	return fs, nil
}

func (s *Store) load() error {
	data, err := s.store.Get(fleetBucket, fleetKey)
	if err != nil {
		return err
	}
	if data == nil {
		return nil
	}
	var fs Settings
	if err := json.Unmarshal(data, &fs); err != nil {
		// Malformed record: log loudly, leave the cache zero-valued,
		// and let the next SetFleetConfig push overwrite the corrupt
		// blob. Returning the error would block agent start on a
		// disk-corruption that is recoverable by definition.
		slog.Warn("fleetcfg: corrupt persisted settings, ignoring", "error", err)
		return nil
	}
	s.mu.Lock()
	s.settings = fs
	s.mu.Unlock()
	return nil
}

// Set persists `next` to bbolt and refreshes the in-memory cache.
// Any error returned by the bbolt write surfaces to the caller; the
// in-memory cache is only updated after a successful write so a
// failed persist doesn't leave callers using stale-but-pushed
// settings on the next read.
func (s *Store) Set(next Settings) error {
	body, err := json.Marshal(next)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	if err := s.store.Set(fleetBucket, fleetKey, body); err != nil {
		return fmt.Errorf("persist: %w", err)
	}
	s.mu.Lock()
	emailChanged := s.settings.ACMEEmail != next.ACMEEmail
	s.settings = next
	s.mu.Unlock()
	if emailChanged {
		select {
		case s.acmeEmailChanged <- struct{}{}:
		default: // a signal is already pending
		}
	}
	return nil
}

// ACMEEmailChanged receives a value after a Set changes the fleet ACME
// email. Changes made before the receiver reads coalesce into one signal,
// so it is meant for a single consumer that rereads the settings.
func (s *Store) ACMEEmailChanged() <-chan struct{} {
	if s == nil {
		return nil
	}
	return s.acmeEmailChanged
}

// Get returns a snapshot of the current settings. Safe to call from
// any goroutine.
func (s *Store) Get() Settings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.settings
}

// EffectiveACMEEmail returns the email an ACME consumer should pass
// to its provider. Fleet-pushed value wins; if empty, falls back to
// the supplied local config value. Nil receiver returns localFallback
// so callers can be unconditional about wiring.
func (s *Store) EffectiveACMEEmail(localFallback string) string {
	if s == nil {
		return localFallback
	}
	if got := s.Get().ACMEEmail; got != "" {
		return got
	}
	return localFallback
}

// EffectiveTargetVersion returns the pinned version the update
// reconciler should converge on. Empty means "no pin, leave the
// installed version alone." Nil receiver returns empty so callers
// can be unconditional about wiring.
func (s *Store) EffectiveTargetVersion() string {
	if s == nil {
		return ""
	}
	return s.Get().AgentTargetVersion
}

// EffectiveChannel returns the panel-pushed channel name. Defaults
// to "stable" when empty so consumers (admin UI, future channel-
// aware tools) always see a meaningful value.
func (s *Store) EffectiveChannel() string {
	if s == nil {
		return "stable"
	}
	if got := s.Get().AgentUpdateChannel; got != "" {
		return got
	}
	return "stable"
}
