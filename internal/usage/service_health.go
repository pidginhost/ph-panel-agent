package usage

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/phpanel-server-agent/internal/control"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

const (
	serviceHealthDefaultInterval = time.Minute
	serviceHealthRunbookKey      = "service-health"
	serviceHealthRunbookPath     = "alerting.html#service-health-runbook"
)

// ServiceUnit is one systemd unit the agent should observe.
type ServiceUnit struct {
	Name string
	Unit string
}

// ServiceHealthReporter emits service_up/service_down events for configured
// systemd units. It emits a baseline on the first pass, then only transitions.
type ServiceHealthReporter struct {
	exec    platform.Executor
	emitter Emitter
	units   []ServiceUnit
	last    map[string]string

	// Interval bounds tick cadence. Zero defaults to one minute.
	Interval time.Duration

	mu sync.Mutex
}

func NewServiceHealthReporter(exec platform.Executor, units []ServiceUnit, emitter Emitter) (*ServiceHealthReporter, error) {
	if exec == nil {
		return nil, errors.New("usage: nil executor")
	}
	cleaned := normalizeServiceUnits(units)
	return &ServiceHealthReporter{
		exec:     exec,
		emitter:  emitter,
		units:    cleaned,
		last:     make(map[string]string, len(cleaned)),
		Interval: serviceHealthDefaultInterval,
	}, nil
}

func (r *ServiceHealthReporter) Run(ctx context.Context) {
	if r.Interval <= 0 {
		r.Interval = serviceHealthDefaultInterval
	}
	if err := r.CollectAndEmit(ctx); err != nil {
		slog.Warn("service health reporter: initial pass failed", "error", err)
	}
	ticker := time.NewTicker(r.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.CollectAndEmit(ctx); err != nil {
				slog.Warn("service health reporter: tick failed", "error", err)
			}
		}
	}
}

func (r *ServiceHealthReporter) CollectAndEmit(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	var errs []error
	for _, unit := range r.units {
		state, err := r.serviceState(ctx, unit.Unit)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		previous, seen := r.last[unit.Name]
		if seen && previous == state {
			continue
		}
		r.last[unit.Name] = state
		r.emit(unit, state, previous, seen)
	}
	return errors.Join(errs...)
}

func (r *ServiceHealthReporter) serviceState(ctx context.Context, unit string) (string, error) {
	res, err := r.exec.Run(ctx, "systemctl", "is-active", unit)
	if err != nil {
		return "", fmt.Errorf("systemctl is-active %s: %w", unit, err)
	}
	state := strings.TrimSpace(res.Stdout)
	if state == "" {
		state = strings.TrimSpace(res.Stderr)
	}
	if state == "" {
		if res.ExitCode == 0 {
			state = "active"
		} else {
			state = fmt.Sprintf("exit_%d", res.ExitCode)
		}
	}
	state = sanitizeMetricKey(state)
	if state == "" {
		state = "unknown"
	}
	return state, nil
}

func (r *ServiceHealthReporter) emit(unit ServiceUnit, state, previous string, hadPrevious bool) {
	if r.emitter == nil {
		return
	}
	eventType := "service_down"
	severity := "error"
	messageState := state
	if state == "active" {
		eventType = "service_up"
		severity = "info"
		messageState = "active"
	}
	if previous == "" && !hadPrevious {
		previous = "unknown"
	}
	r.emitter.Emit(control.Event{
		Type:         eventType,
		Severity:     severity,
		ResourceType: "service",
		ResourceID:   unit.Name,
		Message:      fmt.Sprintf("service %s is %s", unit.Name, messageState),
		Metadata: map[string]string{
			"service":        unit.Name,
			"unit":           unit.Unit,
			"state":          state,
			"previous_state": previous,
			"runbook_key":    serviceHealthRunbookKey,
			"runbook_path":   serviceHealthRunbookPath,
		},
	})
}

func normalizeServiceUnits(units []ServiceUnit) []ServiceUnit {
	out := make([]ServiceUnit, 0, len(units))
	seen := make(map[string]struct{}, len(units))
	for _, unit := range units {
		name := strings.TrimSpace(unit.Name)
		systemdUnit := strings.TrimSpace(unit.Unit)
		if systemdUnit == "" {
			systemdUnit = name
		}
		if name == "" {
			name = strings.TrimSuffix(systemdUnit, ".service")
		}
		if name == "" || systemdUnit == "" {
			continue
		}
		if _, ok := seen[systemdUnit]; ok {
			continue
		}
		seen[systemdUnit] = struct{}{}
		out = append(out, ServiceUnit{Name: name, Unit: systemdUnit})
	}
	return out
}
