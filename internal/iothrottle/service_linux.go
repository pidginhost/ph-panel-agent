//go:build linux

package iothrottle

import (
	"context"
	"log/slog"
	"syscall"
)

// Service ties the eBPF meter, the freezer, and the control-loop Manager
// together into a runnable unit. Construct with NewService, run with Run, and
// release the eBPF objects with Close.
type Service struct {
	meter *Meter
	mgr   *Manager
}

// NewService loads the eBPF meter, wires the freezer at cgroupBase, and builds
// a TenantSource that resolves each tenant's cgroup id from its cgroup
// directory. It returns an error (the agent should log and disable, not crash)
// when the kernel or permissions cannot support the meter.
func NewService(cfg Config, cgroupBase string, budgets BudgetProvider, log *slog.Logger) (*Service, error) {
	if cgroupBase == "" {
		cgroupBase = DefaultCgroupBase
	}
	if log == nil {
		log = slog.Default()
	}
	meter, err := NewMeter()
	if err != nil {
		return nil, err
	}
	fz := newFreezer(cgroupBase)
	source := newTenantSource(cgroupBase, budgets, cgroupID)

	return &Service{meter: meter, mgr: NewManager(cfg, meter, fz, source, log)}, nil
}

// Run drives the control loop until ctx is cancelled. It never leaves a tenant
// frozen (see Manager.Run).
func (s *Service) Run(ctx context.Context) { s.mgr.Run(ctx) }

// Close detaches the eBPF program and releases its objects.
func (s *Service) Close() error { return s.meter.Close() }

// cgroupID returns the cgroup v2 id of dir, which equals its inode number and
// matches what bpf_get_current_cgroup_id() reports for tasks in that cgroup.
func cgroupID(dir string) (uint64, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(dir, &st); err != nil {
		return 0, err
	}
	return st.Ino, nil
}
