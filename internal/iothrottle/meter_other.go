//go:build !linux

package iothrottle

import "errors"

// ErrUnsupported is returned by the meter and enforcer on non-Linux platforms
// (macOS dev builds). The soft I/O throttle needs eBPF and the cgroup v2
// freezer, which exist only on Linux.
var ErrUnsupported = errors.New("iothrottle: soft I/O throttle is only supported on linux")

// Meter is a no-op on non-Linux platforms.
type Meter struct{}

// NewMeter reports that the throttle is unavailable off Linux.
func NewMeter() (*Meter, error) { return nil, ErrUnsupported }

// Read is never called on non-Linux (NewMeter fails first).
func (m *Meter) Read() (map[uint64]TenantIO, error) { return nil, ErrUnsupported }

// Close is a no-op.
func (m *Meter) Close() error { return nil }
