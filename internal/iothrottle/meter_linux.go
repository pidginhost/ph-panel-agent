//go:build linux

package iothrottle

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// Meter loads the iometer eBPF program, attaches it to the read/write
// syscall-exit tracepoints, and reads the per-cgroup byte counters.
type Meter struct {
	objs  iometerObjects
	links []link.Link
}

// NewMeter loads and attaches the eBPF meter. It returns an error (rather than
// panicking) on any kernel/permission gap so the caller can disable the
// feature and keep the agent running.
func NewMeter() (*Meter, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("iothrottle: remove memlock: %w", err)
	}
	var objs iometerObjects
	if err := loadIometerObjects(&objs, nil); err != nil {
		return nil, fmt.Errorf("iothrottle: load bpf objects: %w", err)
	}
	m := &Meter{objs: objs}

	attach := []struct {
		name string
		prog *ebpf.Program
	}{
		{"sys_exit_read", objs.TraceRead},
		{"sys_exit_pread64", objs.TracePread64},
		{"sys_exit_readv", objs.TraceReadv},
		{"sys_exit_write", objs.TraceWrite},
		{"sys_exit_pwrite64", objs.TracePwrite64},
		{"sys_exit_writev", objs.TraceWritev},
	}
	for _, a := range attach {
		l, err := link.Tracepoint("syscalls", a.name, a.prog, nil)
		if err != nil {
			_ = m.Close()
			return nil, fmt.Errorf("iothrottle: attach tracepoint syscalls/%s: %w", a.name, err)
		}
		m.links = append(m.links, l)
	}
	return m, nil
}

// Read returns hierarchical (monotonic) byte counters keyed by cgroup v2 id,
// summed across CPUs. Descendant IO is already charged to each ancestor;
// callers must not sum parents and children when deriving a tenant's rate.
func (m *Meter) Read() (map[uint64]TenantIO, error) {
	out := make(map[uint64]TenantIO)
	var (
		key    uint64
		perCPU []iometerIoBytes
	)
	it := m.objs.IoBytesMap.Iterate()
	for it.Next(&key, &perCPU) {
		var agg TenantIO
		for _, v := range perCPU {
			agg.ReadBytes += v.ReadBytes
			agg.WriteBytes += v.WriteBytes
		}
		out[key] = agg
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("iothrottle: iterate bpf map: %w", err)
	}
	return out, nil
}

func (m *Meter) Delete(cgroupID uint64) error {
	if err := m.objs.IoBytesMap.Delete(cgroupID); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil
		}
		return fmt.Errorf("iothrottle: delete bpf map entry for cgroup %d: %w", cgroupID, err)
	}
	return nil
}

// Close detaches the tracepoints and releases the eBPF objects.
func (m *Meter) Close() error {
	var errs []error
	for _, l := range m.links {
		if l != nil {
			if err := l.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	m.links = nil
	if err := m.objs.Close(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
