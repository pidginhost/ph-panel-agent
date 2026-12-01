# W2 — Filesystem-independent soft I/O throttle (design)

Status: shipped (W2.1-W2.4, `internal/iothrottle`; see `ROADMAP.md`). This is
the original design record, kept outside the published mdBook
(`docs/book/src`), which carries the operator documentation. See
[Environment](#environment-required-to-implement) and
[Phased plan](#phased-plan) for how it was built.

## Why this exists

cgroup v2 `io.max` cannot throttle per-tenant disk I/O on ZFS. Two reasons,
both structural:

1. A path on a ZFS dataset has no real block-device `major:minor` for the io
   controller to match (the agent's `cgroup.ResolveBackingDevice` already
   returns nil there, so `io.max` is silently skipped).
2. ZFS decouples I/O from the issuing process: writes land in the ARC and are
   flushed later by the `txg_sync` kernel thread (root cgroup), and ARC-cached
   reads never reach disk. The block-layer io controller only throttles bios
   tagged with the issuing cgroup, so it is structurally blind to ZFS I/O.

`ionice` is a no-op (ZFS bypasses the Linux I/O scheduler), there is no disk
RLIMIT, and inline eBPF cannot block in the I/O path. A hard per-tenant cap on
ZFS needs a real per-tenant block device (zvol or loopback image) and is out
of scope; see the roadmap. This design is the interim soft control.

## Goal and non-goals

Goal: a soft, reactive, filesystem-independent per-tenant I/O bandwidth control
that works on ZFS (and any filesystem). Measure per-tenant logical I/O, and when
a tenant exceeds its budget, slow it by duty-cycling the tenant cgroup with the
freezer.

Non-goals:

- Not a hard guarantee. It is coarse, latency-bursty, and leaky on write bursts
  (a burst dirties the ARC before the controller reacts; bounded by ZFS
  dirty-data backpressure).
- Measures logical I/O (bytes through the syscall/VFS layer), not physical disk
  I/O. For buffered writes the two differ.
- Does not replace cgroup `io.max` on ext4/xfs. There, `io.max` already gives a
  real block-layer cap and stays the primary mechanism; this control is the ZFS
  (and other non-blkdev-backed filesystem) story.
- Hard caps (zvol/loop per tenant) remain a separate, deferred roadmap option.

## Architecture

Two parts:

1. eBPF meter (in kernel): attribute logical read/write bytes to the tenant
   cgroup and accumulate them in a BPF map. Read-only with respect to tenant
   behaviour.
2. Userspace controller (in the agent): periodically read the map, compute each
   tenant's I/O rate, and when over budget write to the tenant's
   `cgroup.freeze` for a bounded slice to duty-cycle it down.

```
 tenant procs ── read()/write() ──► [eBPF tracepoint] ──► BPF hash map
                                                            (cgroup_id -> bytes)
                                                                 │
 agent userspace ◄──── read+delta every tick ───────────────────┘
        │
        ├─ emit tenant_usage (io_read_bps / io_write_bps)        [W2.2 meter]
        └─ if rate > budget: write cgroup.freeze=1 for t, then 0 [W2.3 enforcer]
```

## eBPF meter design (W2.2)

### Attach point

Use the stable syscall tracepoints `syscalls:sys_exit_read` and
`syscalls:sys_exit_write` (plus `pread64`/`pwrite64`/`readv`/`writev` and the
`*v`/`preadv2`/`pwritev2` variants as needed). Rationale:

- The exit tracepoint carries the return value (bytes actually transferred);
  the enter tracepoint only has the requested count.
- Tracepoints are a stable ABI and CO-RE friendly, avoiding kernel-version
  drift that raw `kprobe`/`fentry` on `vfs_read`/`vfs_write` would introduce.

Alternative considered: `fentry/fexit` on `vfs_read`/`vfs_write`. Rejected as
the default because it needs BTF for the function signature and is more
version-sensitive; keep it as a fallback only if the syscall set proves too
coarse. Decide during W2.2 with a quick spike on the target kernels.

Note this counts logical syscall bytes, which is the intended signal (see
non-goals). `sendfile`/`splice`/mmap'd writes are not captured by read/write
tracepoints; document that gap. If it matters, add `sys_exit_sendfile` later.

### Keying by tenant

Tenant runtimes already live under `/sys/fs/cgroup/phpanel/<tenant>` (see
`internal/provisioner/runtime/cgroup.go`, `cgroupBase`). In the BPF program,
read the current cgroup v2 id with `bpf_get_current_cgroup_id()` and accumulate
into a hash map keyed by that id.

Filtering to tenant cgroups: do it in userspace, not the kernel. The agent
already knows the tenant cgroup directories, so it resolves each tenant's
cgroup id by stat-ing the directory (the directory inode number equals the
cgroup id returned by `bpf_get_current_cgroup_id()`), then looks up only those
ids in the map. Aggregating all cgroups in the kernel and filtering in
userspace keeps the BPF program trivial and avoids a second "known tenant ids"
map that the agent would have to keep in sync on every provision/deprovision.

### Maps

- `BPF_MAP_TYPE_PERCPU_HASH`, key `u64 cgroup_id`, value
  `struct { u64 read_bytes; u64 write_bytes; }`. Per-CPU avoids cross-CPU
  contention on the hot path; userspace sums the per-CPU slots.
- Accumulators are monotonic. Userspace keeps the previous reading per tenant
  and computes the delta over the tick interval to get a rate. Do not reset the
  map from userspace (racy); use deltas. Stale entries for destroyed cgroups are
  reaped in userspace by dropping ids no longer in the tenant set.

### Userspace meter

Add a reporter mirroring the existing `internal/usage` collectors
(`disk.go`, `bandwidth.go`):

- Build/maintain a `tenant -> cgroup_id` map by stat-ing the tenant cgroup dirs.
- Each tick (start ~10s for responsiveness; tune): read the BPF map, sum
  per-CPU, compute per-tenant `io_read_bps` / `io_write_bps` from the delta and
  elapsed time.
- Emit a `tenant_usage` control event carrying the new fields (reuse the
  existing event shape and the panel-side roll-up path; add metadata keys
  `io_read_bps` / `io_write_bps`). This is the read-only deliverable of W2.2 and
  is useful on its own (observability) even before the enforcer ships.

## Freezer duty-cycle enforcer design (W2.3)

Behind a default-off config flag. When a tenant's measured rate exceeds its
budget, slow it by freezing its cgroup for a bounded fraction of the next
window.

### Budget source

Reuse the existing `ResourceLimits.IOReadBPS` / `IOWriteBPS` already plumbed
from the panel (`internal/provisioner/provisioner.go`,
`orchestrator.go`). On ZFS these currently become no-ops in
`WriteCgroupLimits` (no backing device); this enforcer is what makes them mean
something there. Treat `max(read_bps, write_bps)` against combined observed
logical I/O, or track read and write separately if the panel wants distinct
caps. Decide in W2.3; separate is more faithful.

### Control loop

Per tenant, per window `W` (start `W = 1s`):

```
observed = bytes_this_window / W            // bytes/s, logical
if observed <= budget: do nothing
else:
    over = observed / budget                // > 1
    freeze_fraction = clamp(1 - 1/over, 0, FREEZE_MAX_FRACTION)
    freeze_ms = freeze_fraction * W
    freeze_ms = min(freeze_ms, FREEZE_MAX_MS)   // hard cap per window
    write "1" to <tenant>/cgroup.freeze
    sleep freeze_ms
    write "0" to <tenant>/cgroup.freeze
```

`FREEZE_MAX_FRACTION` (e.g. 0.8) and `FREEZE_MAX_MS` (e.g. 200ms) bound how hard
a tenant can be slowed so the loop degrades gracefully and never starves a
tenant to a halt. This is duty-cycling, not a precise rate limiter; that is
acceptable for a soft control.

### Safety (must-haves, not optional)

- Always unfreeze. A frozen cgroup that is never thawed is a tenant outage.
  Guarantee thaw on: normal slice end, agent shutdown (context cancel), and
  panic (deferred recover that thaws every tenant the enforcer froze). On agent
  start, thaw any `cgroup.freeze` the enforcer may have left set from a crash
  (write "0" to every tenant freeze file during bootstrap reconcile).
- Bound freeze time per window (`FREEZE_MAX_MS`) and never hold a freeze across
  ticks.
- Skip tenants already suspended (the system provisioner's `Suspend` path) to
  avoid fighting it.
- Single owner: only the enforcer writes `cgroup.freeze`; document that nothing
  else may.
- Default off. Enable via config; log loudly when enabled so operators know a
  soft, lossy control is active.

### Config

New block under `runtimes` (or a dedicated `io_throttle`), default disabled:

```yaml
io_throttle:
  enabled: false        # default off
  window_ms: 1000
  max_freeze_ms: 200
  max_freeze_fraction: 0.8
```

Add to `internal/config` with validation and to `configs/agent.example.yaml`.

## Capability detection (part of W2.1/W2.2)

Probe at startup; if anything is missing, log loudly and disable the feature
(never crash the agent):

- cgroup v2 unified hierarchy present: `/sys/fs/cgroup/cgroup.controllers`
  exists.
- Freezer available: `cgroup.freeze` present on a tenant cgroup (kernel >= 5.2).
- BTF present for CO-RE: `/sys/kernel/btf/vmlinux` exists.
- BPF permitted: agent has `CAP_BPF` (or `CAP_SYS_ADMIN`) and
  `kernel.unprivileged_bpf_disabled` does not block the load. The BPF load
  itself failing is the authoritative check; treat a load error as "disabled,
  logged" not fatal.

The parsing of these probes is unit-testable with a fakeable filesystem seam
(mirror the `quota` package's `mountinfoPath`/`fstabPath` pattern). The actual
BPF load and freeze behaviour are only verifiable on Linux.

## Build and dependencies

- Library: `github.com/cilium/ebpf` (pure-Go loader, CO-RE via `bpf2go`).
  Pin the exact version per AGENTS rule 5.
- Codegen: `bpf2go` compiles the BPF C to an object and generates Go bindings.
  Needs `clang`/`llvm` at generate time; the generated `.o` + Go are committed
  so normal builds and CI do not need clang. Add `clang`/`llvm` to the CI image
  that runs `go generate ./...` (or run codegen out of band and commit).
- Platform split: put all BPF/freezer code behind `//go:build linux` and
  provide a no-op stub for other GOOS, mirroring the existing
  nsjail-vs-DirectLauncher pattern (`runtime.IsDarwin()`), so macOS dev builds
  and `make build` keep working. The capability probe returns "unavailable" on
  non-Linux.
- `vmlinux.h`: prefer runtime CO-RE against `/sys/kernel/btf/vmlinux` over a
  vendored `vmlinux.h` so the program is portable across the supported kernels
  (Debian 13, Ubuntu 26.04, AlmaLinux 10).
  Note (2026-10-06): 1.0 ships Debian-family only (Ubuntu 26.04, Ubuntu 24.04,
  Debian 13); AlmaLinux 10 is deferred.

## Testing strategy

Testable anywhere (do these regardless of host OS):

- Control-loop math: pure Go, table-driven (`freeze_fraction`, `freeze_ms`,
  clamps, budget edge cases, zero/over budget).
- Capability-probe parsing: fakeable fs seam.
- Userspace map-delta accounting: feed synthetic counter readings, assert rates
  and stale-entry reaping.

Linux-only (the .85 agent test VM, or a local Linux VM/container with BPF):

- Load the BPF object, run `dd`/`fio` in a test cgroup, assert the meter counts
  read/write bytes for that cgroup id.
- Enforcer integration: drive I/O above budget, assert the tenant is throttled
  (observed rate drops toward budget) and that it is never left frozen after the
  loop, after context cancel, and after an induced panic.

## Phased plan

- W2.1 (this doc) - design + the decisions above. Done on any host.
- W2.2 - eBPF meter + userspace reporter emitting `io_read_bps`/`io_write_bps`;
  capability probe. Read-only; no tenant impact. Linux.
- W2.3 - freezer duty-cycle enforcer behind the default-off flag, with the
  safety guarantees above. Linux.
- W2.4 - docs (`docs/book/src` provisioners + usage-reporting + a threat-model
  note), `configs/agent.example.yaml`, and the validation steps.

W2 starts only after W1 (ZFS quota) merges, which it has.

## Security and threat model

- The BPF program runs in the kernel. Keep it minimal (count bytes, no pointer
  walks beyond the tracepoint args), pin nothing world-writable, and load with
  least privilege.
- The freezer is a tenant-facing lever: a misconfigured or buggy enforcer can
  freeze a tenant indefinitely (a soft DoS). The bounded-slice + always-thaw +
  crash-recovery-thaw requirements above are the mitigations and are mandatory,
  not optional.
- Budgets come from panel desired state over the existing mTLS control channel;
  no new trust boundary.

## Open decisions for the implementation session

1. Syscall tracepoint set vs `vfs_*` fentry (start with syscall tracepoints;
   revisit if coverage of `sendfile`/`splice` matters).
2. Separate read/write enforcement vs combined budget.
3. Window and cap defaults (`window_ms`, `max_freeze_ms`, `max_freeze_fraction`)
   tuned against real workloads on the test VM.
4. Whether to also surface a "tenant throttled" control event for operator
   visibility when the enforcer engages.
