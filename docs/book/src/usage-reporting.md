# Usage Reporting

The agent reports per-tenant resource consumption back to the panel
on a periodic interval. Disk, bandwidth, runtime, mailbox, and mail
queue/service signals flow through the control-channel event outbox.

## Disk usage

`internal/usage.Reporter` runs every 30 minutes:

1. Loads the agent's current desired state and retains only tenants with a
   persisted identity whose UID, GID, and home still match the live Unix
   account.
2. Asks the selected quota backend for per-tenant used bytes. The VFS
   backend (ext4/xfs) runs `repquota -u -p` against the filesystem that
   contains `tenants.home_base`; the ZFS backend reads each tenant dataset's
   `referenced` bytes via `zfs list`.
3. Joins the two by username, converts bytes to MB (rounded up), and
   emits one `tenant_usage` event per tenant.

The events flow through the agent's existing event outbox and reach
the panel's `ControlService.ReportEvents` RPC.

### Event shape

```
event_type    = "tenant_usage"
severity      = "info"
resource_type = "tenant"
resource_id   = <tenant_id>
metadata = {
  "tenant_id":    "<uuid>",
  "username":     "<linux-user>",
  "disk_used_mb": "<int>",
  "sample_id":    "<uuid>"   # makes each tick a distinct event_id
}
```

The bandwidth reporter uses the same event type and includes
`bandwidth_used_mb`; the panel writes it to the account's monthly
bandwidth counter and applies the configured suspension policy.

### Panel-side handling

The panel's `ReportEvents` handler:

1. Inserts the event into `node_events` for audit.
2. If the event_type is `tenant_usage`, parses
   `metadata.tenant_id` + `metadata.disk_used_mb` and rolls the
   value into `accounts.disk_used_mb` via
   `AccountRepo.UpdateDiskUsed`.

Bad metadata (missing tenant_id, non-numeric disk_used_mb) logs a
warn and skips the side-effect; the underlying `node_events` row
still records the raw payload.

### Skipped paths

The collector is a no-op when:

- the agent's control channel is disabled (no panel to report to);
- `platform.Detect` returned nil (mac/dev environments without an
  Executor implementation that knows how to call the quota tools);
- the agent has no managed tenants in desired state.

### Why the quota backend

The backend that enforces a tenant's cap is also the authoritative
source for its usage, so reporting reuses it rather than walking the
filesystem. On ext4/xfs that means `repquota`; on ZFS it means each
tenant dataset's `referenced` property. `du -sh /home/<user>` would
walk the inode tree and take seconds for tenants with many files.
Which backend is in play is decided once at startup from the home-base
filesystem (see [Disk quota backends](provisioners.md#disk-quota-backends)
under the system provisioner).

## Bandwidth

`internal/usage.BandwidthReporter` ticks every 5 minutes and runs
the same shape as the disk reporter — emit `tenant_usage` events
into the existing outbox, panel rolls them into
`accounts.bandwidth_used_mb`.

### nginx log feed

Host bootstrap writes
`/etc/nginx/conf.d/phpanel-bandwidth-format.conf`:

```
log_format phpanel_usage '$msec|$bytes_sent';
```

Every per-tenant vhost rendered by the nginx provisioner adds a
second `access_log` directive on top of the standard one:

```
access_log /var/log/phpanel/domlogs/<user>/<vhost>-access.log;
access_log /var/log/phpanel/domlogs/<user>/bandwidth.log phpanel_usage;
```

`bandwidth.log` is shared across every vhost the tenant owns —
nginx's atomic-append semantics keep the lines interleaved
correctly without coordination. The directory is root-owned and
outside the tenant home (see
[Tenant web logs](security.md#tenant-web-logs)), so the tenant
cannot replace the file the collector reads.

### Stateful tail

The collector persists per-file state in bbolt under
`bandwidth_state`:

```
file:<path>     {offset, fingerprint}
tenant:<id>     {month, total_bytes}
```

The fingerprint is the first 64 bytes of the file at the time the
offset was recorded. On every tick the collector compares the
stored fingerprint against the current head:

- **prefix match** — the file grew append-only, read from
  `offset` to current size and continue.
- **prefix mismatch** — the file was rewritten in place. Reset
  offset to zero and read the new content from the start.
- **size < offset** — copytruncate-style rotation. Reset offset.

The fingerprint catches the synthetic edge case where a file is
truncated and overwritten with content of identical length —
the offset alone would skip the new bytes; the fingerprint flags
the rewrite.

The stored offset always sits just past the last complete line.
An unterminated final line is an append still in flight and is
read on a later tick once its newline lands, so it is never
parsed half-written or counted twice. A single tick reads at most
64 MiB of the file and stops on a line boundary; the next tick
continues from there. Lines larger than 1 MiB are discarded through their
newline, even across ticks and collector restarts; their suffix is never
counted as a separate record.

The file is opened without following a symlink and without
blocking on a FIFO, and anything but a regular file is refused.
A refused or unreadable log skips that tenant for the tick while
every other tenant is still collected.

After the move from `<home>/<user>/logs/` to the domlogs tree the
collector reads a new path with no stored offset, so it starts at
the beginning of the new file; the per-tenant month accumulator
is keyed by tenant and carries over.

### Monthly reset

Each tick computes the current UTC month string (`2006-01`).
When the stored `tenant.month` differs, the accumulator resets
to zero before adding the tick's new bytes. The panel stamps in
whatever the agent emits, so the `accounts.bandwidth_used_mb`
column always reflects the current month's running total.

### What it doesn't do

- No per-vhost cap enforcement. The collector reports a tenant total;
  the panel enforces the account or plan bandwidth cap at tenant scope.
- No per-vhost breakdown in the `tenant_usage` event. The total
  is per-tenant; the per-vhost split lives in the source
  `bandwidth.log` if an operator needs to investigate.
- No aggregation across nodes. A tenant on multiple nodes (rare
  but possible after a migration) gets separate emissions per
  node; the panel currently writes the last-seen value, not a
  sum. Matches today's "tenant lives on one node" assumption.

## Error counts

`internal/usage.ErrorReporter` ticks every 5 minutes and emits
`tenant_usage` events with `error_count_5min`: the number of
non-empty lines appended since the previous tick to the tenant's
nginx error logs (`/var/log/phpanel/domlogs/<user>/*-error.log`)
plus `~/logs/php-fpm.log` (the pool's `error_log`) when present. It uses the same
offset, fingerprint, complete-line, per-tick bound, and safe-open
rules as the bandwidth collector. The first tick for a tenant
records EOF as the baseline, including for files larger than the per-tick
read limit, so historical backlogs never become new errors on later ticks.
The PHP-FPM log establishes its own EOF baseline on first observation, even
when nginx offsets already exist. Upgrading from a reporter that watched the
obsolete `php-fpm-error.log` name therefore does not report PHP history as
errors from the current interval; subsequent appends to `php-fpm.log` count normally.
An incomplete baseline record is discarded through its eventual newline. `*-error.log` files under the tenant home are
not counted: nginx no longer writes there.

## CPU, processes, and memory

Two reporters read each tenant's cgroup v2 subtree at
`/sys/fs/cgroup/phpanel/tenant-<username>/` every 5 minutes and emit
`tenant_usage` events. Both are gated on the system provisioner being
enabled (no per-tenant cgroup hierarchy exists otherwise).

### CPU and process count

The CPU reporter reads `cpu.stat` (`usage_usec`) and `cgroup.procs` of the
tenant cgroup and of the command cgroups directly below it, where agent-run
wp-cli, git and setup scripts run.
It persists the last `(usage_usec, timestamp)` sample per tenant and
computes utilisation on the next tick as a percentage of one core
(a tenant granted two cores can legitimately read 200%). The first
tick only seeds the baseline; it does not emit. Metadata fields:
`cpu_pct_5min`, `concurrent_procs`. A failed process-count read no
longer turns into a false zero: the reporter emits the valid CPU value,
omits `concurrent_procs`, and surfaces the collection error.

The reporter reads the `tenant-<username>` leaf — the same cgroup the
runtime and cron provisioners place tenant processes into (via
`WriteCgroupLimits` and cgexec). Sandboxed runtimes point nsjail's
process at that leaf atomically during `clone3`; nsjail's own cgroup
manager stays disabled, so jailed children inherit the tenant cgroup
before they can execute or fork. An earlier revision read
`<username>` without the prefix and therefore matched no tenant
cgroup, silently emitting nothing.

### Memory

The memory reporter reads `memory.current` (an absolute gauge, so no
persisted baseline) and `memory.max` for the ceiling. A `memory.max`
of `max` (no ceiling) reports a zero limit rather than failing.
Metadata fields: `memory_used_mb`, `memory_limit_mb`. If the usage is
valid but the limit is unreadable or malformed, the reporter preserves
the usage sample, omits `memory_limit_mb`, and surfaces the collection
error instead of falsely reporting an unlimited tenant.

### Deferred: logical I/O rate

Per-tenant logical read/write byte-rates are computed inside the
opt-in soft I/O throttle control loop (`internal/iothrottle`,
Linux + eBPF, default-off) but are not yet emitted as usage events.
Surfacing `io_read_bps` / `io_write_bps` belongs with that subsystem
because the rates only exist when the throttle is enabled, and on ZFS
(the throttle's target) the cgroup `io.stat` does not reflect tenant
I/O — the eBPF meter is the only correct source. Tracked as ROADMAP
W2.2.
