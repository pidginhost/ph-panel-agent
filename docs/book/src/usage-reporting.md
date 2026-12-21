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

The bandwidth reporter runs at startup and every five minutes. It measures
nginx response bytes, including response headers, on vhosts with a metering
log. Requests served entirely from a CDN cache never reach this log. Uploads
and unmetered redirect servers are outside this figure.

### Source and rotation

Host bootstrap writes the following directive in
`/etc/nginx/conf.d/phpanel-bandwidth-format.conf`.

```nginx
log_format phpanel_usage '$msec|$server_name|$bytes_sent';
```

The configured server name identifies a vhost. The reader also accepts old
two-column records and adds them to the account total without guessing the
site. All metered vhosts of an account append to the same root-managed
`/var/log/phpanel/domlogs/<user>/bandwidth.log` outside the tenant home.
See [Tenant web logs](security.md#tenant-web-logs).

The dedicated logrotate rule renames the file, creates its replacement,
signals the nginx master with USR1 and delays compression for a cycle.
The agent checks the live log and numbered generations 1 through 14, including
gzip archives. It revisits the first archive for writes from draining workers.
A fingerprint of up to 64 uncompressed prefix bytes follows each log through
renaming and compression. The reader only opens confined regular files.
An unreadable log prevents the tenant snapshot from advancing for that tick.

Each pass processes up to 64 MiB of new data per tenant. Resuming a gzip
stream also requires decompressing the prefix up to its saved offset.
The reader waits for a complete line and skips lines longer than 1 MiB.
One bbolt record in `bandwidth_state` under `tenant:<id>` commits the offsets,
fingerprints and totals together. On upgrade the reader imports the legacy
`file:<path>` offset once. Preserve that database during upgrades. Bytes lost
before collection or no longer present in retained logs cannot be recovered.

### UTC calendar months

The request completion timestamp selects the month. Late entries from the
previous month update history without consuming the new month's allowance.
The `tenant_usage` event carries `bandwidth_month`, `bandwidth_used_bytes`,
`bandwidth_previous_bytes` and `bandwidth_sites`. The latter contains at most
64 configured names for the current month. The account total includes bytes
beyond that bound. Older panels can read `bandwidth_used_mb` in whole MiB.
The panel enforces a single allowance across the account. Moving a tenant
between nodes requires preserving its meter state to maintain continuity.

### Upgrade checks

Install the panel migration and new reader before upgrading the agent.
Reconcile existing tenant logrotate policies, check `nginx -t`, and reload
nginx to pick up the format. Verify a response on each of two sites, check
the three fields in the log and compare the next account snapshot with the
logged bytes. Test rotation and restarts on a disposable node first.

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
