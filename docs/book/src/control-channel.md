# Control Channel

The control channel is the persistent outbound connection from the agent
to the panel. It is the first (and currently only) direction in which
the agent initiates traffic to the panel — every other gRPC service
listed under [gRPC Services](grpc-services.md) is hosted by the agent
and dialled by the panel.

The channel exists to carry **runtime truth that only the agent knows**
back to the panel, so the panel can make informed decisions about the
fleet: which nodes are reachable, which certificates are about to
expire, which services are unhealthy, whether drift was detected and
self-healed.

## Current capability: liveness + runtime events

The control channel carries two RPCs today:

- `ControlService.Heartbeat` — called by the agent on a fixed interval.
  The panel records the receive time per node. Writes from end users to
  a node whose last heartbeat is older than the configured staleness
  window are refused at the panel's API edge with a clear "node
  offline" error.
- `ControlService.ReportEvents` — uploads a batch of runtime events
  (cert renewals, renewal failures, and — as more sources are wired —
  service health, drift detection, disk-usage alerts).

## Node capabilities

Each heartbeat also reports the optional host features the node can
currently serve, as stable lowercase tokens:

| Token | Meaning |
|---|---|
| `waf` | The web provisioner is nginx and host bootstrap has converged the ModSecurity tree, so per-domain WAF modes other than `off` will provision. |
| `dns_cluster_v1` | The Knot DNS provisioner is configured, so the agent serves `ApplyDNSCluster`. It does not mean the node is ready for clustering; see [DNS cluster identity](#dns-cluster-identity). |
| `node_profile_static_v1` | The agent is running the dedicated static profile. Check `static_sites_v1` too before placing accounts. |
| `static_sites_v1` | The node serves static sites and `SiteService`: the web provisioner is nginx 1.21.1 or newer on the Debian family. |
| `static_revisions_v1` | The agent understands `Tenant.static_revisions` and the calls for earlier versions of static sites. Sent with `static_sites_v1`, under the same conditions. |
| `page_cache_v1` | The web provisioner is nginx and the node is not on the static profile, so it renders per-domain page caches and serves `CacheService`. |
| `runtime-<name>-<version>` | The runtime version supports this platform and its selected binary is executable, or the definition needs no process. Names are lowercased and version dots become underscores: `runtime-php-8_5`, `runtime-python-3_14`. |
| `php-ext-<version>-<extension>` | A reported PHP version has an FPM configuration entry for one of the default extensions (`gmp`, `igbinary`, `imagick`, `redis`, `soap`, `sqlite3`): `php-ext-8_4-imagick`. Debian family only. Sent after the runtime tokens. |

Capabilities are host state, not configuration, so they ride the heartbeat
rather than enrollment: bootstrap installing packages, an operator removing
the ModSecurity tree, or a distro that has no connector packages all change
the answer without the agent restarting. Each token is re-probed on every
beat with a cheap read-only check. `static_sites_v1` and `static_revisions_v1`
are the exceptions: the agent reads the nginx version once, when it starts.
Restart the agent after an nginx upgrade that brings a node to 1.21.1 or
newer. An nginx version that cannot be read counts as too old.

Runtime tokens use the current loaded definitions, including versions the
panel pushed with `SetRuntimes`. As in provisioning, the first definition for
a version ID wins. A process runtime with a package map must have an entry for
the host's exact distro or platform family, even if its binary is installed.
Definitions without a package map can use operator-installed binaries.
The probe checks the exact resolved path without trimming it further.

Extension tokens come from the links Debian's `phpenmod` keeps in
`/etc/php/<version>/fpm/conf.d/` (`<priority>-<extension>.ini`), checked only
for PHP versions that already have a runtime token and a `major.minor` ID.
The version must select the packaged `/usr/sbin/php-fpm<version>` process.
Only entries resolving to regular files count. This checks configuration
without starting PHP or verifying module loading. Extension tokens follow
the runtime tokens so a limited list gives runtime choices priority.

Static runtimes, definitions with `socket_type: none`, and definitions with an
empty resolved binary need no process or packages and require no binary check.
The probe checks file type and execute bits only; it does not run the binary,
verify its version, or validate dependencies, sandbox profiles or tenant settings.

Only nonempty names and version IDs that encode as `[a-z0-9_-]` tokens of at
most 64 characters are reported. Unsupported tokens are omitted, never rewritten
or truncated. If distinct choices share a token, such as versions `1.0` and
`1_0`, it is sent once and only if every choice it represents is available.
A panel that sees any runtime token offers only the reported versions; an
agent that reports none keeps the panel's full list for compatibility with
older agents.

The panel gates the tenant-facing controls on this list, so the agent
reports only what it positively confirmed. An empty list also occurs with older
agents and failed samples. Missing optional feature tokens such as `waf` mean
unavailable; runtime choices use the compatibility fallback described above.

## DNS cluster identity

Agents with the Knot DNS provisioner also send a `dns_cluster` message on
every heartbeat: the transfer identity pin, the Knot version and TLS support,
CSM's `firewall.tcp_in_allow.v1` support and configured firewall and IPv6
filtering, the node state (`STANDALONE`, `PREREQUISITES_MISSING`,
`CONFIGURING`, `READY`, `DEGRADED`, `BLOCKED`) with a reason, and the accepted
and applied snapshot generations. Agents without Knot leave it unset.

Knot and CSM are probed at most once a minute. A probe gets half the
heartbeat time remaining after sampling, never more than half the heartbeat
timeout, leaving the other half for the heartbeat RPC. With less than 100 ms
available no command runs on that beat. A probe that runs out of time is
discarded and the next attempt waits a minute, so a hung `knotd` or `csm` is
not run on every beat. While a probe a cluster apply started is still
running, the heartbeat answers from the last completed probe without waiting. Between completed probes the heartbeat repeats the
last completed result for up to 10 minutes from its completion. Freshness is
checked after each probe, so a timeout cannot extend that period. After
that it reports only `prerequisite check timed out`. Before the first probe
after an agent start completes, a caller that finds it running waits for it
within its own budget; if it is still running the heartbeat reports
`prerequisite check pending`, and an enrolled node stays `CONFIGURING`
instead of `BLOCKED`. With no probe running and none completed it reports
`prerequisite check timed out`. Unmet
prerequisites are reported in the message and never affect liveness. See
[DNS Clustering](dns-clustering.md#prerequisites-and-heartbeat-identity).

## Runtime events

Events flow from agent to panel as a best-effort, at-least-once,
batched stream. They describe things the panel could not learn by
issuing requests: outcomes of background work, drift detected and
corrected by the reconciler, host-level observations.

### Event shape

Every event carries:

| Field | Meaning |
|---|---|
| `event_id` | Agent-generated identifier, stored with the event when it is queued so every retry sends the same one: 16 hex digits of the emit time in nanoseconds (strictly increasing within the agent), then 26 random base32 digits. Ids sort in emit order, after the 16-digit sequence ids of events an older agent queued, and do not repeat when a state restore or re-enrollment rewinds the outbox. The panel dedupes by it. |
| `event_type` | Machine-readable category (`cert_renewed`, `cert_renewal_failed`, …). |
| `severity` | `info`, `warn`, or `error`. |
| `resource_type` / `resource_id` | Optional subject of the event. |
| `message` | Human-readable summary. |
| `metadata` | Structured key-value context. |
| `occurred_at` | Wall-clock time at the agent. |

### Delivery semantics

Concurrent producers assign IDs and enqueue events under the same lock. IDs
therefore retain enqueue order when events share a timestamp.

- **At-least-once.** The agent retries any event whose `event_id` does
  not appear in the panel's `accepted_event_ids` response, so the
  panel MUST dedupe by `event_id`.
- **Bounded local buffer.** Events are held in a persistent bbolt
  outbox while the panel is unreachable. The outbox is capped
  (`control.event_outbox_size`, default 10000); once full, the
  oldest pending event is evicted to make room. Periodic samples
  (`tenant_usage`, `mailbox_usage`, `mail_queue_metrics`,
  `mail_queue_message`, `rspamd_metrics`) have their own bound of the same
  size, so a backlog of samples during a panel outage evicts only older
  samples, never an alert. Both kinds drain together in enqueue order. Critical per-operation
  outcomes belong on the synchronous `ApplyChange` path, not here.
- **Persistent across restarts.** If the agent crashes before the
  panel accepts a queued event, the next run picks it up on its
  first drain pass.
- **Batched.** Each report carries up to 50 events and fits the panel's
  4 MiB receive limit, including the node and event IDs. The agent logs and
  drops an event that cannot fit alone. It removes NUL characters from queued
  text before delivery, including events saved by older agents.
- **Exponential backoff.** Repeated `ReportEvents` failures back off
  up to a 5-minute cap, then keep retrying.

### Currently wired event sources

- **ACME renewer**: `cert_renewed` (info) on every successful
  certificate renewal, `cert_renewal_failed` (warn or error) on
  failed renewal. Metadata includes `bundle_id`, `domains`,
  `consecutive_failures`, `expires_at`.
- **Mail provisioner**: `mail_foreign_domain_mailbox` (warn), once per
  agent run, for a mailbox kept on a domain its tenant no longer owns.
  Metadata includes `tenant_id`, `username`, `mailbox` and `domain`.
- **State encryptor**: `state_key_unavailable` (error) on start when
  the agent cannot unwrap the data key of its state database. The
  message names the key file and the reason; the agent keeps running
  with ACME, backups, shared databases, Redis for app installs and
  webmail drafts disabled after migration. An incomplete legacy migration
  instead pauses startup before identity replacement and retries every 30
  seconds; the event stays queued until migration succeeds.
- **Drift reconciler**: `drift_fixed` (info) when a periodic
  reconcile pass detects divergence from the stored desired state
  and corrects it. Metadata includes a `changes` total and
  per-provisioner counts. `reconcile_failed` (warn) on load, apply
  or host check errors, with a `phase` indicating which step failed, a
  `tenant` id when the failure belongs to one tenant, and a `check` name
  for `phase=host`. Host check failures block tenant changes until a later
  pass succeeds. Failed or missing
  provisioners count as apply failures. Completed corrections are still
  reported if another tenant fails or shutdown interrupts the pass.
- **Runtime supervisor**: `runtime_degraded` (error) when a tenant pool
  stops restarting after 5 consecutive failures, and `runtime_recovered`
  (info) once that tenant's runtime is running again, suspended, removed,
  or switched to static. Both use `resource_type` `tenant` and the tenant
  id as `resource_id`; metadata carries `tenant_id`, `username`, `runtime`
  and, for `runtime_degraded`, the pool `version`. The degraded record is
  kept in the state database, so the recovery is reported even when an
  agent restart is what fixed the runtime. Recovery keeps that record until
  its event is durably queued; a failed enqueue leaves reconciliation retryable.
  Switching to static stops the previous pools before reporting recovery.
- **Secondary zone expiry** (DNS cluster nodes): `dns_zone_expiring`
  (error) when a secondary zone comes within an hour of its SOA expire
  or has no contents (expired or awaiting its first transfer), and
  `dns_zone_ok` (info) once a transfer refreshes it or it is no longer
  served. The agent reads the `expiration` item of `knotc zone-status`. `resource_type` is
  `dns_zone` and `resource_id` the zone name. Knot is checked every
  `observability.health_check_interval`; reported zones are kept in the
  state database so a recovery during a restart is still reported. Each query
  has a ten-second timeout. Malformed snapshots and unknown expiration values
  never clear an alert. Pending transitions survive failed enqueues and restarts;
  recovery is recorded only after its event is durably queued.
- **DAV index emitter**: `webmail.contact.*`, `webmail.addressbook.*`,
  and calendar/object events from the optional DAV listener. On local
  outbox eviction it emits `webmail.dav.resync_required` so the panel
  can rebuild via `AgentDAVService.Snapshot`.

Service health, disk usage, mailbox usage, mail operations, backup/restore
progress, and runtime progress also use this same event path. Each addition is
a localised producer: the event pipeline itself does not need to be re-proved
for new sources.

## Connection model

- **Direction:** agent → panel (outbound from the agent's network).
- **Transport:** gRPC over mTLS on a configurable endpoint.
- **Identity:** the agent presents the mTLS client certificate issued
  during bootstrap. The panel verifies both the cert chain and that the
  cert's Subject Alternative Name matches the `node_id` carried in each
  request. That certificate has the client-auth usage for this outbound
  channel only: agents accept inbound calls from the panel's own leaf, so
  one node's certificate cannot call another node's agent.
- **Lifetime:** a single long-lived connection, kept warm with gRPC
  keepalive pings every 30 seconds (timeout 10 s) so that NAT bindings
  stay alive and connection breaks surface promptly.
- **Lazy dial:** `grpc.NewClient` does not open a TCP connection until
  the first RPC. Agent startup does not fail because the panel is
  momentarily unreachable — the first heartbeat tick surfaces the
  problem.

## Failure semantics

The agent never blocks on a failed heartbeat. A send that fails (panel
down, timeout, TLS error) is logged at WARN and the loop continues on
the next tick. The liveness signal is recovered automatically as soon
as the panel accepts a subsequent heartbeat.

If sampling the local snapshot fails (for example, a transient bbolt
error while reading tenant count), the loop still sends a
liveness-only heartbeat with zeroed metrics rather than skipping the
tick — the panel's write-gating decision depends on *receiving* a
heartbeat, not on the payload being complete.

## Clock drift detection

Each `HeartbeatResponse` echoes the panel's wall clock. If the agent
observes a skew of more than 30 seconds in either direction it logs a
warning. Large drift is an upstream warning signal — certificate
validity windows, token expiry, and log ordering will all be affected
if ntpd is misbehaving.

## Configuration

The control channel is disabled by default so that upgrading to a
version that includes it does not change the behaviour of existing
deployments.

```yaml
control:
  enabled: true
  panel_endpoint: "panel.example.com:8443"
  heartbeat_interval: "15s"    # default
  heartbeat_timeout: "5s"      # must be ≤ heartbeat_interval
  event_outbox_size: 10000     # default; cap on locally buffered events
```

All values are validated at startup; a misconfiguration refuses to
launch rather than silently degrading to no-heartbeats.

See [Configuration](configuration.md#control-channel) for the full
option reference.

## Proto definition

`api/proto/panel/v1/control.proto` is the single source of truth. The
generated Go code lives at `gen/proto/panel/v1/`. Regenerate with:

```bash
make proto
```

## Host load metrics

The heartbeat carries a `HostLoad` sub-message with CPU, memory, and
disk utilisation as percentages in `[0.0, 100.0]`:

```proto
message HostLoad {
  double cpu_pct  = 1;  // overall CPU since the agent's previous sample
  double mem_pct  = 2;  // (mem_total - mem_available) / mem_total
  double disk_pct = 3;  // root filesystem usage
}
```

The agent's `control.Sampler` produces these via [gopsutil] on Linux
and falls back to a `nil HostLoad` (the proto default) on platforms
where a meaningful sample is not available. CPU is computed as a
delta against the previous sample, so the first heartbeat after agent
start carries `cpu_pct == 0` until two ticks have elapsed.

The panel persists every snapshot on the `node_health` table —
`cpu_pct`, `mem_pct`, `disk_pct` columns added by migration
`000036_add_node_health_load` — and the fleet health dashboard renders
them with 70% / 90% warn / critical thresholds.

[gopsutil]: https://github.com/shirou/gopsutil

Out-of-range values (negative or >100) are stored as-is for
auditability — the dashboard surfaces them as outliers — but the
panel logs a warn so the condition stays visible.
