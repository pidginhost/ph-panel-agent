# PH Panel Agent Roadmap

This roadmap tracks agent-side work. The fleet roadmap, including panel work and
cross-repo release gates, lives at [the panel roadmap](https://github.com/pidginhost/ph-panel/blob/main/ROADMAP.md). For the agent
capability matrix and gaps see `docs/STATUS.md`; for the full cross-project
implemented/missing/gaps matrix see [the panel status guide](https://github.com/pidginhost/ph-panel/blob/main/docs/STATUS.md).

Last updated: 2026-10-06.

## Release role

The agent is the privileged host component for a cPanel replacement. It
must safely converge panel-declared desired state into Linux users,
web, DNS, database, mail, runtime, file, log, backup, update, and
usage-reporting state without requiring the operator to SSH into every
node for normal tenant operations.

## Current implementation snapshot

The agent is not a skeleton. The source scan shows these capabilities
implemented:

- mTLS bootstrap, certificate storage, certificate renewal, heartbeat,
  runtime event outbox, event draining, and drift reconciliation.
- Desired-state orchestration with idempotent `ApplyChange`, per-op and
  per-tenant serialisation, duplicate guards, `SyncState`,
  `ListResources`, and `GetResource`.
- Tenant provisioning via system users, cgroup v2 limits, Nginx,
  ACME/custom SSL, Knot DNS, MariaDB/PostgreSQL, Postfix/Dovecot,
  OpenDKIM, rspamd bootstrap, and PHP/Python/Node/static runtimes.
- Runtime registry with embedded defaults, on-disk overrides,
  panel-managed operator layer, runtime template reference docs, nsjail
  profiles, `SetRuntimes`, and package installation during runtime
  provisioning.
- File, log, database, DNS, mail-DNS metadata, WordPress and app installer,
  git, and update gRPC services. Log service also serves nginx access-log visitor stats
  (`DomainAccessStats`).
- Per-domain site controls on `Domain` desired state: hotlink protection, IP
  allow/deny rules, and directory-index (autoindex) mode rendered into nginx.
- Static sites: versioned deploys from an archive, `pidgin.toml` redirects,
  headers and client-side routing, and going back to an earlier version
  (Debian family).
- Git version control: clone/init, list, pull, deploy, and delete repositories,
  all run as the tenant user with a clone-URL and protocol allowlist.
- PostgreSQL HA bootstrap (ClusterBootstrapService): etcd quorum, Patroni
  primary and replicas, and HAProxy plus keepalived VIP (F1-F4).
- Restic-backed backup/restore/forget pipeline with panel-pushed backup
  config and S3-compatible storage settings, including granular restore.
- Disk, bandwidth, CPU, process-count, error-count, and mailbox-usage
  reporters emitting control-channel events.
- Host bootstrap for required packages, quota, Nginx shared config,
  mail host config, CSM, nsjail repo/keyring, PHP package repo, runtime
  defs, wp-cli, and update package sources.

## Release validation status

The first OSS release gate passed locally via the fleet release evidence run on
2026-05-11, covering bootstrap and mTLS, tenant lifecycle, control-plane events,
web/PHP runtime, runtime catalog and switching, DNS record and zone lifecycle,
custom SSL, database and file app access, node outage/orphan handling,
reconciler drift repair, multi-node migration, mail delivery and DNS, mailbox
usage, webmail, cron, nsjail, S3 backup/restore/forget, database restore, and
update rollback.

That run covered Ubuntu 24.04 only and predates later agent changes, so it no
longer counts toward the matrix. The gate must be re-validated fresh on
Ubuntu 26.04, Ubuntu 24.04, and Debian 13 before a release tag. 1.0 ships
Debian-family only (operator 2026-10-06); AlmaLinux 10 and the other RHEL gaps
stay open. This is the only release-blocking item for the agent; no
first-release agent code blockers remain. Deprioritized (operator 2026-06-15):
the shared Postgres pool/proxy layer in front of the shipped Patroni HA.

## Open after 2026-10 audit

Left open once the 2026-10-06 audit fixes land. Named here rather than
half-built:

- Tenant code outside a jail: cron jobs (`phpanel-cgexec`), wp-cli, git, app
  setup scripts (`tenantcmd.RunAsTenant`) and database clients
  (`tenantcmd.Run`) run as the tenant with the host `/etc` and `/proc`. Plan:
  a per-tenant `tenant.cfg` jail written by the system provisioner, cgexec
  `--jail`, nsjail instead of sudo in RunAsTenant, the same jail for database
  clients, then `ProtectProc=invisible` on the agent unit. Jailed cron loses
  local sendmail and PHP `mail()`, as web PHP already has.

- DNS clustering: the agent applies cluster snapshots, but the panel does
  not send them yet (phase 2B). Account moves between nodes, TSIG key and
  address rotation, and publisher retirement (phases 2C and 2D) are still
  missing.
- Signed agent package repo and `versions.json`: version pins and self-update
  need both published. `TriggerUpdate` has no panel caller.
- cPanel migration: the single-pass archive walk (below).
- WAF RHEL phase 2, and RHEL/AlmaLinux support in general (SELinux label
  persistence, the `LoadMACProfile` stub, XFS root quota, the Remi PHP path in
  the bootstrap validator). 1.0 ships Debian-family only.
- Static sites on RHEL: the SELinux relabel refuses a document root behind a
  link, and every static site is served through one. The label has to be set on
  the releases instead, then proven with nginx under enforcing SELinux.
- Static sites on subdomains: only domains can be static sites today.
- WAF live smoke on real nodes through the release-evidence matrix.
- `io_read_bps`/`io_write_bps` emission into `tenant_usage`, once the panel
  consumes it.
- nsjail: the local patches still need verification on a live jail.
- Tenant commands: drop `sudo` for a direct credential drop in `tenantcmd`.
- Decision: a plan CPU limit of 0 means no CPU cap now that the nsjail time
  limit is off. Pick an agent default or require a limit.

## Strong production cargo

- Account migration helpers: the panel can already orchestrate node
  rebalancing through shared-repository restic backup/restore.
- WordPress/app operations: WordPress update now runs through the
  AppInstallerService after the panel has taken a successful
  pre-update tenant backup, and the same service exposes wp-cli-backed
  plugin/theme inventory with available update versions.
- DNS cluster operations: DNSSEC lifecycle support now exists for
  Knot zones through agent RPCs to read DS/key state, enable/disable
  signing, trigger KSK/ZSK rollovers, and confirm parent DS
  publication. Promotion to primary validates the required transfer
  ACL and notify remote IDs before touching Knot, and `ZoneHealth`
  carries unmodeled Knot `zone-status` fields as diagnostics for
  panel drill-downs.
- Web account tooling: tenant-managed HTTP redirects now arrive on
  `Domain` desired state and render as validated nginx return rules.
  Relative document roots are resolved under the tenant home before
  nginx, runtime, and SSL helpers consume them, so panel-side parked
  and addon domain flows can share tenant-relative paths safely.
- Mail account tooling: Mailbox archive export/import is exposed through
  streaming MailService RPCs. Mailbox filters now arrive on `EmailAccount`
  desired state and render as managed active Sieve scripts. Per-domain
  local/remote mail routing now arrives on `Domain` desired state and
  remote domains are excluded from the Postfix virtual mailbox domain map.
  Password reset and autoresponder settings now flow through the existing
  `EmailAccount` update path, with autoresponders rendered as managed
  Dovecot Sieve vacation pre-scripts. Catch-all / default-address aliases
  flow through the existing `EmailForwarder` path.
- Safer production defaults: `runtimes.require_nsjail` fails closed on
  missing isolation when enabled, tenant-facing SQL and WordPress
  subprocesses have local command deadlines, and resource-limit
  fallback semantics are documented and enforced for tenants missing a
  panel-pushed limits block.

## cPanel account migration - deferred pieces

`MigrationService` stages, fetches, filters and applies a cPanel account
backup on the destination node. These pieces are deliberately not in it yet.
See `docs/STATUS.md` for the shipped surface.

- **Single-pass archive walk.** Document-root extraction (one archive stream
  per document root), `openArchiveEntry` and `repackMaildir` each decompress
  the whole archive, so a realistic account costs one full pass per document
  root, database and mailbox. Correct but wasteful; it should be collapsed
  into one walk.

## Validation plan

Agent release validation should include:

- bootstrap from a fresh panel-issued install command
- `phpanel-agent --validate-bootstrap` on each supported distro
- mTLS heartbeat, event drain, and cert renewal
- tenant create/update/suspend/resume/delete
- web + PHP runtime served through nsjail
- custom SSL and ACME renewal events
- DNS zone create/update/delete and cluster health
- MariaDB and PostgreSQL create/delete plus SQL execution
- mail receive/send, DKIM signing, IMAP login, webmail login, and
  mailbox usage events
- cron execution and cleanup
- file service path confinement, basic operations, recursive search,
  archive creation, and archive extraction
- nsjail isolation e2e on each supported distro
- backup, restore, forget, and retention against MinIO/S3
- update pin install and rollback service behavior
- reconciler drift repair and orphan inventory output

## ZFS storage support

The runtime isolation and quota stack assume an ext4/xfs home filesystem.
On ZFS two host mechanisms the agent depends on do not exist: the Linux VFS
quota subsystem (`quotaon`/`setquota`/`repquota`) and cgroup v2 `io.max`
block-I/O throttling. ZFS implements neither, so on a ZFS host today
per-tenant disk quotas are silently unenforced, usage accounting returns
nothing (billing and quota alerts go blind), and per-tenant I/O limits are a
no-op. This roadmap closes the quota gap natively and adds a
filesystem-independent soft I/O control as an interim. Hardware-grade
per-tenant I/O caps on ZFS require a per-tenant block device (zvol or
loopback image) and are deferred; the operator may instead wait for native
OpenZFS per-dataset QoS.

### W1 - Per-tenant disk quota on ZFS (required) - SHIPPED

Shipped in `internal/quota` (Backend + VFS + ZFS dataset backend), wired through
the system provisioner, host bootstrap, and the usage reporter.


The current quota path is VFS-only: host bootstrap `ensureUserQuota`
(`usrquota` fstab + `quotacheck`/`quotaon`), `platform.SetDiskQuota`
(`setquota -u <uid>`), and the usage reporter (`repquota -u`). Each errors or
no-ops on ZFS.

Design is dataset-per-tenant. Each tenant home becomes its own ZFS dataset
`<homeDataset>/<tenant>` carrying `refquota` as the hard cap and
`snapdir=hidden`. `refquota` enforces synchronously at write time (no async
lag), bounds only live referenced data so per-tenant backup snapshots do not
count against the tenant's visible limit, gives exact accounting through
`zfs list`, and unlocks native per-tenant `zfs snapshot`/`send` for backup
and migration. An optional pool-safety `quota` (live data plus snapshots) can
cap snapshot accumulation per tenant.

A `QuotaBackend` is selected by the filesystem backing the home base. This is
orthogonal to the debian/rhel platform split, since ZFS runs on either: the
vfsquota backend preserves the current ext4/xfs behaviour unchanged, and the
zfs backend uses `zfs create` plus `refquota`/`snapdir` on provision,
`zfs set refquota` on quota change, `zfs list -Hp -o name,referenced` for
usage, and `zfs destroy` on deprovision. Detection resolves the home base
filesystem (via mountinfo / `findmnt`); when it is ZFS the mount source is the
parent dataset from which child dataset names are derived.

Provisioning order changes on ZFS: the tenant dataset must exist and be
mounted at the home path before `CreateUser`, so user creation lands on the
dataset mountpoint without clobbering skel. Deprovision destroys the dataset
only after backup retention is satisfied. The panel is unaffected:
`DiskQuotaBytes` already arrives in desired state and the `tenant_usage`
event shape is unchanged.

- W1.1 - filesystem detection plus the `QuotaBackend` interface, with the
  current behaviour extracted into a behaviour-preserving vfsquota backend
  under test.
- W1.2 - the zfs backend: dataset create, `refquota`, `snapdir=hidden`,
  destroy, and usage, tested against a fakeable zfs command executor.
- W1.3 - wiring: the system provisioner (provision and deprovision), host
  bootstrap (skip the VFS quota dance on ZFS), and the usage reporter all
  route through the selected backend, tested.
- W1.4 - documentation (`usage-reporting`, `bootstrap`, `provisioners`,
  `configuration`), the example config for any `homeDataset` knob, and the
  validation steps.

Acceptance: on a ZFS host, provisioning sets `refquota`; an over-quota write
fails with `EDQUOT`; the `tenant_usage` event reports referenced bytes;
deprovision destroys the dataset; ext4/xfs hosts are byte-for-byte unchanged;
`make ci` is green.

### W2 - Filesystem-independent soft I/O throttle (interim) - SHIPPED

Shipped in `internal/iothrottle` (eBPF syscall-exit meter + cgroup-freezer
duty-cycle enforcer), wired into the agent behind `runtimes.io_throttle`
(default off, Linux-only). Built and tested on a real kernel via a phctl test
VM (eBPF load + I/O accounting, real-cgroup freeze/thaw, and the always-thaw
safety paths). The meter's optional observability-event emission
(`io_read_bps`/`io_write_bps` into `tenant_usage`) is a follow-up: it needs
panel-side consumption to be useful, so it was not emitted into the void.


cgroup `io.max` cannot throttle ZFS: writes land in the ARC and are flushed
later by the `txg_sync` kernel thread outside the tenant cgroup, ARC-cached
reads never reach disk, and a dataset path exposes no real block-device
major:minor for the io controller to match. `ionice`, RLIMIT, and inline eBPF
are defeated by the same decoupling. Hard per-tenant disk-I/O enforcement on
ZFS therefore requires a per-tenant block device (zvol or loopback image),
which is deferred.

The interim is a soft, reactive, filesystem-independent control: an eBPF
meter on the VFS layer (`vfs_read`/`vfs_write` or read/write syscall-exit
tracepoints) attributes logical I/O per tenant cgroup, and a userspace policy
duty-cycles the tenant via `cgroup.freeze` when it exceeds a bytes/second
budget, releasing after a slice. This works regardless of filesystem. Its
limits must be documented rather than hidden: it is coarse and
latency-bursty, leaky on write bursts (bounded by ZFS dirty-data
backpressure), and measures logical rather than physical I/O. It is a soft
cap, not a guarantee; cpu/memory/pids cgroup limits are unaffected.

- W2.1 - design doc plus a kernel/distro capability probe (BPF CO-RE, cgroup
  v2 freezer) and the libbpf-go-versus-raw-tracepoint decision. The design is
  written: see `docs/design/w2-soft-io-throttle.md`. The implementation phases
  below need a Linux host with a BPF toolchain and cannot be built or tested on
  the macOS dev box.
- W2.2 - the per-tenant logical-I/O meter (shipped). Emitting it as a
  `tenant_usage` observability signal is a follow-up pending panel-side
  consumption.
- W2.3 - the freezer duty-cycle enforcer behind a default-off flag, with
  bounded freeze slices and a guaranteed release on agent shutdown or panic
  (shipped).
- W2.4 - documentation, a threat-model note, and the example config (shipped).

The upgrade path to hard caps (zvol or loopback per tenant) remains open and is
out of scope here.
