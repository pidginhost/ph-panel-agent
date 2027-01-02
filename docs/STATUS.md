# Implementation Status and Gap Analysis

PH Panel drives its per-server agent over gRPC with mutual TLS. The agent provisions and reconciles
the host: system users and isolation, nginx, php-fpm and other runtimes,
databases, DNS, mail, certificates, backups, and PostgreSQL HA.

This file tracks what the agent implements and where the gaps are. The
cross-project source of truth (panel plus agent feature matrix, cPanel parity,
release readiness) is [the panel status guide](https://github.com/pidginhost/ph-panel/blob/main/docs/STATUS.md). The operator and developer
guide is in `docs/book/`. Last updated 2026-11-14.

## Model

The agent holds no independent intent. The panel pushes desired state and the
agent reconciles it. A subset of capabilities are RPC-driven actions instead of
desired state (WordPress installer, git, mailbox import/export, backups, log and
access-stats reads). All file access is confined to the tenant home via
`openat2` with `RESOLVE_BENEATH` (reads and chmod) or descriptor walks that
follow only links staying inside the home (browse, stat, write, mkdir, delete,
move, search, archives), in privilege-dropping subprocesses. Metadata and
permission changes do not require read access. Listings and extraction keep
the requested destination when a parent component follows a directory link.
Archives retain user entries whose names resemble temporary archives. Production
Linux runtime hosting is fail-closed when `runtimes.require_nsjail: true` is
set: the nsjail binary must be present (checked at startup), cgroup v2 limits
must be writable (checked per tenant at provision time), and any relative
seccomp profile a runtime declares must exist as a regular file on disk (checked
per tenant at provision time) or the tenant is not launched. A runtime that
declares no profile has no seccomp policy by design. The direct launcher
fallback remains for macOS/development or explicitly accepted Linux risk; a
root agent runs the runtime there as the tenant's uid and gid or refuses it.
The agent binds every runtime socket in a tenant directory the tenant cannot
write and passes the listener to the runtime, so a tenant cannot point its
vhost backend at another socket (`TestTenantCannotRedirectItsBackendSocket`).
Runtime jails get a generated read-only `/etc` (own account, host name
resolution, an allowlist of host paths) instead of the host `/etc`. Tenant
cron jobs, wp-cli, git, app setup scripts and database clients still run
outside a jail as the tenant, with the host `/etc`; the agent's children see
only their own processes (`ProtectProc=invisible`), cron jobs the host
`/proc`. Jailed processes still see host-wide `/proc/net` socket tables
(shared network namespace).

With system provisioning enabled, startup requires verified tenant listener
protection. Missing nftables support or an ineffective input chain stops
startup. The bootstrap validator rejects stale cgroup references, extra match
conditions and earlier verdicts that would bypass the managed listener rule.
Both checks reject dormant tables, whose chains are present but inactive.
Input-chain replacement preserves per-tenant output rules.
Tenant database clients, including backup restores and cPanel imports, share
the tenant command cgroups, so client meta-commands cannot bypass the listener
protection. Command cleanup also removes any detached descendants.

## gRPC services

Tenant status admission accepts only active, suspended or empty. Invalid
statuses leave desired state unchanged and cannot start provisioning. A full
sync treats empty status as active and resumes a suspended account. Tenant
CREATE and UPDATE preserve an existing tenant's status when the status is empty.
Removals run for suspended tenants and status flips. Rejected web removals
keep certificates, and failed database drops keep existing admissions.
Invalid certificate removal names leave files and issuance retry state unchanged.

`restic backup` reads each tenant home through a read-only, `nosymfollow`
bind in a private mount namespace, so a tenant cannot swap a directory for a
symlink and pull root-only or other tenants' files into its snapshot. The
2026-12-16 audit item about restores writing into the home as root was
already closed: every restore writes the home through the tenant file worker
since 2026-09-24. Live test: `PHPANEL_BACKUP_VIEW_E2E`.

Backup results return full IDs accepted by whole-tenant restore and forget.
Legacy short backup IDs are resolved within the tenant's
snapshots. Missing or ambiguous matches fail before backup success is reported.

All services are registered in `internal/server/server.go`. Proto definitions
live in `api/proto/agent/v1/`. Status legend: SHIPPED (every declared RPC is
implemented; an RPC nothing calls is named in its row), PARTIAL (some declared
RPCs are unimplemented, a sub-flow is missing, or the flow the service exists
for has no caller).

| Service | Purpose | Status |
|---------|---------|--------|
| ProvisioningService | SyncState, SyncStateStream, ApplyChange, ListResources, GetResource, SetFleetConfig, SetRuntimes, SetBackupConfig, InitRepo, backup/restore/forget, snapshot browse, granular restore, snapshot archive download; the panel does not call SyncStateStream | SHIPPED |
| FileService | Browse, Stat, Read, Write, Mkdir, Delete, Move, Copy, Chmod, DiskUsage, DirectoryUsage, Search, CreateArchive, ExtractArchive (all confined); nothing calls DiskUsage | SHIPPED |
| DatabaseService | ListAccessibleDatabases, ListTables, ListColumns, GetTableData, ListSlowQueries, ExecuteSQL, Export/Import, streaming export, ExportDatabaseCredential, CreateMigratedDatabase, ImportMigratedDatabase | SHIPPED |
| HealthService | Check, ServerStatus (resources, versions, tenant counts, host addresses); the panel calls ServerStatus only to check a dedicated address is on the node | SHIPPED |
| LogService | TailLogs, ReadLog, DomainAccessStats (nginx access-log visitor stats) | SHIPPED |
| UpdateService | TriggerUpdate (download, SHA-256 + GPG verify, self-test, replace keeping the previous binary). The panel never calls it; panel version pins go through the update reconciler's package install instead, which needs a signed agent package repo that is not published | PARTIAL |
| AlertService | GetAlerts (ACME renewal failures, DNS zone expiry). The panel never calls it | PARTIAL |
| AppInstallerService | InstallWordPress, WordPressInventory, UpdateWordPress, UninstallWordPress, InstallApp, InstallAppStatus, UninstallApp | SHIPPED |
| GitService | CreateRepository, ListRepositories, PullRepository, DeployRepository, DeleteRepository | SHIPPED |
| CacheService | PurgePageCache (whole account, domains, URLs) | SHIPPED |
| SiteService | UploadArchive, GetUploadStatus, Deploy, GetSite, GetAccountState, ListReleases, Activate, DeleteRelease, RemoveSite, GetRevisions, ApplyRevisions (debian family, nginx 1.21.1 or newer) | SHIPPED |
| DNSService | ManageZone, SyncZoneRecords, ListZones, ApplyDNSCluster, DNSClusterResult, ZoneHealth (paged), PromoteZone, DNSSEC status/set/rotate/confirm. Cluster-managed zones refuse manual promotion and writes to secondary copies. The panel does not send cluster snapshots yet | PARTIAL |
| MailService | GetMailDNS, Export/Import mailbox, ManageMailQueue, LearnQueuedMessage, GetMailboxUsage, CleanupMailbox; mailbox opens verify both desired and published ownership | SHIPPED |
| AgentDAVService | Snapshot (address book, contact, recipient-history, calendar, event and draft metadata streams that rebuild the webmail indexes; not a backup path) | SHIPPED |
| AgentWebmailImportService | CreateAddressBook, PutContact, AppendRecipientHistory, CreateCalendar, PutEvent, ImportUploadBlob, ImportDraft | SHIPPED |
| EventService | GetEvents, AckEvents (legacy pull queue, capped at 1000 events including startup backlogs; no agent subsystem writes to it, runtime events go through ControlService ReportEvents) | SHIPPED |
| BootstrapService | Initiate, Finalize (token-based mTLS enrolment; disabled post-registration) | SHIPPED |
| CSMService | ListCSMBlocks, CheckCSMBlock, UnbanCSMIP against CSM's loopback web API with the agent-local admin token and a pinned CSM certificate; the panel caller is not merged yet | PARTIAL |
| ClusterBootstrapService | BootstrapCluster (PostgreSQL HA F1-F4: etcd, Patroni, HAProxy, keepalived) | SHIPPED |
| MigrationService | Receives a cPanel account backup on the destination node and applies it there, so the panel never carries the payload. GetStagingStatus (one slot, or the staging area's free space when the request names no slot, which is what a job asks before committing to a transfer; the reported `free_bytes` is already net of the reserve, so it is the space a transfer will actually be granted), UploadArchive (resumable operator-proxied upload, bounded by the request's `max_bytes` -- the archive's total size, not the bytes still to send -- and by the node's free-space headroom, with the bytes a resume has already staged credited back so a resume is not refused for the space its own partial archive occupies; opens the slot itself when the stream names no staging id, which is how an upload-source job gets one, and checks the request's tenant against the slot's on both branches), ExtractMetadata (streams a filtered tar of the config entries, the account's `.htaccess` files (each up to 256 KiB, the first 2,000; others go as a marked name) and the dump names so the panel can build a migration plan without the full archive, capped at 64 MiB for the entire uncompressed tar including headers, omission records, padding and end blocks), ApplyData (document roots, then database dumps through the node's own client, then Maildirs through the mail provisioner after rechecking current mailbox ownership under the tenant lock, one progress message per resource, a failed resource recorded rather than aborting the run; the slot's tenant must match the request, extraction writes through an os.Root on the tenant home so the kernel refuses a planted symlink, an extraction that matched no archive entry reports skip rather than ok, and a failed resource reports a fixed summary rather than client output or archive-controlled entry names), and StageArchive (pulls the source archive into a slot over explicit-TLS FTPS with the short-lived credential the panel minted, bounded by `max_bytes` and free-space headroom, verifying the source certificate unless the job opts out, never writing that credential to disk or a log, and discarding the slot if the fetch fails) are shipped. Every error these RPCs return carries a gRPC status code, so a job runner can tell an unknown slot (NotFound, routine after an agent restart, meaning re-stage from the source) from an expired or busy slot or an absent destination tenant (FailedPrecondition, meaning stop this attempt) from a tenant mismatch (PermissionDenied) from a transfer that does not fit (ResourceExhausted) from this node being broken or misconfigured (Internal) from a broken client stream (Unavailable). A client's own cancellation is passed through as it arrived rather than recoded, so a hung-up caller is not reported as a service fault. An RPC holds its slot exclusively for the length of the call, which renews the slot and hides it from the sweeper; the sweeper reclaims expired and restart-orphaned slots and removes only directories whose names are slot ids it could have minted. DiscardStaging removes a finished job's slot, expired or not, refusing another tenant's slot (PermissionDenied) and one another call holds (FailedPrecondition), and answering NotFound for a slot already gone. Failed removals return Internal and remain tracked for retry by discard or sweep; a pending removal blocks reuse of a partially deleted archive. Document-root extraction runs through the per-tenant privilege-dropped file worker, which the agent re-executes under the tenant's uid and gid, so extracted files and the directories the extraction creates belong to the tenant rather than to root; the staging slot is root-owned 0700 and outside every tenant home, so the agent opens the archive and streams it to the worker's stdin, and a root agent requires resolved UID/GID values at or above the tenant id floor (`UID_MIN`/`GID_MIN`) and below 4294967295 and a supported privilege drop. Each document root gets a fresh archive stream that the agent closes on completion or failure; successful extraction consumes and validates the entire gzip stream. Worker stderr is separate from the JSON result, and regular files are replaced by rename so retries can overwrite read-only files and reapply bounded modes. A migrated dump is fed to `mariadb` / `psql` running as the destination tenant, not as the agent: both clients process meta-commands from their input (`\copy`, `\i`, `\!` for psql; `system`, `source` for mariadb) and the SQL is authored end to end by whoever owned the source account, so the client's reach is the tenant's own. Client environments carry only PATH, locale/time-zone settings, and the current database password, excluding agent secrets and other database credentials. Verified against a live MariaDB: `system touch /root/...` in a dump succeeds through a root client and is refused through a dropped one | PARTIAL |

## Provisioners

Orchestrator order: system, cron, runtime, web, dns, ssl, db, mail
(`internal/provisioner/`).

| Provisioner | Capabilities | Status |
|-------------|--------------|--------|
| System | Linux user/group, home, nftables, cgroups v2 (pending removal blocks launches until the killed leaf is replaced; I/O limits target whole block devices; unresolved devices leave I/O limits unchanged), disk quotas (VFS quota on ext4/xfs, dataset refquota on ZFS) | SHIPPED |
| Runtime | nsjail sandboxing, process supervision, config render, health checks, per-domain PHP pools (MultiPHP), unchanged-pool skip on reconcile, durable health recovery events, static switches stop old pools, opt-in soft I/O throttle (eBPF + cgroup freezer, for ZFS), default PHP extensions (imagick, redis, igbinary, soap, gmp, sqlite3; debian family) reported per version in the heartbeat, unedited earlier built-in definitions upgraded in place | SHIPPED |
| Web (nginx) | vhosts, rate limit, TLS activation, version-compatible HTTP/2 (compatible listen syntax when detection fails), HTTP redirects, site controls (hotlink, IP rules, autoindex), per-domain PHP socket routing (MultiPHP), per-domain WAF (ModSecurity + OWASP CRS, debian family), static sites with `pidgin.toml` redirects and headers (debian family), per-domain site rules (wildcard and path redirects, headers, denied paths, asset caching, PHP front controllers, canonical name), per-domain page cache (fastcgi_cache, per-account zone, bypass for logged-in and cart traffic), error pages, tenant log rotation, per-account dedicated IPv4/IPv6 listens with the main domain as `default_server` | SHIPPED |
| SSL | Custom certs and ACME (HTTP-01, DNS-01 for Knot and Cloudflare), persisted issuance retries and alerts, background renewal | SHIPPED |
| DNS (Knot) | Zones, records, clustering (primary/secondary, TSIG, XFR-over-TLS), DNSSEC lifecycle, secondary zone expiry and empty-zone events to the panel; unknown health preserves alerts and failed enqueues retry; zone deletion serializes its purge and thaws after cancellation; SOA MNAME from the panel's published nameserver (invalid value fails only that zone) and a 14-day SOA expire, rewritten on agent-managed primary SOAs only | SHIPPED |
| Database | MariaDB and PostgreSQL, safe escaping, tenant DB/user creation, bounded SQL execution; reserved server names refused, no name another tenant records, no adoption of existing unrecorded objects | SHIPPED |
| Mail | Postfix virtual maps, Dovecot, OpenDKIM (verify), rspamd (DKIM signing on every mail node, optional spam filtering), Sieve, mailbox archive, queue management; mailbox cleanup survives failed applies and restarts; DKIM signing covers catch-all-only domains, follows validated mailbox and alias maps and requires matching envelope, From and login domains; envelope senders limited to the tenant's own domains on submission and sendmail; domains the panel marks unverified get no local delivery, forwarders, sender permissions, MTA-STS or DKIM while their mailboxes stay; Sieve nonempty envelope senders stay on the mailbox; vacation ignores inherited user email aliases through an empty setting accepted by Dovecot 2.3 and 2.4; conflicting domain claims fail before publication, including forwarder-only tenants; rspamd bootstrap retries failed config activation; spam-off disables default network modules, including client reverse DNS; forwarded mail from other servers leaves with an SRS sender on the node hostname (postsrsd, debian family), hosted senders unchanged; each local domain has its own `mail.`/`mta-sts.` certificate chosen by SNI in Postfix, Dovecot, the MTA-STS policy hosts and DAV, with the host certificate as the default; outbound mail of an account with a dedicated address leaves from it when the address is on the host and has a reverse DNS name, except for domains the panel has not verified | SHIPPED |
| Cron | Tenant cron scheduling and cleanup; percent signs and repeated backslashes survive Debian cron and Cronie; output mail disabled | SHIPPED |

**Static profile.** A dedicated Debian or Ubuntu node with `profile: static`
advertises `node_profile_static_v1`. It accepts static accounts and runs
system, web and certificate provisioning. It runs Knot, with limits, only when
`provisioners.dns: "knot"` names it, and makes zones only for domains that
came with DNS records. Use the
[configuration guide](book/src/configuration.md) before the first start.

**DNS-only profile.** An agent configured with `system: "none"`, Knot DNS and
no web, database or mail provisioner serves DNS only: it runs the Knot host
bootstrap, the DNS provisioner, CSM when configured and the shared agent
services, and refuses every tenant in `SyncState`, `ApplyChange` and the drift
reconciler. It builds no runtime provisioner and turns DAV off at startup. See
`docs/book/src/configuration.md`.

## Supporting subsystems

Host configuration replacement retains operator symlinks, ownership and access
permissions, including Linux ACLs and SELinux labels. Dangling links create the
target only when its parent exists. Special files are refused. Replacement
files do not inherit extra readers from directory defaults. Failed metadata
writes preserve the original; failed directory syncs leave published contents
in place and can be retried without another replacement.

Nginx checks all tenant vhost renders before changing site files. Conflicting
locations, repeated root protection and reserved paths fail before active
vhosts, credentials or error pages change. Corrected settings converge on retry.
Protected-directory realms reject values that disable authentication or cannot
be served safely. Quotes, backslashes and Unicode text retain their literal
meaning in authentication prompts over HTTP and HTTPS.

Nginx rejects and restores a config change only after a completed validation
failure. Command startup errors and interrupted checks leave the current files
in place. A restored custom certificate keeps its ACME renewal records, with
the certificate lock held through validation and restoration. Removed error
pages remain available until the replacement vhost validates and reloads.
SSL waits for web to succeed before changing certificates or TLS vhosts.
Certificate publication and cleanup share the nginx config lock with validation
and reload commands. Renewal rechecks its bundle after waiting for that lock,
so deletion or replacement cannot resurrect stale certificate state. Pair data
and directory entries are synced before publication; sync failures remain
retryable. Legacy certificate links retain their contents for a rejected change;
unreadable entries fail adoption before either public name changes.
Tenant TLS vhosts, including suspended sites, read certificate directives from
one immutable generation. Delayed reloads retain matching certificate and key
paths across publication and reversal. Published generations remain until
domain cleanup because reload commands do not acknowledge completed reads.
Legacy pairs are adopted before publishing a TLS vhost. External readers of the
public PEM links still need coordination. Renewal activation survives partial
publication, reload errors and agent restarts, including removal of the last
bundle record. Validation must pass before an activation reload is requested.
Certificate reader repairs also trigger validation and reload when vhost text
is unchanged, including for subdomains and suspended sites. Failed reloads stay
pending. A later vhost write error cannot discard a published reader change.
Host bootstrap validates the server-name hash config on every attempt, even
when its contents are unchanged. A retained snippet cannot hide a failed or
interrupted check on the next attempt.

Custom TLS uploads reject malformed PEM blocks, PEM headers and mislabeled
private keys before changing certificates or vhosts. Rejection messages omit
submitted PEM labels and certificate fields. Standard RSA, ECDSA and Ed25519
key encodings retain support, including exports with bag attributes or EC
parameters.

ACME (`internal/acme`), encrypted bbolt state store (`internal/state`) with
snapshot/restore and offline lost-key reset (durable recovery copy and atomic
secret replacement; crash leftovers require operator review), restic
backup/restore (`internal/backup`), file confinement
(`internal/files`), desired-state orchestrator (`internal/orchestrator`),
platform abstraction (`internal/platform`), control channel
(`internal/control`), PostgreSQL HA bootstrap (`internal/dbcluster`: etcd,
patroni, haproxy, keepalived), usage reporters (`internal/usage`), DAV storage
(`internal/dav`). All SHIPPED.

## Gaps and remaining work

Outstanding items are shared with the panel, deprioritized, or open gaps
pinned by a test:

- **Dedicated addresses: remaining gaps.** Outbound connections of tenant
  scripts other than mail (PHP `curl`, git) still leave from the node's
  shared address; binding them per account needs per-uid SNAT. Sites of
  accounts without a dedicated address are served on IPv4 only, since the
  shared vhosts do not listen on `[::]`. The Postfix bind and HELO path has
  unit tests and a manual check against Postfix 3.10's `postconf`; a live
  send from a second address on a node has not been run.

- **DNS clustering (phases 2A and 2B) is implemented and passed lab
  acceptance on 2026-11-16.** The cluster applier (`ApplyDNSCluster`,
  `DNSClusterResult`, journaled resume, readiness in the heartbeat,
  five-minute verification), the Knot transfer listener, CSM 853 peer rules,
  guards on managed and secondary zones, the 1.2.0 downgrade floor and the
  ACME check that every publisher serves the challenge are wired, and the
  panel drives them. Tested against Knot 3.4 and 3.5 on two real nodes plus
  a short-lived third one. The `dns_cluster` config block is rejected at
  startup. The record, with the tested limits, is the panel's
  `docs/archive/dns-cluster-phase2-acceptance.md`.
- **Open gap: DNS clustering 2C and 2D.** Account moves between nodes (2C)
  and TSIG rotation, pin rotation, address replacement and publisher
  retirement (2D) are missing; until then managed zones refuse manual
  promotion and the panel refuses moves.
- **Open gaps from DNS cluster acceptance:**
  - An inventory-wide change on the primary (the panel's "Apply to all
    zones") re-syncs every zone of each account: about 30 minutes at 2,100
    zones, during which new zones wait.
  - The hosting drift pass opens empty Knot zone transactions on every
    zone every five minutes.
  - The agent needs about 20 s from start until it serves gRPC, most of it
    host bootstrap, so a zone added while the primary restarts can take
    about 30 s to reach every nameserver.
  - A stored ACME account is reused for any CA directory when the email
    matches; once the CA no longer knows it, orders fail until the email
    changes.
  - The deb depends on nsjail, which only the nsjail mirror that host
    bootstrap adds provides, so `apt-get install phpanel-agent` fails on a
    fresh host.

- **Release validation (shared, blocker):** the multi-distro release-evidence
  matrix (Ubuntu 26.04, Ubuntu 24.04, Debian 13) must be re-run on real nodes;
  agent runs `--validate-bootstrap` plus the full provisioning suite per distro.
  The validator admits only those three release targets.
  The prior 2026-05-11 evidence (Ubuntu 24.04 only) no longer counts. 1.0 ships
  Debian-family only (operator 2026-10-06); AlmaLinux 10 and the RHEL gaps stay
  open.
- **Open gap: agent package mirror.** The tag pipeline publishes the signed
  apt repository and `versions.json`, and the agent bundles the release
  signing key, but no release has been tagged. Until one is published,
  bootstrap configures no PH Panel package source (and removes one an earlier agent
  wrote), and a pinned agent version is reported as not attempted. No RPM
  repository is published.
  Source probes are bounded and staged before publication; uncertain failures
  preserve existing configuration, and update readiness checks the source and key.
- **Deprioritized (operator 2026-06-15):** the shared Postgres pool/proxy layer
  (pgbouncer/pgpool) in front of the shipped Patroni HA, and the pooled-topology
  HA deployment notes. The F1-F4 HA bootstrap itself is shipped.
- **In progress: cPanel account migration (MigrationService).** Staging, the
  FTPS archive fetch behind `StageArchive`, resumable upload, metadata
  extraction, and `ApplyData` (document roots, databases, mailboxes) are
  shipped, and document-root extraction runs through the per-tenant
  privilege-dropped file worker (`--file-op extract-cpanel-docroot`), so a
  migrated account's files belong to the tenant. `DiscardStaging` is shipped,
  and a migrated dump restores through a database client running as the
  destination tenant. Still missing: the single-pass archive read
  (`ROADMAP.md`); each document root, database and mailbox reads the archive
  again. On a CSM node a live-source fetch also needs the source's passive
  ports in CSM `tcp_out_allow`.
- **Validation that needs a live node:** git clone/pull/deploy as a tenant,
  wp-cli, git and app setup commands inside the tenant cgroup (the
  `RunAsTenant ... Live` tests need root and writable cgroup v2; unprivileged
  tests cover the non-writing kill preflight and rejection of unavailable controls),
  tenant cgroup draining and recovery after an interrupted kill
  (`TestRemoveCgroupKillsRemainingProcessesLive` and `TestRecoverKilledTenantCgroupLive`
  need root and writable cgroup v2),
  hierarchical command I/O accounting (`TestMeterCountsCompletedCommandIOAtTenant`
  also requires eBPF),
  access-log parsing for visitor analytics, and webmail Phase 8 burn-in.
- **Known limitation, RHEL web (capability-gated phase 2):** the SELinux
  relabel opens every document root from the tenant home without following
  links, so a document root reached through any symbolic link, even one the
  tenant owns (for example `current -> releases/42`), fails the web pass on
  RHEL. Point the document root at the real directory. The nginx symlink
  guard still serves same-owner links on every platform.

## Document map

| Topic | Location |
|-------|----------|
| Cross-project status and gap analysis | [the panel status guide](https://github.com/pidginhost/ph-panel/blob/main/docs/STATUS.md) |
| This agent status | `docs/STATUS.md` |
| Agent roadmap | `ROADMAP.md` |
| Architecture, provisioners, gRPC services, security, HA clusters | `docs/book/` |
| Completed-phase preflight and evidence | `docs/archive/` |
