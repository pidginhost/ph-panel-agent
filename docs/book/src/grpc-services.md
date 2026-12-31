# gRPC Services

The agent exposes a set of gRPC services on port 9090, and dials one
gRPC service hosted by the panel. All traffic in both directions is
authenticated with mTLS once bootstrap has completed.

- Proto definitions for agent-hosted services: `api/proto/agent/v1/`
- Proto definition for the panel-hosted service: `api/proto/panel/v1/`
- Generated Go: `gen/proto/{agent,panel}/v1/`

## Agent-hosted services

These services run on the agent. PH Panel Core (or authorized clients) calls them.

The agent accepts client keepalive pings down to 15 seconds apart, with or
without a call in progress, so a call that stays silent until it ends, such as
a backup or a restore, keeps its connection.

Every RPC, unary and streaming, runs behind panic recovery. A panic on the
handler goroutine ends only its own call, with `Internal` and the message
`internal error`, and the agent keeps serving. The agent logs the RPC method
and stack call sites (function, file and line), omitting panic values and
stack arguments because they may contain secrets. Work started in separate
goroutines must arrange its own recovery.

### ProvisioningService

Manages tenant lifecycle — the primary interface for desired-state synchronization.

| RPC | Type | Description |
|-----|------|-------------|
| `SyncState` | Unary | Core sends full desired state; agent validates tenant statuses, diffs, provisions and returns results. |
| `SyncStateStream` | Server streaming | Same as SyncState but streams per-tenant results as they complete |
| `ApplyChange` | Unary | Granular single-resource change (CREATE/UPDATE/DELETE) for tenants, domains, databases, standalone database users/grants, email accounts, subdomains, or email forwarders |
| `ListResources` | Unary | Flat enumeration of every resource the agent currently believes it manages. Used by the panel's periodic orphan reconciliation to diff against its own authoritative list. Output is sorted by (tenant_id, resource_type, resource_id). A database user is named `<engine>:<username>` and an email forwarder `<source>:<destination>`, since one source can forward to several addresses; `GetResource` takes the same names. |
| `GetResource` | Unary | Returns the agent's full per-type detail (`Domain`, `Database`, `DatabaseUser`, `EmailAccount`, `Subdomain`, `EmailForwarder`, or `Tenant`) for a single (tenant_id, resource_type, resource_id) triple. The panel's orphan-adoption flow calls it so adopted panel rows reflect the agent's actual `document_root` / `engine` / `password_hash` instead of operator memory. Returns `NOT_FOUND` for missing tenant or resource, `INVALID_ARGUMENT` for unknown type or empty fields. |
| `SetFleetConfig` | Unary | Persists panel-pushed fleet defaults such as ACME account email. |
| `SetRuntimes` | Unary | Replaces the managed runtime definition set and reloads the runtime provisioner. Each runtime name becomes a file name and must be one plain segment of 1–64 ASCII characters (letters, digits, `.`, `_`, `-`, starting with a letter or digit). An invalid name, empty entry, or missing version rejects the entire request with `InvalidArgument` before any files or active definitions change. An empty runtime list intentionally removes all operator definitions, leaving the builtin and SSH override layers intact. |
| `SetBackupConfig` | Unary | Stores restic repository and S3-compatible backup configuration. |
| `InitRepo` | Unary | Initializes the configured restic repository. |
| `BackupTenant` | Unary | Runs a tenant backup through the configured restic runner. Returns a full snapshot ID, including with older restic releases; a missing or ambiguous ID lookup fails the result. Database dumps run as the tenant with each database's own login. The account comes from desired state; `username` is optional and must match it when set. A tenant stored without a valid account is refused (`INVALID_ARGUMENT`), including when `username` is omitted. |
| `RestoreTenant` | Unary | Runs a tenant restore after verifying the tenant is suspended in desired state. `snapshot_id` must be a full snapshot id (64 lowercase hex digits) tagged for the tenant (`InvalidArgument`, `NotFound`), so a prefix or another tenant's id cannot select a snapshot. The home and every database are checked, including a login as the tenant, before anything live changes; reloads run as the tenant, and the home is written by the file worker as the tenant. See [Backups and Restore](backups-restore.md#database-dumps-and-reloads). |
| `ForgetBackup` | Unary | Forgets a tenant backup snapshot according to the panel request. `snapshot_id` must be a full snapshot id (64 lowercase hex digits); restic receives it after `--`, so it can never act as an option such as a repository-wide `--keep-last`. The request names no tenant, so the snapshot's tenant tag is not checked. |
| `ListBackupSnapshots` | Unary | Lists every restic snapshot tagged for the tenant. Backs the granular-restore picker. |
| `BrowseBackupSnapshot` | Unary | Lists the immediate children of a path inside a tenant-owned snapshot. Relative paths, pattern metacharacters, and path traversal (`..`) are rejected at the boundary. |
| `RestoreBackupPaths` | Unary | Queues a granular restore in the agent's worker pool and returns a `job_id` for correlation. The snapshot must belong to the tenant and paths must be absolute, non-root snapshot paths without pattern metacharacters. `RESTORE_MODE_STAGING` lands under `/home/<user>/.restore-staging/<snapshot_id>/`; `RESTORE_MODE_OVERWRITE` writes the live tree, accepts only paths inside the tenant home, and is gated on the tenant being in `suspended` desired-state before queueing, when the worker starts, and under the tenant lifecycle lock before placement. restic restores into a root-only stage and the file worker places the result as the tenant. See [Backups and Restore](backups-restore.md) for the operator flow. |
| `StreamBackupArchive` | Server-streaming | Streams a whole tenant-owned snapshot as a tar archive (`restic dump --archive tar <snapshot> /`), forwarded in bounded chunks with nothing staged on disk or buffered in full. A single exact tenant ownership tag is required, and short/full input resolves to the full restic ID before the dump. Ownership lookup and download share the restore concurrency limit; gRPC flow control and stream cancellation provide backpressure and subprocess cleanup. Backs the panel's tenant self-service backup-download endpoint. |
| `SetApps` | Unary | Replaces the full app manifest catalog on the agent. The panel pushes every manifest as JSON; the agent validates each entry and reconciles the on-disk store (writes new slugs, removes absent ones). All-or-nothing: a single invalid manifest rejects the entire batch. |

`SyncState` is used for full reconciliation (e.g., on agent startup). `ApplyChange` is used for real-time changes (e.g., user adds a domain in the panel).

`SyncState` accepts only `active`, `suspended` or empty tenant statuses. Empty
means active, including resuming a suspended tenant. An invalid status rejects
the whole request with `InvalidArgument` before any provisioning. Tenant CREATE
and UPDATE refuse invalid statuses with `success=false`. Empty status on a new
tenant means active. For an existing tenant, an empty status in CREATE or UPDATE
keeps the stored status. Delete tenants with DELETE changes or omit them from a
full sync; deletion is never a status.

Both check database ownership before provisioning or saving desired state (see
[Provisioners](provisioners.md#database)). `ApplyChange` reports a refusal as
`success=false` with a `database ownership:` message and leaves the stored
desired state untouched; `SyncState` returns `FailedPrecondition`.

Both serialize per tenant, with each other and with the drift reconciler: a call holds the lock of every tenant it reads and provisions until its result is persisted, and it persists only those tenants. `ApplyChange` calls for different tenants run in parallel. `SyncState` waits for in-flight changes to the tenants it covers and diffs against their result; a tenant created while the sync runs is kept. A `SyncState` whose caller cancels while it waits returns `CANCELED` or `DEADLINE_EXCEEDED`. An `ApplyChange` that is still queued when the agent shuts down returns `UNAVAILABLE` and is not cached. See [Per-tenant serialization](architecture.md#per-tenant-serialization).
`ResourceLimits.outbound_mail_per_hour` and `MailSpamPolicy` are part of tenant desired state and are consumed by the mail provisioner when rspamd is enabled. Spam sender lists are tenant-recipient scoped, validated, capped at 256 entries per list, and resolve overlap in favour of the blocklist; score overrides must be finite and between `0` (mode default) and `1000`.
`Domain.waf_mode` selects the per-domain WAF: empty/`off` (none), `on`
(ModSecurity blocking), `detect` (DetectionOnly). Subdomains follow their
parent domain; enabling on a host without the nginx ModSecurity module fails
the web provisioning closed.
`Domain.mail_unverified` is true while the panel has not verified the tenant
owns the domain. The agent withholds local delivery, forwarders, sender
permissions, MTA-STS and DKIM signing. It keeps mailboxes and existing keys.
A repeated tenant CREATE refreshes this flag on included domains.
Older panels leave it false.

`Domain.site_rules` holds the domain's headers, denied paths, PHP front
controllers and asset caching, and `Domain.canonical_name` the name the
domain's other names redirect to; see
[Site rules](provisioners.md#site-rules). `Domain.redirects` also accept a
source ending in `/*`, a path target and `:splat` there.
`Domain.soa_mname` is the SOA MNAME (primary nameserver hostname) for the
domain's zone, with or without a trailing dot. Empty keeps the zone's current
MNAME; an invalid hostname fails DNS provisioning for that zone only (the
tenant's other domains are still provisioned and the pass reports the
failure). Only
agent-managed SOAs on primary zones are rewritten (see
[Provisioners](provisioners.md#dns-knot)).
`Domain.php_version` is the per-domain PHP version override (MultiPHP). Empty
inherits `Tenant.runtime.version`; the value is only meaningful when the tenant
runtime family is `php` and is ignored otherwise. Subdomains follow their
parent domain (longest suffix match on the FQDN).
`Tenant.traffic_paused` selects the pause page only while status is
`suspended`. An explicit status replaces the previous flag, including
when a billing or manual hold takes over. A partial update without a
status leaves both values unchanged. Older panels omit this flag and
older agents ignore it. The status alone controls access.

`Tenant.addresses` lists the account's dedicated IPs, at most one IPv4 and
one IPv6, plus the reverse DNS name its mail announces (`helo_name`) and the
domain that answers requests for a bare address (`default_domain`). An UPDATE
without the message keeps the stored addresses; an empty message releases
them. An address that is not a canonical global unicast IP, a second address
of one family, a name that is not a DNS name, or an address held by two
accounts refuses the change (`success=false`) or the whole `SyncState`
(`InvalidArgument`). See [Dedicated addresses](provisioners.md#dedicated-addresses).

`Tenant.static_revisions.keep` is how many earlier versions of each static site
the account keeps in its home, from 0 (off) to 5. A higher number refuses
`SyncState` and `ApplyChange` with `InvalidArgument`. A message that is absent
means the panel does not know the setting, which is not the same as 0. The agent
then keeps what it has stored, on an UPDATE and on a full sync; an account that
never had the message behaves as without the feature. Offer the setting only on
nodes that report the
[`static_revisions_v1`](control-channel.md#node-capabilities) capability.

`Tenant.database_users` carries standalone database credentials plus explicit
per-database grants. A grants-only `DatabaseUser` update may omit `password`;
the agent preserves the stored credential while reconciling the new grants.
Deleting a database also removes the grants on it from the tenant's users.

#### ApplyChange idempotency

`ChangeRequest.operation_id` (a panel-generated UUID) makes `ApplyChange` safe to retry. The agent caches the response for each `operation_id` in a bbolt-backed store for `state.idempotency_ttl` (default 24 h). Within that window:

- **Same ID and payload.** The agent returns the cached result. It retries an incomplete change while that operation is still pending for the tenant. A failed account deletion can continue while the account is being removed.
- **Same ID with another payload.** The agent returns `InvalidArgument`.
- **Concurrent retries.** Calls with the same ID run in sequence. A successful result is reused.
- **Empty `operation_id`** → no dedup. Every call executes. This preserves backwards compatibility with older callers.

The cache and the record of incomplete changes both survive a restart.

Cache entries are deleted lazily on read when expired and actively by a background sweep every `max(15 min, idempotency_ttl/4)`. The TTL bounds divergence between the agent's dedup memory and the panel's record of what it asked for.

### FileService

Confined file operations within tenant home directories.

| RPC | Type | Description |
|-----|------|-------------|
| `Browse` | Unary | List directory contents with optional offset/limit pagination and hidden-file filtering. A listing over 16 MiB fails; ask for it in pages |
| `Stat` | Unary | Return metadata for one tenant-contained file path |
| `Read` | Server streaming | Stream file contents (chunked) |
| `Write` | Client streaming | Write file contents (chunked) |
| `Mkdir` | Unary | Create a tenant-contained directory |
| `Delete` | Unary | Delete file or directory |
| `Move` | Unary | Move/rename file |
| `Copy` | Unary | Copy file or directory |
| `Chmod` | Unary | Change file permissions |
| `DiskUsage` | Unary | Calculate directory disk usage |
| `DirectoryUsage` | Unary | One-level du-style breakdown (per-child recursive totals, largest-first; max 10,000 children; symlink query paths rejected) |
| `Search` | Unary | Recursively find matching files/directories and return tenant-relative paths |
| `CreateArchive` | Unary | Create a zip or tar.gz archive inside the tenant home from selected paths |
| `ExtractArchive` | Unary | Extract a zip or tar.gz archive into a tenant-relative destination. A zip whose list of files takes more than 64 MiB is refused, which is room for about 400,000 files. Trailing padding after a complete gzip stream is ignored. A truncated stream or a wrong checksum fails. Extracted files stay and new folders get their stored modes even on failure |

All operations are confined to the tenant home (Linux): reads and chmod use `openat2` with `RESOLVE_BENEATH`, and browse, stat, write, mkdir, delete, move, search and archive operations walk the path from a descriptor of the home, following only links that stay inside it. They run in a privilege-dropped subprocess. Archive extraction rejects absolute paths, parent traversal, symlinks, and unsupported entry types. See [Security](security.md) for details.

`Read` and `Write` stream through a worker process for the whole call. When a download is cancelled, its stream fails, or its consumer stops before EOF, the agent stops the worker and waits for it before the call returns. An upload stops as soon as its worker fails, even while the client is idle, and returns the worker's error. Receive failures and panics also stop and reap the upload worker, with a bounded grace period for cleanup. Failed calls carry the worker's diagnostics, capped at 32 KiB.

`Write` replaces its target atomically. The upload goes to a temporary file beside the target, which is synced and renamed over the target only after the chunk marked `eof` arrives or the client closes its side of the stream. A cancelled or broken upload leaves the existing file untouched; the worker removes its own temporary file unless forcibly killed. Leftovers from killed workers require manual cleanup, since filenames and age cannot safely identify disposable files. A replaced file keeps its permission bits and a new file gets `0644`. As with any save by rename, other hard links to the old file keep the old content, the new file belongs to the tenant without the old file's ACLs or extended attributes, and a read-only file in a writable directory can be replaced. Symbolic links inside the home are followed, while absolute links and links leading out of the home are refused. Components are resolved in order, including `..` after a symlink; paths ending in a slash or `.` require a directory and are rejected for file writes. `Copy` writes its destination the same way, and archive extraction writes each file the same way.

### DatabaseService

Tenant-scoped database browsing and SQL execution. The agent reads database
credentials from cached desired state and refuses databases outside the
requesting tenant.

| RPC | Type | Description |
|-----|------|-------------|
| `ListAccessibleDatabases` | Unary | List tenant-owned databases visible to db-manager |
| `ListTables` | Unary | Return typed table metadata for one tenant database |
| `ListColumns` | Unary | Return typed column metadata for one table |
| `GetTableData` | Unary | Return paginated table rows with filters/sort and primary-key metadata |
| `ListSlowQueries` | Unary | Return bounded slow-query rows for a tenant database engine; MariaDB statistics are read with the agent's access, filtered to that database |
| `ExecuteSQL` | Unary | Run bounded SQL through the tenant database credentials. NULL comes back as `is_null`; MariaDB values keep the client's backslash escapes, PostgreSQL values come back as stored |
| `ExportDatabase` | Unary | Stream a native SQL dump for one tenant-owned database |
| `ImportDatabase` | Unary | Import a bounded SQL dump into one tenant-owned database |
| `ExportDatabaseStream` | Server stream | Stream a dump in bounded frames for cluster migration of dumps larger than the unary message cap |
| `ExportDatabaseCredential` | Unary | Return the tenant DB password sealed (AES-256-GCM) under a panel-minted per-migration key, for credential-preserving migration onto a Patroni cluster |
| `CreateMigratedDatabase` | Unary | Recreate a PostgreSQL role+database on the cluster leader during migration, unsealing the relayed credential in memory so the role keeps its original password |
| `ImportMigratedDatabase` | Client stream | Restore a dump into a migrated PostgreSQL database on the cluster leader, connecting as the tenant role via the relayed sealed credential (no desired-state dependency pre-flip) |

SQL subprocesses have local deadlines, stdout/stderr byte caps, and row caps so
an unbounded query cannot outlive or overwhelm the RPC handler. Dump import and
export paths are also size-bounded and pass database passwords through process
environment variables rather than command arguments.

`ExportDatabaseCredential` never returns cleartext: the agent seals the cached
password under a 32-byte key the panel mints per migration and discards after
use. The panel relays only the opaque sealed blob to the target cluster member,
which unseals it with the same key to recreate the role with the original
password, so a migrated tenant's DSN changes host only. The agent never persists
the per-migration key.

`CreateMigratedDatabase` is the target side of that flow: the cluster-leader
agent unseals the relayed credential in memory, runs the idempotent,
leader-guarded PostgreSQL provisioner sync (so DDL applies only on the primary
and replication carries it to replicas), then zeroes the plaintext. A replica
returns `created=false` so the panel retargets the current leader. The unseal
key is never written to the state store. The encrypted credential blob is
bounded to 4 KiB and rejected before decrypting when oversized. A reserved
database or role name is `InvalidArgument`; a database or role another tenant
on the node records is `FailedPrecondition`. The migrating tenant's own records,
from a resumed migration, are accepted. Creation also refuses unrecorded existing
objects and persists an ownership admission before DDL, so retries and the later
desired-state push recognize what the migration created. A nonempty `tenant_id`
is required; a replica does not record a new admission.

`ImportMigratedDatabase` restores the streamed dump after the role/database
exists on the leader. It accepts PostgreSQL only, validates the target database
and role names before unsealing (the same reserved-name and other-tenant checks
as `CreateMigratedDatabase`), requires both objects to be recorded for the supplied
`tenant_id` through desired state or prior admission, rejects repeated headers or
missing chunk payloads, bounds the accumulated dump before appending each chunk, and reports a
generic internal failure if `psql` import fails so credential material is not
reflected in RPC errors. The node logs each failure with the tenant, database,
role and a fixed reason (a statement failed, a meta-command was refused, the
login was refused or can reach server programs, a timeout or output limit),
never psql's own text, which quotes the dump. Failure categories use the client
exit status and primary error diagnostic; diagnostic phrases inside quoted SQL,
row details or notices do not turn a statement failure into a login or security
refusal. psql runs as the member's `phpanel-dbimport` account
in restricted mode, behind a guard that refuses a login able to reach server
programs or files (see [Security](security.md#database-clients)). A member
without that account, or whose psql predates restricted mode (13.22, 14.19,
15.14, 16.10, 17.6, 18), returns `FailedPrecondition` before unsealing the
credential or reading the dump.

### HealthService

| RPC | Type | Description |
|-----|------|-------------|
| `Check` | Unary | Standard gRPC health check |
| `ServerStatus` | Unary | Server resource usage, service versions, tenant counts, and the global unicast addresses on the host's interfaces |

### LogService

| RPC | Type | Description |
|-----|------|-------------|
| `TailLogs` | Server streaming | Stream the last lines of a tenant log (nginx access/error from the tenant's domlogs dir, `mail` from `~/logs`), at most 10000 lines from a tail window of 4 MiB minus 64 bytes reserved for the gRPC message envelope; a partial first line is omitted. Bytes that are not UTF-8 arrive as `?`; `ReadLog` sends the file as it is |
| `ReadLog` | Server streaming | Stream raw tenant log chunks from a confined log path |
| `DomainAccessStats` | Unary | Parse a bounded tail of `/var/log/phpanel/domlogs/<username>/<domain>-access.log` and return aggregate visitor statistics; missing logs return `log_present=false` |

Access and error logs are read from the root-owned
`/var/log/phpanel/domlogs/<username>/` directory nginx writes them to; a file
with the same name under the tenant home is never consulted. The `mail` log
type stays at `~/logs/mail.log`. Every open is confined beneath its directory
with `openat2(RESOLVE_BENEATH)`, refuses a symlinked final component, does not
block on a FIFO, and rejects anything but a regular file. Streams stop at the
file size seen at open time. A missing log streams nothing.

`DomainAccessStats` accepts a tenant ID, required normalized domain, and optional
`top_limit`. The agent rejects traversal-like domain names before resolving the
log path and opens the file through the same confinement used by log
streaming. It reads only the most recent bounded tail of the nginx combined
access log, skips malformed or oversized lines, and reports whether the source
log existed and whether the read was truncated.

### UpdateService

| RPC | Type | Description |
|-----|------|-------------|
| `TriggerUpdate` | Unary | Core provides download URL; agent fetches, verifies (GPG + SHA-256), self-tests, and replaces binary |

### AppInstallerService

Runs tenant-initiated application operations after the panel has provisioned the
required desired state. WordPress updates are intentionally separated from the
backup step: the panel must complete and catalog a tenant backup before calling
`UpdateWordPress`.

| RPC | Type | Description |
|-----|------|-------------|
| `InstallWordPress` | Unary | Installs WordPress using panel-supplied database credentials into the same resolved document root as nginx/PHP-FPM; rejects the tenant home itself, traversal, and unsafe path syntax with `INVALID_ARGUMENT`. The admin password reaches wp-cli on stdin, never on a command line; it must be at most 1,024 bytes, one line without NUL or leading or trailing whitespace. Unsupported passwords fail before installation writes. Install errors retain exit, timeout, and output-limit failures but withhold subprocess output that could expose credentials |
| `WordPressInventory` | Unary | Lists installed plugins and themes, including update availability, using wp-cli under the tenant user |
| `UpdateWordPress` | Unary | Runs `wp core update`, `wp plugin update --all`, and `wp theme update --all` for an existing install |
| `UninstallWordPress` | Unary | Removes a WordPress filesystem layout; panel-side database cleanup happens separately |
| `InstallApp` | Unary | Starts an async app install; returns a `job_id` immediately. Poll `InstallAppStatus` for the outcome |
| `InstallAppStatus` | Unary | Returns the current state (RUNNING / SUCCEEDED / FAILED) for a job started by `InstallApp`; `found=false` when the id is unknown |
| `UninstallApp` | Unary | Removes an installed app's file tree from a confined tenant document root in a generic, app-agnostic way; panel-side database cleanup happens separately |

`InstallWordPress` and `UninstallWordPress` resolve `document_root` below the
tenant home and fail when it lies outside the home or any path component is a
symbolic link. An existing `wp-config.php` that is a symbolic link or not a
regular file fails the call instead of being trusted or overwritten.
Install and uninstall calls for the same folder wait for each other. A new
install refuses to overwrite an existing `wp-admin/setup-config.php`.
`UninstallApp` applies the same document root rules, removes links inside the
document root as links, and refuses `remove_root` when the document root is the
tenant home itself. A missing document root or tenant home returns success with
`already_uninstalled=true`; other filesystem errors still fail the uninstall.

### GitService

Runs panel-initiated Git actions for per-tenant repositories. The panel remains
the source of truth for repository records; the agent only performs the requested
filesystem and Git operation on the tenant's host.

| RPC | Type | Description |
|-----|------|-------------|
| `CreateRepository` | Unary | Clones an `https://` repository, or initializes an empty repository when `clone_url` is empty |
| `ListRepositories` | Unary | Returns current branch, origin URL, and latest commit metadata for selected tenant-relative repository paths |
| `PullRepository` | Unary | Runs a fast-forward-only pull from the repository's validated origin remote |
| `DeployRepository` | Unary | Checks a repository tree out into a tenant-relative deploy path, optionally at a named branch |
| `DeleteRepository` | Unary | Removes a tenant-contained repository directory after verifying it is a Git repository |

Repository and deploy paths must be relative paths that resolve below the
tenant home and not to the home root itself; existing symlink path components are
rejected. Git commands run as the tenant Linux user with prompts disabled,
bounded stdout/stderr, hooks disabled, and an explicit protocol allowlist of
`https` and `git`. Clone URLs and pull origins are validated before reaching
Git, embedded credentials are rejected, and branch names reject option-like and
invalid ref forms.

### CacheService

Empties an account's nginx page cache. See [Page Cache](page-cache.md).

| RPC | Type | Description |
|-----|------|-------------|
| `PurgePageCache` | Unary | Deletes cached pages of `tenant_id`: all of them when `domains` and `urls` are empty, else the pages of each domain and the names below it, and each absolute `http`/`https` URL. At most 100 domains and 100 URLs; an invalid one returns `INVALID_ARGUMENT`, an unknown tenant `NOT_FOUND`. Returns how many entries were deleted. |

### SiteService

Stores, activates and removes the releases of static sites. A customer mistake,
such as a damaged archive, is returned as a `SiteError` with gRPC status OK. Any
other failure is a gRPC error. Offer static sites only on nodes that report the
[`static_sites_v1`](control-channel.md#node-capabilities) capability. For how
the sites are served, see [Static sites](provisioners.md#static-sites).

| RPC | Type | Description |
|-----|------|-------------|
| `UploadArchive` | Client streaming | Receives an archive; an empty `staging_id` starts a slot, otherwise the upload continues at `offset` |
| `GetUploadStatus` | Unary | Reports how many bytes a slot holds; `found=false` when the slot is gone |
| `Deploy` | Unary | Unpacks an uploaded archive (checked against its SHA-256) into a release and makes it live |
| `GetAccountState` | Unary | Returns the applied quota, presence, loaded domains and whether they are serving or suspended. An unknown ID returns `present=false`. |
| `GetSite` | Unary | Returns the live release, whether the vhost is loaded, and the settings in force |
| `ListSiteRouting` | Unary | Reads the release and SPA source for up to 1,000 primary sites on one account |
| `ListReleases` | Unary | Lists the releases kept for a domain |
| `Activate` | Unary | Makes an existing release live |
| `DeleteRelease` | Unary | Removes a release that is not live |
| `RemoveSite` | Unary | Removes every release of the site |
| `GetRevisions` | Unary | Reads what the earlier versions of the account's sites take |
| `ApplyRevisions` | Unary | Settles every site of the account with the stored setting; safe to repeat |

**Earlier versions.** `GetRevisions` and `ApplyRevisions` take a `tenant_id` and
return `RevisionsState`: `set` (the panel has sent the setting; without it the
rest is empty and nothing is done), `keep`,
`revisions` (earlier versions kept, over all sites, also of domains that left the
account), `bytes` (the space they
take) and `settled` (no site has work left for the setting). Only
`ApplyRevisions` answers `settled`. It is false while a site is busy, failed or
is still on the [release volume](provisioners.md#move-off-the-release-volume), and
with `keep` above 0 while a replaced version waits on a site that has no live one; call
again then. While a release volume is configured but not mounted, the call changes nothing
and `settled` is false for every account; the agent's log says so. A
site whose move off the volume failed counts as failed in that call, also when the
settling after it worked. With `keep` 0 it also removes the earlier versions of sites
without a live version and of domains the account no longer has; complete
releases stay, and so do for an hour the assets that open pages of the version
before still ask for. Both calls go past a folder they cannot read: the numbers are
then too small, `settled` is false and the agent's log names it. With `keep` 0, while a domain that left the account has a
version on the volume whose move was stopped, `settled` stays false until its
[folder is cleared](provisioners.md#move-off-the-release-volume). `GetRevisions`
only reads and waits for nobody. On a
`SiteRelease`, `stored_bytes` is the space an earlier version takes by itself
and `incomplete` marks one that lacks files, or whose list of files is damaged. The
mark is set when a site is settled, so an edit made since does not show yet.
How they are stored, and what is removed when the quota is full, is in
[Earlier versions](provisioners.md#earlier-versions).

**Time limit of `ApplyRevisions`.** `settled` comes only from a single call that gets
through all sites of the account. A call that runs into its time limit keeps what it did,
and the next one starts after the last site it got to, but calls do not add up to an
answer: with a limit that is too short none ever says `settled`. In a test on a busy
server with 8 processors an account of 1,000 sites took 15.2 seconds to remove 3,000
versions and 10.3 seconds for the call after it, with nothing left to do. Moving one site
of 50,000 files off the release volume took 134 seconds. Use a limit of 15 minutes while
an account leaves the volume, and also otherwise more than the usual limit of a call.

**Going back to one that lacks files.** `Activate` checks every file. When some were
edited or deleted since, or the version is marked `incomplete`, it changes nothing
and returns `revision_incomplete`. The `SiteError` then has `count`, the number of
files it lacks, and `paths`, the first 20 of them at most. Both can be empty: the
version then had something that could not be kept, or a mark that no longer matters.
Show this to the customer. To go on, repeat the call with `accept_incomplete`: files
that were changed stay as they are in the live version, and files that are gone are
left out.

**Incremental publishing.** Call `ListReleases` with `inventory_only` for the
tenant and primary domain. A compatible node returns `inventory_format=phd1`,
the live UUID (empty before first publish) and up to 50,000 concatenated
SHA-256 digests of the relative path, one zero byte and contents. An empty
format indicates an older node. Treat inventories as private site data.
When `inventory_complete` is true the records include the root settings
file, if present. Clients may skip an exact match after confirming the same
release is still live. Partial inventories permit individual file reuse only.

A PHD1 upload begins with ASCII `PHD1` and the 36-byte live UUID followed
by a ZIP. Literal entries have no comment. References use an empty stored
entry with a `hex_digest:decimal_length` comment. Always send settings as
literal bytes. The tenant worker pins the source to this site's live release
and verifies the contents as it builds a separate version. Omitted entries
are absent. The full tree counts toward extraction limits. A stale base or
mismatched file aborts the operation. Ordinary ZIP comments have no effect.

For an account without `static_revisions`, and for a site still on the release
volume, the worker on Linux attempts a bounded copy-on-write clone for references
and verifies the destination. Other filesystems can require a full copy.
These releases never share a writable inode. Budget for the whole
version even on a filesystem that supports clones. A failed incremental
extraction leaves previous versions in place on quota exhaustion.

With `static_revisions` a reference becomes a hard link to the live file until the
version replaced is settled, right after the switch. A file that is not a plain one of
mode 0644 with a single name is copied. Budget for the files that changed.
[Earlier versions can go](provisioners.md#earlier-versions) to make room.

**Upload.** ZIP, tar.gz and PHD1 uploads default to 512 MiB. The panel
can explicitly allow up to 1,100 MiB per upload. Set
`max_bytes` in the first message of every stream to the real size of the whole
archive. The node checks that this much would fit on its disk; it reserves
nothing. Without `max_bytes` it checks for 512 MiB and can refuse a small archive
on a nearly full disk. Keep each message below gRPC's default limit of 4 MiB. A
slot lives for two hours after its last use and does not survive an agent
restart.

The `staging_id` comes only in the response, when the stream has ended. If the
connection of a stream without a `staging_id` is cut, its slot is deleted and the
upload starts over. To be able to continue, send a short first stream with the
first part of the archive, close it and keep the `staging_id` it returns. Send
the rest in streams that carry that id. When one of those is cut, ask
`GetUploadStatus` for the size and continue at that `offset`.

**Deploy.** The order is: upload, `Deploy`, then set `static_site` on the domain
in the desired state. The release then exists before nginx serves the domain.
`release_id` is a lower-case UUID that the caller picks. `sha256` is checked
against the whole upload. `max_extracted_bytes` and `max_entries` can only lower
the node's limits of 2 GiB and 50,000 entries. Make the deploys of one site one
after the other.

A node unpacks two to four archives at a time, depending on its processors, and
one per account. Other deploys wait for their turn for up to two minutes, as far
as their deadline allows, and then answer `UNAVAILABLE`. So does one whose
archive took more than 15 minutes to unpack. Before it writes anything, the node
checks that the version fits on the disk of the homes with 1 GiB kept free. If
not, the answer is `RESOURCE_EXHAUSTED`, as for a full disk.

**Archive limits.** A path may have 1,024 bytes and 64 names, folders included.
Every folder counts as an entry, also one the archive names only as part of other
paths. The targets of all links together may take 4 MiB.

Some limits differ between the formats:

- A `.zip` whose list of files is larger than 16 MiB is refused, whatever its
  number of entries. A `.tar.gz` has no such list.
- What a `.tar.gz` holds besides the data of its files, such as headers and
  extended attributes, may take 4 KiB for each entry allowed, about 196 MiB for
  50,000, whatever the number of entries it has.
- In a `.tar.gz`, files that the deploy leaves out still count against the limit
  on the extracted size, because the stream has to be read through them. In a
  `.zip` they do not count.

**Listing published sites.** `ListSiteRouting` takes one tenant ID and 1 to 1,000 distinct lowercase domain names. The agent checks the desired domains and the account that owns each loaded nginx host. It returns only confirmed routing sources from memory. Parked names, placeholders, pending reloads and unknown or foreign domains are omitted. Match each answer by domain and release ID. A missing result leaves the source unknown. Use `GetSite` for a fresh read of a single site.

**Reading a site.** `GetSite` returns the live release and the settings in
force, with `spa_source` naming who chose client-side routing: `file`, `panel`
or `auto`. `vhost_loaded` is true once nginx was reloaded with the domain's
current vhost. `warning` says why the rules of the live release are not in
force. It can quote the customer's file.

**Removing a site.** Take the static site off the domain first and let that
change apply. While nginx may still serve the site, `RemoveSite` answers
`FAILED_PRECONDITION`. After a start of the agent it answers `UNAVAILABLE` until
nginx was reloaded once, because nginx may still run vhosts from before the
start. The first account that is applied without an error reloads nginx, also one
without static sites. The call asks for its own account to be applied, so repeat
it a little later. If the answer stays, the agent's log says why accounts cannot
be applied.

Responses without an `error` field (`GetSite`, `ListSiteRouting`, `ListReleases`, `RemoveSite`)
report a customer mistake as `FAILED_PRECONDITION` with the same message.

A `SiteError` is the customer's to solve; repeating the same call does not help.
`message` is written for the customer and `line` is the line of `pidgin.toml`, or
0. After one from `Deploy`, see [below](#after-a-siteerror-from-deploy).

| Code | Meaning |
|------|---------|
| `bad_archive` | The archive is damaged, of another format, or holds a name or link that is not allowed |
| `checksum_mismatch` | The upload does not have the announced SHA-256 |
| `missing_index` | The published folder has no `index.html` |
| `limit_exceeded` | Over one of the limits above: too many entries, too large once extracted, a path that is too deep, or too much besides the files |
| `quota_exceeded` | The account's quota is full, for disk space or for the number of files, also after older versions were removed to make room. At the limit on the number of files they are removed one by one, and the call can still end with this code when all that may go is gone. `Activate` can return it too, because switching versions needs a new link. A full disk of the node is `RESOURCE_EXHAUSTED` |
| `config_invalid` | A mistake in `pidgin.toml` |
| `rules_rejected` | nginx refused the redirects or headers of `pidgin.toml` |
| `release_missing` | The release does not exist, or it is an earlier version whose list of files is damaged |
| `release_live` | The release is live, so it cannot be deleted |
| `revision_incomplete` | The earlier version lacks files, listed in `paths` and counted in `count`. Nothing was changed; `Activate` it with `accept_incomplete` to go back anyway |
| `upload_lost` | The upload expired or went with an agent restart; upload again |
| `path_conflict` | Something else is in the way of the site's folder, or another account has a static site for the domain |

gRPC errors:

| Status | Meaning | Repeat the same call? |
|--------|---------|-----------------------|
| `INVALID_ARGUMENT` | Malformed release id or checksum, no tenant id, no data, or an `offset` past the end of what the slot holds | No |
| `NOT_FOUND` | Unknown account, domain or upload slot | No |
| `PERMISSION_DENIED` | The upload belongs to another account | No |
| `OUT_OF_RANGE` | The archive exceeds the effective upload limit | No |
| `FAILED_PRECONDITION` | The account is suspended, the domain is served from another domain's site, the site is still served, or the upload slot is in use by another call | Once the cause is gone |
| `FAILED_PRECONDITION` from `UploadArchive` for an expired slot | The slot is over | No; start a new upload |
| `ABORTED` | A later activation of the same site took its place; this release did not go live. A safeguard: the calls for one site run one after the other, so it is not expected | No |
| `RESOURCE_EXHAUSTED` from `UploadArchive` | The node has no room for the upload | Later, or with the real `max_bytes` |
| `RESOURCE_EXHAUSTED` from other calls | The node's disk is full, or the version does not fit with the reserve kept free, whatever the account's quota. The live release stays, and the upload is kept for its two hours | Later |
| `UNAVAILABLE` | Another call is at work on the site, the node is busy unpacking other archives, unpacking took too long, a removal needs more time, the site is still being [moved off the release volume](provisioners.md#move-off-the-release-volume), the account has to wait after a [switch that hung](provisioners.md#static-sites), nginx was not reloaded since the agent started, or the connection was cut | Yes; for a cut upload see **Upload** above |
| `INTERNAL` | A failure on the node; the agent's log has the reason | Yes |
| `CANCELLED`, `DEADLINE_EXCEEDED` | The caller gave up | Yes |

`Deploy` can be repeated with the same `release_id` after a gRPC error. A call
that was cut off goes on from what is already done. For two hours a finished one
returns the same answer again and changes nothing. A repeated deploy does not put
its release over a later one: it succeeds with `release.live = false`. Read that
field instead of assuming that success means live. With `static_revisions` this also
holds later and after a restart, for the last 50 versions that were replaced. Of one
that is no longer kept, the answer has only the `id`.

#### After a SiteError from Deploy

The archive is deleted with the error, and the agent keeps the error for two
hours. The same call returns it again, whatever the customer changed meanwhile.
An agent restart forgets it; the same call then normally returns `upload_lost`.
A new attempt therefore always needs a new upload and a new `release_id`.

### DNSService

Manages Knot DNS zones, records, and cluster operations. A node with the
static profile refuses these calls unless it
[runs DNS](configuration.md#dns-on-a-static-node).

| RPC | Type | Description |
|-----|------|-------------|
| `ManageZone` | Unary | Create or delete a DNS zone |
| `SyncZoneRecords` | Unary | Sync records within a zone (delta-based) |
| `ListZones` | Unary | List all managed zones |
| `ApplyDNSCluster` | Unary | Apply the panel's full DNS cluster snapshot for this node; `BLOCKED` while the agent cannot read its state key |
| `DNSClusterResult` | Unary | Read the result and further conflict pages of an applied generation |
| `ZoneHealth` | Unary | Health status of every zone; optional pages ordered by zone name |
| `PromoteZone` | Unary | Promote a secondary zone to primary |
| `DNSSECStatus` | Unary | Read DNSSEC signing state, DS records, and Knot key summary |
| `SetDNSSEC` | Unary | Enable or disable automatic DNSSEC signing for a zone |
| `RotateDNSSECKey` | Unary | Start a Knot-managed KSK or ZSK rollover |
| `ConfirmDNSSECKSKSubmitted` | Unary | Mark parent DS publication complete for KSK rollover |

`ConfigureCluster` and `ConfigureZoneRole` were removed; old callers get
`Unimplemented`, and the names are never reused. `ApplyDNSCluster` carries a
digest: SHA-256 over the deterministic protobuf encoding of the request with
every repeated field sorted and `generation` and `digest` cleared
(`internal/dnscluster/testdata/digest_vector.bin` pins the canonical bytes).

`ZoneHealth` with `page_size` 0 returns every zone in one response, or
`ResourceExhausted` when that response would exceed 3 MiB. A `page_size` of 1
to 500 returns one page ordered by zone name, also capped at 3 MiB, with
`next_cursor` set while zones remain. `inventory_generation` changes when a
zone is added, removed or changes role; a cursor from another generation
fails with `FailedPrecondition` and the caller restarts the read.

### AlertService

| RPC | Type | Description |
|-----|------|-------------|
| `GetAlerts` | Unary | Returns the current set of active alerts (ACME renewal failures, DNS zone expiry warnings). |

### MailService

| RPC | Type | Description |
|-----|------|-------------|
| `GetMailDNS` | Unary | Returns DKIM and mail endpoint metadata for panel-managed mail DNS automation. |
| `ExportMailbox` | Server streaming | Streams a gzip-compressed Maildir tar archive for one provisioned mailbox address, resolving storage from Dovecot's passwd-file home. The Maildir is reached from the tenant home without following symlinks and must be owned by the mailbox uid; see [Security](security.md#mail-storage). |
| `ImportMailbox` | Client streaming | Receives mailbox metadata plus archive chunks and imports the Maildir archive into the provisioned mailbox path from Dovecot's passwd-file home. Writes are made relative to the Maildir without following symlinks, as the mailbox owner through the file worker, within the tenant's quota-derived budget, and leave unrelated entries unchanged. Success requires a complete, valid gzip stream; extraction errors terminate the upload. See [Security](security.md#mail-storage). |
| `ManageMailQueue` | Unary | Runs one reviewed Postfix queue action (`hold`, `release`, `delete`, or `requeue`) against a single validated queue ID. |
| `LearnQueuedMessage` | Unary | Reads one queued message with `postcat -q` and feeds it to `rspamc learn_spam` or `rspamc learn_ham` over stdin. |
| `GetMailboxUsage` | Unary | Returns quota and byte-count usage for one provisioned mailbox. The Maildir and each directory scanned must belong to the mailbox uid. Folders with linked `cur` or `new` directories, including INBOX, are omitted. |
| `CleanupMailbox` | Unary | Runs a bounded mailbox cleanup operation for one provisioned mailbox. Each directory entered must belong to the mailbox uid, and messages are removed relative to the open folder directory without following symlinks; see [Security](security.md#mail-storage). |

`ExportMailbox`, `ImportMailbox`, `GetMailboxUsage` and `CleanupMailbox` hold
the lock of the tenant whose desired state lists the address while they
resolve the mailbox and open its Maildir, so that step never interleaves with
a provision, mailbox removal or deprovision of the tenant. They release it
before streaming or scanning and work on the open Maildir descriptor, which a
concurrent removal can empty but not redirect, so a slow client never holds
up the tenant. An address no tenant lists is refused with
`INVALID_ARGUMENT`, one that two tenants list with `FAILED_PRECONDITION`.
Before opening storage, the published mailbox home and IDs must match the
desired owner's tenant fragment. A failed ownership transfer therefore cannot
make these RPCs access the previous tenant's mailbox under the new tenant's lock.

### MigrationService

Receives a cPanel account backup archive on the destination node and applies
it there, so the account payload never crosses the panel. A staging slot
holds one job's archive outside every tenant home.

| RPC | Type | Description |
|-----|------|-------------|
| `StageArchive` | Unary | Opens a staging slot for a tenant and pulls the source's backup tarball into it over FTP with explicit TLS, returning the staging id, the bytes fetched and the slot's expiry. The node always dials out: a cPanel API token cannot stream the archive, but it can mint a short-lived FTP account, which the panel passes here for exactly one fetch and revokes once the call returns. The server certificate is verified unless the job opts out. The transfer is bounded by the request's `max_bytes` and by what the staging filesystem can spare, and a job asking for more than fits is refused before the slot is opened and the source dialled. A fetch that fails takes the whole slot with it, so a retry starts from an empty one instead of appending to a truncated archive. |
| `UploadArchive` | Client streaming | Operator-upload path: the panel streams an archive it is proxying from a browser or `phpanelctl`, in chunks addressed by offset. A repeated offset overwrites in place, so an interrupted upload resumes without duplicating data. An upload-source job never calls `StageArchive`, so leaving `staging_id` empty on the first chunk opens a slot for the request's `tenant_id` and the response returns its id; a slot opened by a stream that then fails is discarded, since its id never reached the caller. `tenant_id` is required on either branch and is checked against the slot's own tenant, so holding a slot id is not enough to write one account's archive into another account's slot. The finished archive is bounded by the request's `max_bytes` and by what the staging filesystem can spare; a chunk that would pass the ceiling is refused whole rather than truncated. On a resume `max_bytes` is the archive's **total** size, not the bytes still to send, and the node credits back what the slot has already staged, because those bytes stopped counting as free space the moment they were written. Without that credit a resumed upload of a large archive is refused at the very offset it has to start from, and every retry is refused identically. |
| `GetStagingStatus` | Unary | Reports whether the archive is present, its current byte count, the free space in the staging area, and the slot's expiry. `free_bytes` is already net of the reserve the node keeps back, so it is the number a transfer will actually be granted rather than raw `Bavail`: sizing a job on the larger figure is how an archive passes the validating phase and is then refused a reserve's worth of bytes later. Leaving `staging_id` empty reports the staging area itself instead, which is what a job asks before it commits to a multi-gigabyte transfer: at that point no slot exists yet, and the only question is how much room the node has. Reading a slot does not take it, so the panel can poll this while a fetch or an upload is running. |
| `ExtractMetadata` | Server streaming | Streams a filtered tar containing only cPanel's configuration entries, the account's `.htaccess` files, plus zero-length placeholder entries for each database dump, so the panel can build a migration plan without transferring the whole archive. The 64 MiB limit covers the entire uncompressed tar, including headers, omission records, padding and end blocks. An `.htaccess` file over 256 KiB, or past the first 2,000, is sent as its name only, with the PAX record `PHPANEL.omitted` set to `too-large` or `too-many`, so the panel reports it as not checked. |
| `ApplyData` | Server streaming | Resolves the tenant, then extracts document roots into the tenant home, restores database dumps with the node's own `mariadb` / `psql` client, and repacks each Maildir out of the archive for the mail provisioner, in that order. A mailbox is imported only when it is provisioned in the slot tenant's home with that tenant's uid and gid; any other address fails that resource. A root agent also requires both IDs to meet the host's tenant floor and be below 4294967295 before touching mailbox storage. The mailbox check and the Maildir open hold the tenant's lock, like the `MailService` mailbox RPCs. Under that lock, the address must still belong to the slot tenant in current desired state, and its published home and IDs must match the tenant fragment. One progress message is sent per resource as it finishes. A resource that fails is reported and the run continues, because one bad dump must not strand an otherwise migrated account; a mailbox the archive holds no Maildir for reports `skip`, since a mail-less account is normal, and a document root whose prefix matched no archive entry reports `skip` too rather than a successful extraction of zero files. Only a broken progress stream ends the run early. |
| `DiscardStaging` | Unary | Removes a slot and its archive once the panel's job is done with it, expired or not. `staging_id` and `tenant_id` are both required, and the tenant is checked against the slot's own (`PermissionDenied`), so holding a slot id is not enough to delete another account's archive. A slot another call holds is refused with `FailedPrecondition`, because that call has the archive open. A slot that is already gone answers `NotFound`, which makes a repeat safe. Removal failures return `Internal` and retain the slot for a later discard or sweep; pending removal blocks status reads, uploads and applies with `FailedPrecondition`, and concurrent cleanup is refused until the current removal finishes. The removal unlinks links rather than following them. |

Staging slots stay 0700 and outside every tenant home: a tenant must never be
able to reach another account's in-flight migration archive through their own
file manager. A slot records the tenant it was opened for, and `ApplyData`
refuses a slot whose tenant does not match the request, so a job mix-up
cannot extract one account's backup into another account's home.

Slots are not persisted across an agent restart. A sweeper runs on start-up and
hourly after that, removing any slot directory the in-memory map does not know
about plus any slot past its 48-hour expiry, so a node does not sit on a whole
account backup after the job that owned it has gone. It only ever removes a
directory whose name is a slot id this package could have minted: the sweep runs
as root on a timer, and a mistyped `tenants.migration_staging_root` must not turn
it into a recursive delete of whatever that typo names.

An RPC takes its slot exclusively for the length of the call. Two calls on one
slot work on the same archive file with no safe interleaving -- concurrent
uploads race on stat-then-`WriteAt`, and a failed upload's discard races
whatever is reading -- so a second call is refused rather than queued behind one
that can run for hours. Holding a slot also renews it and hides it from the
sweeper, so a 48-hour TTL cannot lapse in the middle of an apply, and the TTL is
measured from the last call rather than from when the slot was opened, which is
what makes an operator-paced review between two RPCs safe.

Every error these RPCs return carries a gRPC status code rather than a bare
error, because the panel's job runner has to act differently on each:

| Code | Raised by | What the runner does |
|---|---|---|
| `NotFound` | an unknown staging id | re-stage from the source; routine, because an agent restart drops every slot on purpose |
| `FailedPrecondition` | a slot that expired, a slot another call is holding, or a destination tenant this node does not have | stop this attempt and surface it; a fresh attempt re-stages, and a missing tenant will not be fixed by one |
| `PermissionDenied` | a slot/tenant mismatch | fatal |
| `ResourceExhausted` | a transfer that does not fit, or one that overran its ceiling | fatal for this placement |
| `InvalidArgument` | a malformed request | fatal |
| `Internal` | this node failing at its own I/O, or missing a collaborator it was meant to be built with | fatal; an operator problem, not the caller's |
| `Unavailable` | a broken client stream | retry the call |

A client's own cancellation is passed back as it arrived rather than recoded, so
a caller that hung up is not reported to itself as a service fault.

`FailedPrecondition` currently covers three situations with two different
recoveries, which is one more than it should. Splitting the held-slot case out
to `Aborted`, the canonical code for a concurrency conflict, would let a runner
retry that one without ambiguity; it is left as a follow-up rather than folded
into an unrelated fix.

Extraction treats the archive as attacker-controlled input: paths, link
targets, and permission bits are validated before anything is written to
disk, and `dest_rel` is confined to the tenant's home before it can name a
destination. Every extracted file is written through an `os.Root` opened on
the tenant home. Path resolution permits symlinks only when they stay inside
that home; a planted directory symlink cannot redirect extraction outside it.
Archive entry names are matched before cleaning, so traversal segments cannot
cancel the prefix and disguise an escape as an unrelated entry. A repacked
Maildir spools to an unlinked temporary file inside the staging slot, so one
mailbox's mail is never held in the agent's memory and never readable by another
process. When the caller cancels a call, the agent stops reading the archive and
frees the slot.

Both halves of the pipeline anchor archive paths the same way, at the archive
root or one component below it, so an archive with no `cpmove-USER/` wrapper is
matched identically by the metadata filter that builds the plan and by the apply
that executes it. A document root whose prefix matches nothing reports `skip`
rather than a successful extraction of zero files, because the alternative is an
account delivered with an empty document root and a panel told the migration
worked.

A failed resource reports a short fixed summary in its progress detail. A
database client quotes the statement it choked on, and an extraction error names
the archive entry it refused -- which a PAX long-name header makes effectively
unbounded attacker-chosen bytes. Both would land in an operator-facing UI, so
both go to the node's own debug log instead of over the wire; the progress
message still names the resource that failed.

`ApplyData` writes extracted document-root files through the same per-tenant
privilege-dropped worker the file manager uses: the agent re-executes itself
with `--file-op extract-cpanel-docroot` under the tenant's own uid and gid, so
files and the directories the extraction creates belong to the tenant. The
staging slot is root-owned `0700` and sits outside every tenant home, so the
dropped worker cannot open the archive itself; the agent opens it and streams
it to the worker's stdin. Each document root gets a newly opened stream,
closed by the agent when that worker finishes, including on failure. Successful
extraction consumes gzip through EOF, allowing up to 1 MiB of padding after the
tar end marker, and rejects corrupt checksums or truncated trailers. Worker
diagnostics on stderr are kept separate from the JSON result on stdout.
Cancellation stops the active worker and the run, including during its final
document root.

A root agent requires both UID and GID at or above the tenant id floor
(`UID_MIN`/`GID_MIN`) and below 4294967295, and a supported
privilege drop. Missing, root, reserved, or overflowing identities are refused
before starting a worker. A node built without a file worker reports each
document root as one it could not take. That is what keeps a migrated account
usable: extracted as
root, the site would serve but the tenant's php-fpm would own none of it, so
WordPress could not update core or plugins, could not upload media, and the
tenant could not delete anything the migration created. Charging the write to
the tenant's VFS disk quota follows from the same drop.

Each regular file is written to a private temporary file under the tenant home,
closed, and renamed over its destination. This permits retries over read-only
files and reapplies the bounded archive mode to existing files. A failed file
write leaves the previous destination intact. Completed files remain after a
later failure; retrying the import converges without rolling back the account.

`ApplyData` streams a dump straight from the archive into `mariadb` or `psql`
running as the destination tenant, with the 64 MiB client-output ceiling
deliberately removed so a real dump fits. The drop is what makes that safe: the
dump is authored end to end by whoever owned the source account, and both
clients act on meta-commands read from stdin -- `\copy`, `\i` and `\!` for
psql, `system` and `source` for the mariadb client -- so the SQL decides what
the client process does. Running as the tenant, its reach is the tenant's own
files and no more. Verified against a live MariaDB: a dump containing
`system touch /root/...` succeeds when the client runs as root and is refused
when it runs as the tenant, and the server's socket is world-accessible so the
drop costs no connectivity.

A root agent that cannot resolve the tenant's system account refuses to start
the client rather than running it privileged. Database clients receive only
`PATH`, locale/time-zone settings, and the current database password in their
environment; agent configuration secrets and other database credentials are
not inherited. No database client runs as the agent. `ImportMigratedDatabase`
restores onto a PostgreSQL cluster leader running the db-only profile, where
the migrated tenant has no system account; psql runs there as the member's
`phpanel-dbimport` account, in restricted mode.

### AgentDAVService

Streams agent-side DAV index snapshots so the panel can rebuild its
contact, address-book, calendar, recipient-history, and draft-summary
mirrors without copying canonical DAV or IMAP object bodies into the
control plane.

| RPC | Type | Description |
|-----|------|-------------|
| `Snapshot` | Server streaming | Re-validates that `tenant_id` owns `mailbox_address` in desired state, then streams metadata-only records for the requested snapshot kind. |

`since_seq` is a coarse per-mailbox/per-kind change detector. If the
stored sequence is not newer than the caller's `since_seq`, the stream is
empty. If it is newer, the agent emits the full current snapshot and stamps
each record with that current sequence. `page_size` is reserved for future
pagination and is ignored by the current streaming RPC.

`SNAPSHOT_KIND_DRAFT` is available when the Dovecot mail provisioner is
enabled. It reads `.dav/.meta/draft-blob-refs.json` through the draft IMAP
wrapper's index path and emits metadata only: `tenant_id`, `mailbox`,
`draft_id`, `revision`, optional subject/to/cc previews (without control
characters), `attachment_count`,
`attachment_hashes_json`, `updated_at`, and `seq`. The agent never streams
draft MIME bodies through this RPC; canonical draft content remains in IMAP.

### AgentWebmailImportService

Dedicated mTLS-only RPC surface used by the Phase 7-B panel-to-agent
migrator (`phpanelctl migrate-webmail-tenant`) to import legacy panel
rows into the agent's authoritative DAV and recipient-history stores.
It is not reachable over tenant Basic auth, never requires the user's
IMAP password, and is not part of `ProvisioningService.ApplyChange`
(which is reserved for desired-state resources).

| RPC | Type | Description |
|-----|------|-------------|
| `CreateAddressBook` | Unary | Creates an addressbook collection under the tenant's CardDAV store and advances the addressbook snapshot sequence for newly-created collections. Idempotent: a pre-existing slug returns `already_existed=true`. |
| `PutContact` | Unary | Writes a `.vcf` vCard resource and advances the addressbook snapshot sequence for newly-created contacts. Identical body returns `already_existed=true`; divergent body returns `FailedPrecondition` with reason `contact body mismatch`. |
| `AppendRecipientHistory` | Unary | Imports recipient-history rows preserving the legacy `hit_count` and `last_seen_at` without regressing a newer runtime-observed `last_seen_at`. Entries already at or above the runtime-observed counter are skipped. |
| `CreateCalendar` | Unary | Creates a calendar collection under the tenant's CalDAV store and advances the calendar snapshot sequence for newly-created collections. Idempotent: a pre-existing slug returns `already_existed=true`. |
| `PutEvent` | Unary | Writes a `.ics` iCalendar VEVENT resource under an existing calendar and advances the calendar snapshot sequence for newly-created events. Identical body returns `already_existed=true`; divergent body returns `FailedPrecondition` with reason `event body mismatch`. |
| `ImportUploadBlob` | Client streaming | Imports one draft attachment blob into `.draft-blobs/<sha256>`. The first message carries tenant/mailbox/hash/size metadata; later messages carry bytes. The agent verifies SHA-256 and exact byte count before committing the blob. |
| `ImportDraft` | Unary | Imports a legacy draft MIME envelope through the same Dovecot master-credential draft path as `/api/drafts/{id}`. Identical retries return `already_existed=true`; a different body for the same `draft_id` returns `FailedPrecondition`. |

Every RPC resolves tenant ownership through the same `MailboxOwner` +
`IdentityResolver` chain as `AgentDAVService.Snapshot`. After import,
the migrator pulls the matching `SNAPSHOT_KIND_CONTACT` and
`SNAPSHOT_KIND_RECIPIENT` streams, plus `SNAPSHOT_KIND_CALENDAR`,
`SNAPSHOT_KIND_EVENT`, and `SNAPSHOT_KIND_DRAFT` when those kinds were
imported, so the panel indexes converge from the
agent's authoritative state without relying on a burst of live events.
Calendar and event imports are written to the agent's CalDAV store
using the same slug, resource-name, ownership, size, and VEVENT
validation rules as the runtime DAV path. Draft import reuses the
runtime draft IMAP manager when `dav.draft.enabled=true`; if the draft
backend is unavailable, `ImportDraft` fails closed with
`FailedPrecondition`.

### EventService

| RPC | Type | Description |
|-----|------|-------------|
| `GetEvents` | Unary | Pulls events from the agent's local legacy queue. Startup trims old backlogs to the newest 1000 events; new writes retain the same limit. No agent subsystem writes to it: runtime events reach the panel through `ControlService.ReportEvents` (see [Control channel](control-channel.md)). |
| `AckEvents` | Unary | Acknowledges processed events so they are removed from the queue. |

### BootstrapService

Serves only while the agent is unregistered. Core calls it once to
register a new agent; once the signed cert is in place, including after an
agent restart, both RPCs return `FailedPrecondition`.

| RPC | Type | Description |
|-----|------|-------------|
| `Initiate` | Unary | Agent accepts a bootstrap token and returns a CSR + host metadata. |
| `Finalize` | Unary | Core delivers the signed agent cert and the CA cert. |

The agent requires the caller to present a TLS client-cert chain whose
last cert (the CA) matches the SHA-256 fingerprint pre-seeded into the
agent's `bootstrap.core_ca_fingerprint` config key, and whose leaf chains
to that CA with client-auth usage and is the panel's own (CN
`phpanel-core`). `Finalize` carries no token: it gets the same peer check,
runs only after a successful `Initiate` on the same transport connection, and
requires `signed_cert` to chain to `ca_cert` for both server and client
authentication, match the agent's in-memory and persisted key, and carry
`agent_id` as its CN. The agent certificate is published atomically after
the CA and stored agent ID, so earlier failures remain retryable after a
restart. Missing bootstrap settings return `Internal`; `FailedPrecondition`
from `Initiate` is reserved for registered agents. See
[Bootstrap](bootstrap.md) for the end-to-end flow. Reconnecting requires a
fresh `Initiate`; a failed `Finalize` remains retryable on the connection
that proved the token.

### ClusterBootstrapService

Registered only on a database cluster member (`db_cluster.role: member`).
The panel calls it over mTLS to push a member's HA-cluster bootstrap
desired state. The agent installs packages, templates configs, and starts
services in dependency order; the call is idempotent and resumable. F1
covers etcd quorum, F2/F3 cover Patroni, and F4 adds HAProxy +
keepalived write/read VIP convergence.

| RPC | Type | Description |
|-----|------|-------------|
| `BootstrapCluster` | Unary | Converge this member toward its cluster role. The request carries optional `etcd` (F1), `patroni` (F2/F3), `haproxy` (F4), and `keepalived` (F4) specs; at least one is required. F1: install version-pinned etcd, write the panel-minted mutual-TLS material plus an etcd config and a dedicated `phpanel-etcd` systemd unit, start the service, report the persisted phase + local etcd health. F2/F3: install Patroni + PostgreSQL (`postgres_version` defaults to `16`), validate the Patroni etcd TLS material, template postgres-owned `patroni.yml` + etcd client TLS, prepare the softdog watchdog when `watchdog_mode=required`, install a `phpanel-patroni` systemd unit, start Patroni, and report `patroni_running` + `patroni_role`. F4: install HAProxy + keepalived (pinned when a package version is supplied), render the write/read router and VIP configs, validate HAProxy before systemd, and report `haproxy_running` + `vip_active`. Populated etcd/PostgreSQL data directories are never re-initialised. |

See [Database HA Clusters](database-ha-clusters.md) for the bootstrap
model and per-member convergence flow.

### CSMService

Lists and lifts the node-local CSM firewall blocks for the panel. The agent
calls CSM's web API at `https://127.0.0.1:<webui_port>` with its agent-local
admin token (see [Configuration](configuration.md#csm-integration)), so the
panel never reaches CSM over the network and the token never leaves the node.
The agent trusts only the certificate CSM serves from its own files: the last
`webui.tls_cert` across the main config and `conf.d`, else `webui.crt` under
CSM's `state_path`. Certificate lookup follows symlinked fragments and
honors explicit empty or null overrides. Wildcard and IP-only operator
certificates retain normal expiry checks and the exact leaf pin. Redirects
are refused and proxy environment variables are ignored. The pin matters because CSM's port is unprivileged: while
CSM is down another local process could bind it and would otherwise receive
the token. Each RPC is bounded to 20 seconds, each CSM request to 10 seconds
and each CSM answer to 8 MiB. Requires CSM 4.3.0 or later.

Credential and configuration paths must resolve to regular files. Special
files are rejected without waiting for a writer. An expired subnet row is
reported as removed only when CSM confirms its removal.

| RPC | Type | Description |
|-----|------|-------------|
| `ListCSMBlocks` | Unary | Every active address block (`/api/v1/blocked-ips`) followed by every active subnet block (`/api/v1/firewall/subnets`, `subnet` true, expired entries dropped). `firewall_enabled` is true only when CSM's status reports the firewall both enabled and managed by a live nftables engine. |
| `CheckCSMBlock` | Unary | The blocks covering one address: an exact address match (compared as parsed addresses) and every subnet containing it. Computed from the lists above, so it reports nested subnets and behaves the same on every CSM version. |
| `UnbanCSMIP` | Unary | Calls `/api/v1/firewall/unban`, which lifts the address, one covering subnet per call, and CSM's auto-block and cPHulk state. The agent bounds calls by the initial covering subnet count, including expired rows CSM may remove first, then rereads the active lists. It returns the blocks it lifted, or `Internal` naming any block that still covers the address. |

`ip` must be one IPv4 or IPv6 address: a CIDR, zone or port is
`INVALID_ARGUMENT`, and an IPv4-mapped IPv6 address is treated as its IPv4
form. Every RPC returns `FAILED_PRECONDITION` when
`provisioners.security.csm` is not `csm`, and `UNAVAILABLE` when the token or
certificate cannot be read, the certificate does not match what CSM serves,
CSM cannot be reached, rejects the token or answers with an error. CSM's
own rate limit maps to `RESOURCE_EXHAUSTED`.

## Panel-hosted service

This service runs on the panel (control plane). The agent dials it
over mTLS for the lifetime of the process. It is the only direction in
which the agent is the caller.

### ControlService

Carries runtime truth from the agent to the panel.

| RPC | Type | Description |
|-----|------|-------------|
| `Heartbeat` | Unary | Liveness signal sent on a fixed interval; the panel uses the receive time to gate user-initiated writes. |
| `ReportEvents` | Unary | Uploads a batch of runtime events (cert renewals, renewal failures, and further sources as they are wired). Panel dedupes by `event_id`; events not acknowledged stay in the agent's local outbox for retry. |

Backup, restore, runtime provisioning, and mail operations also emit events
through this channel when the control channel is enabled:

| Event type | Metadata | Description |
|------------|----------|-------------|
| `backup_progress` | `operation`, `step`, `status`, `tenant_id`, `username`, `catalog_id`, optional `database_name`, `database_engine`, `snapshot_id`, `bytes` | Emitted for backup stage prep, database dumps, manifest writing, and restic backup. `status` is `started`, `completed`, or `failed`. |
| `restore_progress` | `operation`, `step`, `status`, `tenant_id`, `username`, `snapshot_id`, optional `database_name`, `database_engine` | Emitted for restore stage prep, restic restore, manifest validation, database reload, and home-directory apply. |
| `backup_forget_progress` | `operation`, `step`, `status`, `snapshot_id` | Emitted around `restic forget --prune`, including already-forgotten snapshots. |
| `runtime_progress` | `operation`, `step`, `status`, `tenant_id`, `username`, `runtime`, `version`, optional `error` | Emitted for runtime provision, package install, launch, health-check, suspend, and deprovision steps. |
| `mail_queue_metrics` | `queue_total`, `queue_active`, `queue_deferred`, `queue_hold`, `queue_incoming`, `queue_maildrop`, `queue_corrupt`, `sample_id` | Emitted every five minutes on mail-enabled nodes from `postqueue -j` so the panel can surface aggregate queue depth and deferred backlog. |
| `mail_queue_message` | `queue_id`, `queue_name`, `sender`, `recipients`, optional `arrival_time`, `message_size_bytes`, `sample_id` | Capped per-message queue samples emitted with `mail_queue_metrics` so admins can inspect queued sender/recipient detail in the fleet event feed without opening SSH. `recipients` lists the first 20 addresses, then the number of the others as `+N more`. |
| `rspamd_metrics` | `scanned`, `learned`, `action_*`, `sample_id` | Emitted every five minutes on mail-enabled nodes from `rspamc stat --json`; rspamd action names are normalised into metadata keys such as `action_reject` and `action_add_header`. |
| `service_up` / `service_down` | `service`, `unit`, `state`, `previous_state`, `runbook_key`, `runbook_path` | Emitted at agent startup and on systemd state transitions for provisioner-managed services, giving the panel durable service-health history and alert runbook context. |

See [Control Channel](control-channel.md) for connection lifecycle,
event semantics, and failure handling.

## Authentication

All communication uses mutual TLS (mTLS):

- The agent authenticates core using the CA certificate received during bootstrap.
- Core authenticates the agent using the signed client certificate.
- The agent's CN (Common Name) contains its agent ID, used for authorization.
- Every agent-hosted RPC outside `BootstrapService` accepts only the panel's
  own client certificate: CN `phpanel-core` with the client-auth extended key
  usage. Agent certificates are signed by the same CA, so a verified chain
  alone is not enough; any other caller gets `PermissionDenied`. The panel's
  core services, `phpanelctl`, and the webmail index pipeline all present
  that one panel leaf.

During bootstrap (before mTLS is established), the bootstrap token and the
pinned CA fingerprint authenticate the panel; the service verifies the
panel leaf against the pinned CA itself because the bootstrap listener
does not.
