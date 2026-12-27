# Backups and Restore Recovery

The panel owns the backup catalog and calls the agent for restic work.
The agent owns local execution: database dumps, restic backup/restore,
database reload, and forget/prune. When the control channel is enabled,
the runner emits `backup_progress`, `restore_progress`, and
`backup_forget_progress` events for each major step.

Successful backups return full snapshot IDs. Whole-tenant
restore and forget require these IDs, and restore checks tenant ownership.
Older restic releases report a short ID after backup. The agent resolves it
against the tenant's snapshots before reporting success. A missing or ambiguous
match fails the backup result instead of returning an unusable ID.

On restic 0.16 or newer, every restic command the agent runs passes
`--retry-lock 5m`. A backup, restore, browse or forget that starts while
another restic process holds the repository lock, such as a retention prune,
waits up to five minutes for it instead of failing at once. A lock held longer
still fails the command; the next scheduled run retries it. The agent checks
`restic version` before its first restic command and caches successful probes;
a failed or interrupted probe is retried on the next command. Older releases,
such as those in Ubuntu 22.04 and Debian 12, run without the flag and fail at
once on a locked repository.

## Database dumps and reloads

A tenant controls every name, comment and row in its own databases, and
the database clients act on commands read from a dump: `system` and
`source` for mariadb, `\!` and `\i` for psql. A crafted object name in a
dump is a known way to smuggle one in. So every client that writes or
replays a tenant's dump runs as the tenant's own system account, with the
database's own login cached in desired state and an environment holding
only `PATH`, locale settings and that one password. None runs as root or
as the PostgreSQL superuser.

- MariaDB: `mariadb-dump` writes the dump; the reload replays it through
  `mariadb --binary-mode`, which refuses every client command except
  `DELIMITER`, so a dump that carries one fails the reload instead of
  running it.
- PostgreSQL: `pg_dump` writes a custom-format archive and the reload
  hands it to `pg_restore`, which sends each entry to the server itself.
  A restored dump that is not a custom-format archive is refused; the
  agent never replays one through psql.
- The agent creates each dump file in the root-only stage and hands the
  client its descriptor, and opens each restored dump for the client the
  same way. The client never names a path in the stage.
- Only dropping and recreating the database runs privileged, with SQL
  the agent builds from validated names. A PostgreSQL database is
  recreated owned by the tenant's role, so the reload can fill it, and
  without the default rights of `PUBLIC`, so other roles cannot connect.

Before dropping anything, a restore checks every database: its names,
its cached login, the tenant's system account, the dump's format, and a
test connection as the tenant. For PostgreSQL it also prepares the filtered
restore list and reads all selected archive data through `pg_restore`,
discarding the generated SQL without executing it. Unreadable, unsupported,
or truncated archives therefore fail before a live database is dropped.
Restore lists stay root-owned and readable only by the tenant's group, so
other tenants cannot inspect their object names and the tenant cannot alter
which entries are restored.
This does not prove that the SQL will succeed against the server; permissions
and extension requirements can still cause a reload to fail.
If any check fails, the restore stops at
`db_reload` with every database untouched. A database without a cached
password, or a tenant whose system account the node cannot resolve,
cannot be backed up or restored. The account always comes from the
tenant's desired state. Both `BackupTenant` and `RestoreTenant` accept an
omitted `username`; when set, it must match the stored account. A tenant
stored without a valid account name is refused even when `username` is omitted.

Database client failures report the operation, database, and process error.
Raw client diagnostics are excluded from errors and progress events because
they can quote passwords or private rows from the failing SQL.

A PostgreSQL reload restores objects owned by the tenant's role, with
the grants and default privileges that role set, including the ones the
agent grants the tenant's extra database users. Default privileges that
belong to another role cannot be replayed by the tenant and are skipped;
earlier agent versions set such entries as the superuser, where they never
reached a table. A backup
reads the database as its own role, so a table that role cannot read
fails the dump; an extension only a superuser can create fails the
reload.

## Home directory

The home must be a real directory at `/home/<username>` for the tenant's
account. The agent rejects a different account, a nested directory or a
path containing `..` before it stages any database dumps.

On Linux the root agent runs `restic backup` in a private mount namespace.
It binds the home read-only and blocks symlink traversal. Symlinks are
still backed up as links. If a directory changes into a link during the
backup, restic cannot follow it to read files elsewhere.

An invalid home, an unavailable or unverified view, or a partial backup
(restic exit code 3) fails the `restic_backup` step. A root agent never
retries with direct access to the home. The next scheduled backup retries.

A restore replaces everything in `/home/<user>` with the snapshot's copy.
The tenant owns every entry in its home and can swap any of them for a
symlink at any time, so the agent never writes there as root: it reads the
copy from its own root-only restore tree and streams it to the file worker,
which runs as the tenant and writes through a handle on the home that keeps
every write inside it.

- Restored files and directories belong to the tenant and keep their
  permission bits, modification times (including subsecond precision and
  symlink timestamps), symlinks and hard links.
- Setuid and setgid bits and special files (FIFOs, sockets, devices) are
  not restored.
- The home directory itself keeps its current owner and mode, which the
  provisioner manages.
- The home path, the snapshot's copy of it and the tenant's system account
  are checked together with the databases, before anything live changes.
  The tenant worker also checks that the live home exists and is readable,
  writable and searchable; repair its provisioning if this check fails.
- Read-only directories inside the live home are made accessible by the
  tenant worker before removal, so restores can be retried even when the
  snapshot restores directories with mode `000`. Symlinks are only unlinked;
  their targets are never visited during cleanup.

## Static sites

On nodes using [managed release storage](provisioners.md#managed-release-storage),
the home snapshot contains the editable live tree. The separate rollback
volume needs its own backup for historical recovery. Quiesce publishes,
take both snapshots together and restore them at the same paths with the
correct tenant ownership. An older snapshot of just the home may refer to
a rollback version the node has already retired. Do not rely on that
reference for disaster recovery. After a restore, check the live ID and
available history before publishing. A direct restore into the live tree
is captured on the next switch.

If the managed previous link and a restored home release share an ID,
recovery stops before pruning. Preserve both copies and reconcile them
against the paired snapshots before retrying. While the current link
points to managed storage, home-only quota checks cannot verify live
usage. Complete recovery before publishing again.

Once an account is [off that volume](provisioners.md#move-off-the-release-volume),
its home holds everything, also the
[earlier versions](provisioners.md#earlier-versions) of its sites. A home backup from
before the move can still have a `previous` link that leads to `managed/`. If you restore
it after the release settings are gone from the configuration, the agent counts that version
as gone. The link does no harm, and the next publish replaces it if a version is live.
Before you configure a release volume on this node again, remove that link, or publish
the site if it has a live version. The version comes back only from a backup of the
volume. If `current` leads to `managed/`, the backup lacks the live version, and calls
for the site answer `path_conflict` or `FAILED_PRECONDITION`. First make sure that this
is why: a node whose release settings were removed too early answers the same, and there
the live version is still on the volume. After a restore, remove that link and publish
again. Use a new release ID for that, as a repeat of the refused deploy gets the same
answer again. This is about accounts that have the setting for earlier versions, also
with 0. For the others, calls for a site with either link answer `INTERNAL`: have the
panel send the setting first.

With the default backend, the releases of a static site, their settings and the links `current` and
`previous` are part of the home (see
[Static sites](provisioners.md#static-sites)). The links are relative, and a
restore keeps them and the times that order the releases. The rules in
`/etc/phpanel/static` are not in the backup: the agent renders them again when the
account is resumed.

- After a whole-tenant restore the site serves the release that was live at the
  time of the backup, whichever one the panel names. Ask `ListReleases` what is
  there. A backup from before the first deploy brings back no release: the site
  answers `404` until the next deploy.
- A granular overwrite restore of one release adds it at its old age. If it is
  not among the releases a site keeps, the next hourly cleanup removes it again.
  Activate it as soon as the account is resumed.
- The document root of a static site is a link. Do not name it as the destination
  of `ApplyData`: the files would go into the live release, or into a plain folder
  that the next deploy refuses. Import into another folder and deploy from there.

## Restore preconditions

- Restore only a suspended tenant. The panel checks account status, and
  the agent refuses `RestoreTenant` unless desired state says the tenant
  is `suspended`.
- Confirm the catalog row is a successful snapshot and has a restic
  snapshot id.
- Keep the tenant suspended until the agent returns success and the
  expected web/database smoke checks pass.

## Failure recovery

1. Keep the account suspended. Do not resume a tenant after a partial
   restore until `/home/<user>` and every listed database have been
   checked.
2. Open the node event feed for the backup catalog id or restic
   snapshot id. Use the latest `restore_progress` event to identify
   the failed step: `stage`, `restic_restore`, `manifest_read`,
   `db_reload`, or `home_apply`.
3. If `stage` failed, verify free space and permissions for
   `/var/lib/phpanel/backup-stage`, then retry restore.
4. If `restic_restore` failed, verify the node backup config, object
   storage reachability, repository passphrase, and snapshot id. Retry
   after `restic snapshots` can see the target snapshot from the node.
   The step also fails, before restic writes anything, when the
   snapshot's restore size (`restic stats --mode restore-size`, which
   counts a sparse file at its full logical size) would leave less than
   1 GiB free on the filesystem holding `/var/lib/phpanel/backup-stage`;
   free space there, or move the stage to a larger filesystem. Restores
   run with `--sparse` (restic 0.13 or newer; every supported release
   ships 0.16 or newer).
5. If `manifest_read` failed, the agent refused to reload databases
   because the restored dump set was missing or did not match the
   snapshot manifest. Check the snapshot and retry before changing live
   databases.
6. If `db_reload` failed, read the message. A failed check (login,
   format, missing credential or account) comes before any database is
   dropped: resync the tenant's database credentials from the panel or
   fix the account, then retry. Otherwise fix the local database service
   first. Rerun restore after the fix so restic rehydrates and
   revalidates the dump before reload.
7. If `home_apply` failed before any `db_reload` event (a failed check),
   nothing live changed. Otherwise the databases are restored and the home
   may be partly written: fix the cause, usually a full disk or quota, and
   rerun the restore.
8. After a successful retry, verify the site files, database content,
   and runtime health, then resume the tenant from the panel.

## Manual inspection

Use the same restic environment that the agent receives from
`SetBackupConfig`; do not put the repository passphrase on the command
line. For example:

```bash
export RESTIC_REPOSITORY='s3:...'
export RESTIC_PASSWORD='...'
export AWS_ACCESS_KEY_ID='...'
export AWS_SECRET_ACCESS_KEY='...'
restic snapshots --tag tenant=<tenant-id>
restic ls <snapshot-id> /home/<username>
```

The stage directory is `/var/lib/phpanel/backup-stage/<username>`.
It is temporary working state, not a catalog. The runner removes it on
normal exit; stale directories after a crash can be removed once no
backup or restore process is running for that tenant.

## Granular restore (browse and pick paths)

The panel uses four additional `ProvisioningService` RPCs to drive an
operator-facing "browse and restore" UI without rolling back the entire
tenant tree:

All four RPCs reject empty tenant IDs, control characters, and tenant IDs
longer than 128 bytes before invoking restic.

- `ListBackupSnapshots(tenant_id)` returns every restic snapshot tagged
  for the tenant.
- `BrowseBackupSnapshot(tenant_id, snapshot_id, path)` lists the
  immediate children of `path` inside the snapshot. Empty path lists the
  snapshot root. The agent verifies `snapshot_id` belongs to `tenant_id`
  before invoking restic, and rejects relative paths, oversized paths,
  pattern metacharacters, or paths containing `..` segments at the boundary.
- `RestoreBackupPaths(tenant_id, snapshot_id, paths, restore_kind, mode)`
  queues a granular restore in the agent's worker pool (default
  concurrency 2) and returns a `job_id` for correlation. The
  snapshot must belong to the tenant, and every restore path must be an
  absolute, non-root snapshot path without pattern metacharacters.

Two modes:

- `RESTORE_MODE_STAGING` — the restored paths land under
  `/home/<username>/.restore-staging/<snapshot_id>/`, at their snapshot
  paths (`.../home/<username>/public_html/...`). The live tree
  is untouched; the operator can diff the staging tree before promoting
  individual files. Safe to run against an active tenant.
- `RESTORE_MODE_OVERWRITE` — the restored paths replace the ones at the
  same names in the live tenant home; everything else stays. Every path
  must be inside the tenant home (`INVALID_ARGUMENT` otherwise).
  The agent refuses unless the tenant is in `suspended` desired-state,
  same gate `RestoreTenant` enforces. The precondition runs before any
  restic invocation and is checked again when a queued worker starts; an
  attempt against an active tenant returns `FailedPrecondition`
  immediately, and a tenant resumed while waiting in the queue causes the
  job to fail before restic runs. Suspension is checked once more after
  restic finishes, before the worker writes the live home.

In both modes restic runs as root but only restores into a fresh root-only
directory under `/var/lib/phpanel/backup-stage`. Before restic writes anything,
the agent sums the sizes of the selected files from `restic ls --json` and
refuses the job unless they fit on that filesystem with 1 GiB to spare, and
restic restores with `--sparse`, so a sparse file keeps its holes. A sparse
file counts at its full logical size in that check. The listing is read as a
bounded stream. Whole-tenant and granular restores share space admission;
only one materializes a snapshot at a time, and queued jobs can be canceled.
Each admitted job measures free space again before writing.
The file worker, running as
the tenant, then places the result in the home, the same way a whole-tenant
restore writes it (see [Home directory](#home-directory)). The restored
entries belong to the tenant. A job whose paths are not in the snapshot
fails instead of reporting an empty success, and a tenant whose system
account the node cannot resolve gets `FailedPrecondition` before any job is
queued. Selecting an existing empty home directory is valid; overwrite mode
merges its contents and therefore leaves existing live entries untouched.

Before placement, both modes recheck the tenant's desired-state account and
system UID/GID. A deleted tenant or changed account fails the job without
writing the home. Placement holds the tenant lifecycle lock, so resume,
deletion, provisioning and other restore writes wait for it to finish;
different tenants remain independent.

Retries can merge into read-only directories or replace them with files or
links. The tenant worker makes affected directories accessible while writing,
then applies the snapshot's directory modes. Entries outside the selected
paths remain in place. A failed job can leave partial content and permissions;
fix the reported cause and retry before resuming an overwritten tenant.

Job state lives in memory; agent restarts drop in-flight jobs. Granular
restore is an interactive operator action — the operator simply re-runs
the picker after a restart. The whole-tenant `RestoreTenant` path is
unaffected and remains the right tool for full-tenant rollback.

## Snapshot download

- `StreamBackupArchive(tenant_id, snapshot_id)` streams a whole
  tenant-owned snapshot to the caller as a tar archive. The agent runs
  `restic dump --archive tar <snapshot_id> /` and forwards its stdout in
  bounded chunks, so a multi-GB snapshot is never buffered in full or
  staged on agent disk. As with browse and restore, the agent requires
  exactly one matching tenant ownership tag and resolves either a short or
  full `snapshot_id` to the tenant-owned full restic ID before any bytes
  flow. This prevents a repository-wide short-ID collision from selecting
  another tenant's snapshot. The ownership lookup and archive dump share
  the two-slot granular-restore worker pool. gRPC flow control backpressures
  restic stdout, and cancellation or client disconnect terminates the
  subprocess through the stream context; there is intentionally no separate
  archive-size or agent-side timeout. The tenant receives a single `.tar`
  they can extract locally, with no staging restore required.

## Agent state database snapshot and restore

The tenant backup paths above cover tenant data. They do not cover the
agent's own control-plane state at `/var/lib/phpanel/agent.state`, the
bbolt database holding the agent id, fleet config, ACME accounts,
idempotency cache, and event outbox. That file is part of node-level
disaster recovery and is handled separately.

### Snapshots

bbolt grants a single process the exclusive file lock, so only the
running agent can produce a consistent copy of its own state. Copying the
live `agent.state` with a generic file backup can capture a half-written
page. To avoid that, the agent periodically writes a consistent snapshot
to `/var/lib/phpanel/agent.state.snapshot` using a bbolt read
transaction.

Configure the cadence with `state.snapshot_interval` (default `6h`; set
`0` to disable). Point node-level backup tooling at the `.snapshot` file,
not the live `.state` file. The snapshot is always internally consistent
and safe to ship offsite. On shutdown, including startup failures, the agent
cancels and joins its background loops and drains gRPC and DAV requests before
writing the final snapshot and closing the state store. This includes state
writes made while those workers finish. If the snapshot write fails, the agent
logs the failure and leaves the previous snapshot in place. Disabling snapshots
also disables the shutdown snapshot.

A snapshot that is killed before it finishes leaves an incomplete copy named
after the database, such as `.agent.state.snapshot-<number>.tmp`, while the
live database stays intact. The agent and the operator tool remove such a
regular file when they next open that database, after taking its exclusive
lock; only that database's own snapshot copies are removed.

A restore that is killed can leave a `.agent-state-restore-*.tmp` or
`.agent-state-preserve-*.tmp` file beside the state database, and creating the
state key can leave a `.state.key.tmp-*` copy of the key beside
`state.key_path`. Older agents also named snapshot copies
`.agent-state-snapshot-*.tmp`. These can hold the only copy of state or key
data, so they are kept, and each one is logged with its path as needing
operator review. Normal completion and handled errors remove the writer's own
temporary file. To clean up a reported file, stop all agents and operator tools
using the directory, verify it is an abandoned temporary copy rather than a
configured key, database, or recovery copy, then remove only confirmed
leftovers.

### Restore

Restoring is an offline operation. The agent must be stopped first: the
restore refuses to run while the agent holds the state lock.

```bash
systemctl stop phpanel-agent
phpanel-agent-tool restore-state --from /path/to/agent.state.snapshot
systemctl start phpanel-agent
```

The tool validates that the snapshot is a real, non-empty bbolt database
before touching anything, preserves the current state at
`/var/lib/phpanel/agent.state.replaced` so a mistaken restore is
recoverable, and installs the restored copy atomically. Pass `--yes` to
skip the confirmation prompt in automated runbooks. Each run appends a
line to the agent-tool audit log.

The agent treats the panel as the source of truth and re-syncs desired
state on reconnect, so restoring a slightly stale state snapshot is safe:
the panel reconciles any drift on the next heartbeat.

Databases and database users are the exception. One created after the
snapshot may exist on the server without either desired state or its database
admission record in the restored bbolt file, and the agent
refuses to adopt a database object nobody recorded (see
[Provisioners](provisioners.md#database)), so a later push for it fails with a
`database ownership:` message. Restore the newest snapshot available.
### State key

Secrets in the state database (ACME accounts, backup settings, the webmail
master credential, shared-database and Redis ACL passwords) are encrypted
with a data key. The data key is stored wrapped by a key derived from the
state key file at `state.key_path` (default `/etc/phpanel/state.key`). The
agent creates that file on first start, mode `0600`, and never rotates or
rewrites it. Certificate renewal and re-registration replace
`certs_dir/agent-key.pem` and leave the state key alone.

Back up snapshots together with the state key they use:

- Back up the state key file along with the snapshot, but keep the two
  apart, for example the key in a secrets store. A leaked snapshot without
  the key does not expose the sealed secrets; a backup holding both does.
- Restoring on the same host needs no extra step: the key file is still in
  place.
- Restoring on a replacement host: copy the state key to `state.key_path`
  (mode `0600`, owned by root) before starting the agent. The key does not
  depend on `/etc/machine-id` or on the agent's TLS key, so the snapshot
  opens on the new host.

After migration, when the key file is missing or does not match the state
database, the agent does not create a new one. It logs
`state encryptor unavailable` with the reason, sends a `state_key_unavailable`
event to the panel, and keeps running with ACME issuance, backups and restores,
shared databases for app installs, Redis for new app installs, and the webmail
draft path disabled.
Restoring the matching key file and restarting the agent brings them back.

### Migration from agents without a state key

Older agents wrapped the data key with a key derived from `agent-key.pem`
and `/etc/machine-id`, so the first certificate renewal made the sealed
secrets unreadable after the next restart. On its first start this agent
unwraps the data key with the current `agent-key.pem`, creates the state
key, and adds a wrapping under it in one state database transaction. The
key file and all directories leading to it are synced before that transaction
commits. A retry also syncs an existing key left by an interrupted publication,
so a crash at any step leaves a state the next start completes. The old
wrapping stays in place, so a rollback to an older agent still reads the same
data key while its original identity key and machine ID remain available. After identity renewal,
the legacy wrapping cannot be used for rollback.

A snapshot taken before the migration carries only the old wrapping.
Restoring it migrates again, which works only while `agent-key.pem` has not
been renewed since the snapshot was taken.

If renewal or re-registration had already replaced `agent-key.pem` before
the upgrade, the data key cannot be unwrapped. The agent reports `stored
data key is wrapped by a replaced agent key` through the same log line and
event. The secrets sealed under that key cannot be recovered from the files
on the host. The agent leaves the stored data key untouched and creates no
state key for it, so keep the state database and any file backup of the earlier `agent-key.pem`: they
are the only material that can still recover those values.

Any failed legacy migration, including a transient filesystem error, pauses
startup before identity setup or certificate renewal can replace the agent
key. The process stays alive and retries every 30 seconds, so the systemd
failure handler does not roll back to a binary that could overwrite recovery
material. Preserve the original identity files and machine ID until migration
has completed. Fix the reported problem in place to resume startup; the
queued event is delivered once the control channel starts. Stopping the
waiting agent exits successfully without triggering automatic rollback.

### Resetting a lost data key

A node whose data key was lost with a replaced agent key keeps waiting at
startup. When no file backup of the earlier `agent-key.pem` exists, reset it
offline:

```bash
systemctl stop phpanel-agent
phpanel-agent-tool reset-state-key --discard-secrets
systemctl start phpanel-agent
```

The command runs only when the stored data key has just its legacy wrapping
and the current `agent-key.pem` and machine ID no longer unwrap it. Every other
state key problem is refused, because restoring the right file recovers it. It
prepares the replacement state key and copies the state database to
`/var/lib/phpanel/agent.state.pre-key-reset`. Both must be durable before any
secrets are discarded. Malformed legacy records and unusable replacement key
files are refused. In one transaction it then deletes the records sealed under
the lost key and replaces the legacy wrapping with a new data key wrapped by
the prepared state key. Tenants, desired state and all other unsealed records
stay. The copy keeps the old secrets in case the earlier
`agent-key.pem` turns up: restoring it with `restore-state` while that key is
in place migrates them. Snapshots taken before the reset also carry the lost
key. Each run appends a line to the agent-tool audit log.

If reset fails after saving the recovery copy, that copy is retained even if
the database commit outcome is uncertain. Preserve it before retrying; the tool
refuses to overwrite an existing recovery copy. A prepared state key may also
remain after a failed attempt and is reused on retry.

The command prints what has to be configured again:

- Backup settings: save the node's backup settings in the panel again, so it
  pushes the S3 credentials and repository passphrase.
- ACME account: the agent registers a new account on its next issuance.
- Webmail master credential: the agent creates a new one when it starts.
- Shared app database passwords, listed by tenant: the next shared-database
  app install for a tenant sets a new password on its database user, so that
  tenant's existing shared-database apps need the new password. The agent keeps
  its ownership record of those databases.
- Redis ACL passwords, listed by tenant: the next app install with Redis sets
  a new password on the tenant's Redis login and clears the tenant's cached
  data. The tenant's existing apps then lose their Redis connection and may
  show errors until you copy the Redis password from the new app's
  configuration into theirs.
- DNS cluster state: the panel's last cluster snapshot for this node, which
  carries the transfer TSIG secrets. The node keeps serving its zones and
  keeps its enrollment, accepted generation and record of the Knot objects it
  manages, and reports `BLOCKED` until the panel sends the same generation
  with the same content again, or a newer generation. Until then DNS-01
  issuance through the node's own Knot stays refused. On a node that never
  received a cluster snapshot the report says there is nothing to do.
