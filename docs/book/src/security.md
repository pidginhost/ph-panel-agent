# Security

## Mutual TLS (mTLS)

All communication between PH Panel Core and the agent is authenticated with mutual TLS:

- **Agent → Core**: The agent verifies core's certificate against the CA received during bootstrap.
- **Core → Agent**: Core verifies the agent's certificate, which was signed by core's CA during registration.
- **Agent identity**: The agent's CN (Common Name) is the node UUID; the panel extracts this from the client cert on every request for authorization.
- **Panel identity**: A chain signed by the panel CA is not enough to call
  the agent. Every agent certificate is signed by that same CA and carries
  the client-auth usage for the control channel, so chain verification
  alone would let any enrolled node drive every other node.
  Every registered-mode RPC outside `BootstrapService` requires the leaf to
  be the panel's own certificate: CN `phpanel-core` and an explicit
  client-auth extended key usage. Other callers get `PermissionDenied` and
  the agent logs the method, peer address, and presented CN.

Certificates are stored in `certs_dir` (default: `/etc/phpanel/certs`). The agent's private key never leaves the server.

### Bootstrap

Before the first `Finalize`, the agent has no CA-signed cert. It listens
on TLS with a self-signed bootstrap cert and accepts exactly one RPC pair
(`Initiate`, `Finalize`) authenticated by a single-use token and a
pre-seeded CA fingerprint pin. The bootstrap listener verifies no client
chain itself, so the service does: on both RPCs the peer's leaf must chain
to the pinned CA with client-auth usage and carry the panel identity.
`Finalize` carries no token, so it runs only after a token-checked
`Initiate` on the same transport connection, and it verifies the issued
certificate against the pinned CA for both server and client authentication.
It checks the agent's in-memory and persisted key before writing registration
files. Sharing the panel certificate does not share token authorization
across connections; reconnecting requires a fresh `Initiate`.
The agent certificate is published atomically after the CA and agent ID,
so a failed earlier write cannot mark a partial bootstrap as registered.
Once the agent is registered, including after a restart, both RPCs return
`FailedPrecondition`. See [Bootstrap](bootstrap.md) for the full flow.

## Tenant accounts

Tenant usernames are chosen by panel admins and resellers, and the agent runs
as root, so a username is never trusted to name a safe account.

- **Reserved names.** A tenant may not be named after an account or group
  that ships with the supported distributions or with the services the agent
  installs (`root`, `www-data`, `nginx`, `mysql`, `postfix`, `vmail`,
  `shadow`, `sudo`, `staff`, and so on), nor use the `systemd-` or `_`
  prefixes distributions allocate system accounts from. The list lives in
  one place, `platform.ValidateUsername`. Teardown of agent-owned files
  (cron file, vhosts, runtime state) still accepts such a name so state left
  from before the check can be removed.
- **Id floor.** Every tenant uid and gid must be at least `UID_MIN` /
  `GID_MIN` from `/etc/login.defs` (1000 when the file or key is absent, the
  shadow-utils default) and below 4294967295. A malformed value fails closed.
  The floor is enforced wherever a tenant account is resolved or used: the
  system provisioner after `useradd` and on every existing account, the cron
  provisioner before writing a job line, the runtime before rendering the
  nsjail uid/gid maps, `phpanel-cgexec` before it drops privileges, the file
  worker, tenant database and migration clients (`tenantcmd`), app
  installs, and nginx before it grants group access or writes logrotate
  policy. Nginx checks both IDs even on a host without the system stage.
  Cron supplementary groups must also clear `GID_MIN`; the named
  group receiving nginx access is checked independently of the primary GID.
  File-service identity resolution rejects reserved names before any lookup,
  including system accounts such as `nobody` whose IDs exceed the floor.
- **Primary group.** When a group with the tenant's name already exists, the
  new account adopts it only if its gid clears the floor; a same-named system
  group (`shadow`, `disk`, `staff`) is refused before `useradd` runs.
- **Managed accounts only.** An existing account is provisioned, suspended,
  resumed, or deleted only after the agent proves it created it for this
  tenant (the persisted tenant identity with a matching home, or the managed
  account marker). A tenant named after an operator login cannot lock,
  unlock, or `userdel -r` that login. A failed account lookup aborts deletion;
  supplied IDs never substitute for ownership proof. Provisioning likewise
  confirms absence before creating quota storage or invoking `useradd`. When the account is
  confirmed absent, cleanup may use its persisted identity but never calls
  `userdel` or removes UID-based firewall rules (the UID may be reused).
- **Chain gate.** When the system stage fails for a tenant during provision
  or resume, the stages that act as its account (cron, runtime, web, ssl,
  mail) are skipped for that tenant and reported as failed; dns and db still
  converge, and other tenants are unaffected. Reserved names are rejected by
  this gate even when the system stage is disabled. An identity lookup or
  floor failure in the web stage also skips SSL and mail; unrelated web
  configuration failures do not block them. Suspension still withdraws
  service, but nginx grants group access and repairs logrotate only after the
  system stage supplies verified IDs; otherwise it removes the old logrotate
  policy and serves the suspension page. Before mail deletion can touch a
  tenant home, the system provisioner verifies ownership. An absent account
  without persisted proof is safe only when the home is also absent.

## Tenant isolation (nsjail)

Each tenant's runtime process runs inside an [nsjail](https://nsjail.dev/) sandbox with multiple isolation layers:

### Namespaces

| Namespace | Effect |
|-----------|--------|
| PID | Tenant processes cannot see other tenants' processes |
| Mount | Tenant sees only its own home directory and required system paths |
| UTS | Isolated hostname |
| IPC | No shared memory or message queues between tenants |

The network namespace is shared with the host so that the tenant firewall
rules (matched on the tenant uid) apply. A jailed process can therefore still
read `/proc/net/tcp`, `/proc/net/unix` and similar host-wide socket tables,
including other tenants' socket paths. This is a known limit.

Tenant processes the agent starts outside a jail (file workers, wp-cli, git,
app setup scripts, database clients) see only their own processes in `/proc`:
the agent unit sets `ProtectProc=invisible`. The root agent still sees every
process. Tenant cron jobs run under the cron service and see the host `/proc`.

### Jail /etc

A jail never sees the host `/etc`. Its `/etc` is a read-only tmpfs holding:

- generated `passwd` and `group` files that list only the tenant's own account
  and the overflow `nobody` and `nogroup` ids;
- a generated `nsswitch.conf` that resolves accounts from those files and
  hosts from `hosts` and DNS;
- copies of the host `hosts` and `resolv.conf`, taken when the jail config is
  written. A change on the host rewrites the config and restarts the pool once;
- the tenant's own runtime config directory (its php-fpm pool file), read-only;
- a fixed read-only allowlist of host paths runtimes need: the loader cache,
  `alternatives`, the TLS trust store, the PHP configuration, time zone data,
  `services`, `protocols`, and optional files such as ImageMagick, fonts,
  Python, Git and SSH client settings when the host has them.

Other tenants' accounts, nginx vhosts, mail maps, pool files and the rest of
the host configuration stay outside. A package that adds files to `/etc` stays
invisible to jails until the allowlist names it.

### Runtime environment

Runtime env (definition env plus the tenant's) reaches the jailed runtime only
through `envar` entries in its root-only (`0600`) jail config; nsjail clears
the child environment and sets exactly those. It is never placed in the
environment of the root nsjail process, and the nsjail launcher refuses a
launch that tries to. Tenant env may not set `LD_*` or `GCONV_PATH`, and names
and values are checked for NUL and line breaks. Without nsjail, tenant env is
refused because nothing confines the runtime.

Without nsjail, a root agent never runs tenant code as root: the direct
launcher starts the runtime as the tenant's uid and gid (at or above the
tenant id floor, supplementary groups cleared) or refuses the launch, and the
runtime inherits none of the agent's environment. Files the runtime opens in
the tenant home, such as the php-fpm `error_log` under `logs/`, are therefore
opened as the tenant, and a link planted there to a root-only file is refused
by the kernel.

### Runtime sockets

nginx reaches each tenant runtime through a Unix socket in
`<socket_dir>/<username>/`, an agent-owned `0710` directory in the tenant's
group that the web server traverses through that group. The agent binds every
socket there and passes the listening descriptor to the runtime; no socket
directory is mounted into any jail. A tenant can neither bind another tenant's
socket name to receive its requests nor replace its own backend name with a
link to another tenant's pool, so it cannot run its scripts under another
pool's uid. The launch health check requires the runtime to answer a protocol
probe and the name to still hold the agent's own socket. Reconciliation checks
the socket identity again even when the supervisor is unchanged. Socket cleanup validates the shared directory and uses directory
descriptors without following symlinks, including during suspend and deletion.
See [Socket isolation](runtimes.md#socket-isolation) for the layout and the
migration from the earlier shared directory. Bootstrap validates both
the owner and exact tenant-local target of compatibility symlinks; a root-owned
link moved in from another directory is not automatically trusted. These links
survive nginx reloads until runtime teardown so draining workers retain access.

Distro php-fpm packages ship a service with a shared pool that runs as the web
server user, which is in every tenant group. Host bootstrap stops, disables and
masks every distro php-fpm unit (`phpX.Y-fpm`, `php-fpm`, `phpXY-php-fpm`),
every drift reconcile pass does it again for packages installed by hand, and
the agent masks a php-fpm package's unit before installing the package. The
php-fpm binaries stay installed for the per-tenant pools. Checks include
services starting or stopping and loaded services whose unit file disappeared.
A failed isolation check blocks agent startup or tenant changes in that reconcile
pass; subsequent passes retry. `phpanel-agent --validate-bootstrap` fails its
`distro php-fpm` check while any shared pool is active or transitioning.

### PHP settings

Tenant php.ini overrides become `php_admin_value` lines in the php-fpm pool
file. The agent accepts only the directives the panel offers and only plain
values of each directive's type, so a tenant cannot inject pool or global
directives (for example raising `pm.max_children` past the plan, adding a
`listen` path, or changing the agent's own admin values). A rejected override
fails provisioning without touching the running pool. See
[PHP Settings](runtimes.md#php-settings).

Every pool sets `session.upload_progress.enabled` off as an admin flag. PHP
runs that handler on any multipart POST naming its form field, before the
script starts (the PHP2Shell attack), and the per-domain WAF that also blocks
it is off by default. Tenants cannot turn the handler back on.

### seccomp

A seccomp-BPF filter restricts the syscalls available to tenant processes. Dangerous syscalls (e.g., `mount`, `reboot`, `kexec_load`) are blocked.

### Isolation smoke test

The runtime package includes an opt-in live nsjail e2e test:

```bash
sudo PHPANEL_NSJAIL_E2E=1 go test ./internal/provisioner/runtime -run TestNsjailIsolationE2E -count=1
```

Run it on distro validation hosts with nsjail on `PATH`, cgroup v2
mounted at `/sys/fs/cgroup`, and writable `/home` and `/run`. The test
creates temporary numeric tenant homes, launches a copied helper through
`NsjailLauncher`, and fails if that helper can read another tenant home,
open a raw socket, call `ptrace`, mount a filesystem, `chroot`, or bind any
socket name in the socket directory, and that it receives the pool's listener
as descriptor 3.

### cgroups v2

Resource limits are enforced per tenant via cgroup controllers:

| Resource | Controller | Configurable via |
|----------|-----------|-----------------|
| CPU | `cpu` | `TenantInfo.CpuLimit` |
| Memory | `memory` | `TenantInfo.MemoryLimitBytes` |
| I/O bandwidth | `io` | `TenantInfo.IoWeight` |
| Process count | `pids` | `TenantInfo.PidsLimit` |

The system provisioner creates each tenant's cgroup
(`/sys/fs/cgroup/phpanel/tenant-<username>`) and writes these limits for every
tenant, whatever its runtime. Runtime processes are created inside it, and
`phpanel-cgexec` attaches cron jobs to it and refuses to run a job whose attach
fails, so no tenant process runs outside the tenant's limits.

The panel-pushed `ResourceLimits` block is authoritative. If a tenant arrives
without that block, the agent applies `tenants.default_limits` as a node-local
fallback. A present block with zero values means "do not write that cgroup
limit" for those fields.

### Disk quotas

When `DiskQuotaBytes > 0`, the system provisioner applies the selected quota backend for `tenants.home_base`: VFS filesystems use `setquota` with the `usrquota` mount option, while ZFS homes use a per-tenant dataset with `refquota` and hidden snapshots.

## File confinement

The `FileService` provides file operations (browse, read, write, delete, etc.) that are confined to the tenant's home directory:

### openat2 and descriptor walks (Linux)

The file manager follows symbolic links that stay inside the home and refuses any that lead out of it. Reads, chmod and the archive an extraction reads use the `openat2()` syscall with the `RESOLVE_BENEATH` flag, so the kernel enforces the confinement. Browse, stat, write, mkdir, delete, move, search, and archive creation and extraction walk the path one entry at a time from a descriptor of the home: each directory is opened without following links, a link is read and its target walked from the directory holding it, `..` climbs only directories the walk entered, and an absolute link or one that climbs out of the home is refused. The operation then acts on the final entry through that directory's descriptor, so no path is resolved again by name. Delete and move act on a link in the last position itself. Recursive search and archive walks do not descend links found inside the selected tree.

Directory traversal uses lookup-only handles, so it does not require permission to list each parent. Chmod also works on unreadable files, directories and FIFOs without opening their contents. It changes the inode held by its descriptor, including when the tenant replaces the original name. Directory creation retains the requested sticky bit. Search reports failures when closing directories after a recursive walk.

Returned entry paths and extraction destinations preserve parent components after directory links. Reading a listed path therefore reaches the listed file. Archive creation excludes only its own temporary output and destination; other entries with similar names remain included.

The file manager limits the zip listing and the list of folders awaiting
permission changes to 64 MiB each. Both lists take several times their size in
memory. Extraction keeps the permissions of existing folders. Before applying
a stored mode it checks the identity of the open folder and refuses a
replacement. The agent reads up to 16 MiB of a worker's reply. A longer
answer stops the worker and fails the call.

### Subprocess isolation

File operations run in a separate subprocess (the `--file-op` worker) that:

1. Drops privileges to the tenant's UID/GID via `setuid`/`setgid`.
2. Communicates with the main agent process via stdin/stdout IPC.
3. Has no access to the agent's state, certificates, or other tenants' data.
4. Is always stopped and reaped by the agent, also when the gRPC stream it
   serves is cancelled, so aborted transfers cannot pile up processes or
   descriptors in the root agent. Its stderr is drained while it runs and
   kept only up to a fixed size.
5. Starts with a fixed environment: a fixed `PATH`, the locale and time zone,
   and the Go runtime settings. Other agent variables, such as configuration
   given through the environment, never reach it, because the tenant's own
   processes can read the environment of a process running as the tenant.

This defense-in-depth approach means that even if a vulnerability is found in file handling code, the attacker is confined to the tenant's home directory with the tenant's permissions.

### Atomic uploads

The worker never truncates the file it replaces. The agent frames the upload
on the worker's stdin and ends it with an explicit end frame, sent only after
the client finished the stream. The worker writes into a temporary file
created with `O_EXCL|O_NOFOLLOW` beside the target, syncs it and renames it
over the target once that end frame has arrived. If the input stops before the
end frame, because the client went away, the call was cancelled or the agent
died, the worker removes the temporary file and the original stays as it was.
A cancelled call, receive error or handler panic closes the worker's input
rather than immediately killing it, so the worker can clean up; a worker
still running after a short grace period is killed. A forcibly killed worker
can leave its temporary file behind for manual cleanup. Uploads never sweep
existing files based on names, ownership or timestamps: these do not prove
that a file was created by a dead worker, and a live upload may be idle for
an extended period. Each write cleans up only the temporary file it created.
The worker resolves the target one entry at a time without following
links and follows a link inside the home by reading it, so a write cannot be
steered outside the home by an absolute or climbing link, and a FIFO in the
target's place is refused instead of blocking the worker. Path components
are resolved in their original order, so `link/../file` climbs from the
resolved link target and trailing directory components cannot name a file.
Atomic replacement also closes its temporary descriptor if a callback panics.

### Static site releases

A static site is served from files the tenant owns, with rules the tenant wrote.
Who may write where:

| Path | Written by | Owner and mode |
|---|---|---|
| `<home>/sites/<domain>/` and its releases | The file worker, as the tenant | Tenant; folders `0755`, files `0644` |
| `static_staging_root`, for uploads | The agent | Agent, `0700` |
| `/etc/phpanel/static/`, the rules nginx includes | The agent | Agent |
| `/var/lib/phpanel/static-acme/`, for certificate challenges | The agent | Agent; readable by nginx |

The archive is untrusted. The agent receives it and checks its SHA-256 as root,
but never unpacks it. The file worker does that after dropping to the tenant's
UID and GID, so the kernel applies the tenant's quota and permissions. It gets
the upload as an open file and never learns its path. Names that are absolute,
climb out of the archive or hold control characters are refused, and so are links
that lead out of it. A link to a file or folder of the same release is kept, also
when a release moves to the managed release volume, where it is checked again.
The sizes an archive claims are not trusted; what is written is counted.

[Earlier versions](provisioners.md#earlier-versions) lie in the home too, so nothing
about them is trusted either. The worker reads them as the tenant, with a limit on the
size and the entries of each manifest. A file goes into a version that is brought back
only after its content was checked. A new version shares files with the one it
replaces until the settling after the switch, so an edit in between shows in both.

The tenant can change its releases and their links over SFTP at any time. nginx
therefore serves them under the same
[symbolic link check](#symbolic-links-in-document-roots) as any other site.
Files changed that way are served at once. Changed settings are not: the agent
reads them when a release goes live and after its own restart, and again while a
site has a warning, after a switch whose outcome is unknown, or when the panel
names another release than the one the agent last got from it. Each read checks
them in full.

**Text from `pidgin.toml` in the nginx config.** Redirects and headers end up in a
config that nginx's root master reads, so no text is copied into it unescaped:

- The file is parsed first. Unknown settings, control characters and headers the
  server sets itself, such as `Content-Length` or `Set-Cookie`, are refused.
- Header names may hold only letters, digits and `-`. Header values are printable
  ASCII.
- Values and redirect targets are written as quoted strings. Quotes and
  backslashes are escaped, and `$` is written through a variable that holds a
  plain `$`, so no text can end the string, add a directive or read an nginx
  variable.
- In the patterns that match an address, every byte that is not a letter, digit
  or one of `-_~/` is escaped. A customer cannot supply a regular expression.
- The part of an address that `:splat` carries over is copied as the client sent
  it, still percent-encoded, so it cannot hold a line break. Leading slashes and
  backslashes are dropped, so a redirect to `/:splat` cannot lead to another host.
- The result must pass `nginx -t` before it is used.

Known limitation: folder names below a password-protected path can be guessed.
nginx answers the redirect that adds the final slash to a folder with an
`index.html` before it asks for the password. An address without such a folder
asks for the password, so the two differ. The site's own redirects are answered
before the password as well. The files themselves stay protected.

### Root writes into tenant homes

Several agent operations run as root and write inside a tenant home. The
tenant owns every entry below its home and can replace any of them with a
symbolic link or a FIFO at any time, from PHP or cron. All of these
operations go through `internal/tenantfs`:

- The home sits in a root-owned parent, so it is the trust anchor and the only
  path opened by name. Everything below it is opened one entry at a time with
  `O_NOFOLLOW|O_DIRECTORY|O_NONBLOCK` relative to the directory already held
  open. A link at any step is refused, and a FIFO swapped in for a directory
  fails at once instead of blocking the agent.
- Missing directories are created with `mkdirat`, which never follows a link.
- Files are never opened for writing in place. New content goes to a
  temporary file created with `O_EXCL|O_NOFOLLOW`, receives its mode and the
  tenant's ownership through its own descriptor, and is renamed over the
  entry. A link, hard link or FIFO at that name is replaced, not written
  through or opened.
- Directories are handed to the tenant through their open descriptors.
  Existing files are never chowned in place, because a tenant can give any
  inode another name after an ownership check.
- Removal unlinks relative to the open directory and never descends through a
  link.

`os.Root` is not used for this: it follows symbolic links that stay inside
the root, and its directory open can block on a FIFO.

The kernel's link protection is the floor under this. Host bootstrap writes
`fs.protected_hardlinks = 1` and `fs.protected_symlinks = 1` to
`/etc/sysctl.d/99-phpanel-link-protection.conf` and turns either one on in the
running kernel when it is off. This restricts cross-owner hard links and
symlink following in sticky world-writable directories; it does not replace
the descriptor-based rules below. Bootstrap attempts both live settings even
if persisting the configuration fails. Any failure stops startup before
tenant provisioning, mail migration or certificate renewal starts.

Bootstrap and `phpanel-agent --validate-bootstrap` require both live values
and persistent settings to be 1. They check sysctl.d filename ordering and
directory precedence, plus `/etc/sysctl.conf` (loaded last by procps). An
override that would disable protection fails with its source filename;
correct the operator-owned setting and restart the agent. The agent does not
rewrite those overrides.
The check is skipped when `provisioners.system` is `none` or host bootstrap
has no supported platform, as on a macOS development host.

Bulk tenant content from a root-only source does not go through root at all.
A cPanel migration's document roots (below) and backup restores, whole-tenant
and granular, are streamed to the file worker, which writes the home as the
tenant.

What each operation does with that:

- The system provisioner seeds `public_html` and `logs` on every provision and
  refuses an entry the tenant replaced with a link or a file. A missing home
  is recreated relative to its trusted parent without following a link at
  the home entry. Home and subdirectory ownership are reconciled through
  directory descriptors; contents are never recursively chowned.
- WordPress install and uninstall, and the app installer, reach the document
  root from the tenant home, so a document root the tenant replaced with a
  link is refused. The agent extracts archives itself instead of running `tar`
  as root. Every extracted file and rendered config, `wp-config.php`
  included, is written by temporary file and rename and already belongs to
  the tenant when it appears. An archive entry that lands on a link the
  tenant planted fails the install, and an existing `wp-config.php` that is a
  link or not a regular file stops the install with an error. Uninstall
  removes only entries inside the document root; a link named like a
  WordPress file or directory is removed as a link, and an `index.php` or
  `.htaccess` that is not a regular file (including a Unix socket) is left
  in place. Uninstall reads at most 1 MiB of `.htaccess` or `index.php` to
  recognise WordPress's own copy; a larger one is left in place. wp-cli runs
  the tenant's plugins, so the agent keeps at most 4 MiB of each of its output
  streams and stops its process group with an output-limit error beyond that.
  Cancellation and timeouts also stop the group. wp-cli, git and app setup
  scripts start in their own cgroup below the tenant's cgroup, so the tenant's
  CPU, memory and process limits apply to them. Before launch, the agent opens
  `cgroup.kill` for writing and refuses the command if that fails. This check
  never writes to the control: writing it even while empty can kill commands
  subsequently cloned into that cgroup on affected kernels. A timeout kills
  that whole cgroup, and anything still running in it when the command ends is killed,
  so a process that leaves the group with `setsid` cannot outlive it. At
  startup the agent kills and removes command cgroups an earlier agent
  process left behind; inspection or cleanup failure stops startup. Tenant
  removal preserves unrelated child cgroups and reports an error. Bounded
  tenant commands wait
  at most one additional second for inherited output pipes after cancellation
  or the command's exit, so background children cannot hold the RPC open.
  The WordPress admin password is
  passed to `wp core install` on stdin through `--prompt=admin_password`, so
  it never appears in process arguments or sudo's command-line logs.
  Passwords containing NUL, line breaks, leading or trailing whitespace, or
  more than 1,024 bytes are refused before installation writes so wp-cli's
  prompt readers cannot silently change them. Quiet mode suppresses wp-cli's
  echo of prompted arguments; install errors withhold both output streams
  because tenant PHP can still print credentials. Exit status, timeouts, and
  output-limit failures remain available without that output.
  Archive extraction checks cancellation while reading entries
  and validates gzip checksums and trailers before reporting success.
  On extraction failure, completed files remain for a retry, the temporary
  file for an interrupted write is removed, and WordPress does not write
  `wp-config.php` or run its setup command.
  WordPress installs and removals in the same folder run one at a time.
  The installer refuses an existing `wp-admin/setup-config.php` before
  extraction and creates `wp-config.php` only if its name is free. On failure
  it removes the setup page and configuration it installed so a visitor
  cannot finish setup. It holds both files open through wp-cli and leaves
  replacements in place.
- Generic app removal (`UninstallApp`) deletes every entry relative to the
  document root's descriptor and refuses to remove the tenant home itself.
- ACME HTTP-01 tokens for tenant domains are written into the document root
  the same way; see [ACME & SSL Certificates](acme-ssl.md).
- On RHEL, the web provisioner reaches each document root the same way before
  relabelling it, and hands `chcon` the open directory instead of its path;
  see [SELinux labels on RHEL](#selinux-labels-on-rhel).

#### Mail storage

Mailboxes live in the tenant home: `<home>/Maildir/<domain>/<local>` is a
mailbox's Dovecot home and the `Maildir` below it holds its messages.
Provisioning, deprovision and the mailbox export, import, usage and cleanup
RPCs reach that tree only through the mechanism above.

- Directory inspection failures abort provisioning, including in unprivileged
  development runs. Only the ownership handoff may be skipped when the agent
  cannot give a directory to the tenant.
- A symlink on the path to a mailbox is refused with an error. A planted link
  cannot make root create directories, write Sieve scripts, change ownership
  or delete files outside the tenant's tree.
- Managed Sieve scripts are written by temporary file and rename, so a link
  at the script name is replaced rather than followed. Scripts with ownership
  drift are replaced, never chowned in place. A script is considered
  unchanged only if its directory entry still names the compared inode with
  unchanged metadata after the content is read.
- Deprovision removes each `<home>/Maildir/<domain>` tree relative to a
  descriptor for `<home>/Maildir` and never descends through a link; a link at
  the domain entry or below it is removed itself. Cleanup does not first open
  individual mailbox homes, so those links cannot block deprovision of a
  tenant with active or removed mailbox rows.
- Removing one mailbox deletes its Dovecot home relative to a descriptor for
  `<home>/Maildir/<domain>`. A link at the mailbox entry is removed itself; a
  link at `Maildir` or at the domain entry fails the pass. Pending removals
  survive retries and restarts; unreadable or malformed removal history
  refuses the pass before changing storage.
- `MailService.ExportMailbox`, `MailService.ImportMailbox` and the mailbox step
  of `MigrationService.ApplyData` find the Maildir from the passwd-file home,
  which must have the `<home>/Maildir/<domain>/<local>` shape the agent writes,
  and walk to it from the tenant home. Mailbox RPCs and migration imports
  recheck desired ownership under the tenant lock and require the tenant
  fragment's home and IDs to match the published mailbox before opening it.
- Export refuses a Maildir, subdirectory or regular file that is not owned by
  the mailbox uid, regardless of its link count. Inside it,
  symlinks and special files are skipped, and each file is read through a
  descriptor opened with `O_NOFOLLOW` whose `fstat` sets the archive header, so
  a file swapped for a link after the directory listing is not read.
- Import creates every directory and file relative to the Maildir descriptor
  and refuses a symlink where the archive needs a directory or a file. Imported
  files receive the mailbox owner through their new descriptors before rename;
  unrelated files and subtrees are left unchanged. Import reads through the
  gzip trailer before reporting success, allowing at most 1 MiB of trailing
  tar padding. Checksum failures, truncation and stream errors fail the
  operation. Partial imports can be retried; previously installed messages
  are replaced by rename.
- A root agent never writes an imported archive itself: root's
  `CAP_SYS_RESOURCE` ignores a VFS disk quota, so a zip bomb or a tar entry
  declaring a huge sparse file could fill the home filesystem. The agent opens
  the Maildir as above and hands its descriptor to the file worker
  (`--file-op import-maildir`), which runs as the mailbox owner and writes the
  archive below it, so the kernel charges every block and inode to the owner's
  quota. Without the worker a root agent refuses the import. The worker also
  stops at a budget, checked against each entry's declared size before any of
  it is written: the tenant's disk quota and inode hard limit from desired
  state, or 256 GiB and 4,000,000 entries when the plan sets none. The
  migration repack of a cPanel Maildir applies the same budget to the
  mailbox's entries before spooling them.
- `GetMailboxUsage` and `CleanupMailbox` require the Maildir and every folder
  and message directory they enter to belong to the mailbox uid. Ownership is
  checked on the opened descriptor before inspecting its contents, so moving a
  foreign directory inside a tenant-owned Maildir does not grant root access
  through these operations. Cleanup refuses links and unlinks messages relative
  to the open folder directory. Usage omits an entire folder, including INBOX,
  if its `cur` or `new` is a link; partial counts from that folder are discarded.
  Both operations honor cancellation even for an empty or missing Maildir and
  check cancellation while discovering folders as well as processing messages.
- The startup move of legacy `/var/mail/vhosts` Maildirs into tenant homes
  works through descriptors on both sides. A missing home is recreated in its
  existing parent and handed to the tenant. The temp tree is written through
  the directory the agent created, stays root-owned `0700` until the commit,
  and its files are written by temporary file and rename, already the
  tenant's. A fresh commit renames the temp tree into place, checks that the
  entry still names the agent's tree, then hands its directories over
  deepest first; a substitute fails the move and keeps the legacy Maildir.
  A merge into an existing Maildir compares files through no-follow,
  non-blocking opens, so a FIFO fails the comparison instead of stalling
  startup. Files are published exclusively into the held destination directory,
  preserving a concurrent delivery at the same name. Staging is accepted only
  when empty, agent-owned and inaccessible to other users. Destination
  directories and mailbox ancestry are checked again before legacy cleanup;
  a moved directory fails migration and retains the legacy copy. Copies and
  comparisons read at most the file size observed at open, reject size or
  modification-time changes, and check cancellation between chunks. A canceled
  partial merge retains legacy data and converges on the next startup pass.

### Database clients

Every tenant-facing database client -- `mariadb`, `mariadb-dump`, `psql`,
`pg_dump`, `pg_restore` -- runs as the tenant's own uid and gid, through
`tenantcmd.Run`. Both clients act on meta-commands read from their input
(`\copy`, `\i` and `\!` for psql, `system` and `source` for mariadb), and the
SQL is written by a tenant through db-manager, by whoever owned a cPanel
account being migrated, or by the tenant's own object names inside a dump, so
the SQL decides what the client process does. The drop makes that reach the
tenant's own. A root agent that cannot resolve the tenant's system account
refuses to start the client rather than running it privileged, as it does when
the account resolves below the tenant id floor. The client environment
contains only `PATH`, locale/time-zone settings (`LANG`, `LC_ALL`, `LC_CTYPE`,
`TZ`), and the current database password. Agent configuration secrets, other
database passwords, and inherited client configuration selectors are not
forwarded: a client meta-command can read its own environment even after the
uid/gid drop. Each client also starts in its own command cgroup below the
tenant's leaf, like wp-cli and git, so the tenant's CPU, memory and pids limits
cover anything a meta-command starts, and whatever is left when the client
returns, including a `setsid` child, is killed. The `mariadb` client that reads
tenant SQL (db-manager queries and dump imports) runs with `--sandbox`, which
refuses `system`, `\!`, `source` and the other file and shell commands. The
agent asks the client first: `--sandbox` arrived in MariaDB 10.5.25, 10.6.18,
10.11.8 and 11.4.2, and an older client, such as the 10.11.7 in Ubuntu 24.04's
release pocket, rejects it and runs without it.

SQL a tenant sends through db-manager reaches both clients on standard input,
never the command line, which every local user can read. psql gets it as one
string that it passes on with `\gexec`. This preserves line endings and sends
all statements as one query without client variable expansion. A single psql
command such as `\dt` also travels on standard input. The agent rejects
multiline psql commands. A batch that streams `COPY TO STDOUT` uses plain
tab-separated output throughout, even inside a transaction. As with psql
commands, the agent keeps empty lines and literal quotes. Run queries that
need distinct NULLs or embedded tabs separately from such exports.
`COPY FROM` leaves normal query formatting intact.

MariaDB uses binary mode for CRLF inside
quoted values. That mode disables client commands such as `\G`, so use a
semicolon to terminate statements in those requests. Ordinary CRLF line
endings between statements allow client commands. Both clients stop on
statement errors.

Tenant backups follow the same rule. Each dump and reload runs as the tenant
with the database's own login; only dropping and recreating the database runs
privileged, with SQL the agent builds from validated names. A MariaDB reload
runs in binary mode, which refuses client commands, and a PostgreSQL reload
goes through `pg_restore`, never psql, so a restored dump that is not a
custom-format archive is refused. A restore checks every database, logs in
as the tenant, and reads PostgreSQL archive data without executing it before
it drops any database. Client diagnostics can contain secrets or private
rows and are not forwarded into errors or progress events. See
[Backups and Restore](backups-restore.md#database-dumps-and-reloads).

The provisioner's own DDL runs as the server superuser and is built from
validated names. Statements that create a login or set its password reach
`mariadb` or `psql` on standard input, never the command line, which every
local user can read. A failure reports only the server's error code, because
the client's message can quote the statement and its password.

A PostgreSQL cluster member runs the db-only profile and has no tenant
accounts, so `ImportMigratedDatabase` runs psql there as `phpanel-dbimport`, a
dedicated account host bootstrap creates on cluster members with its own
group, no home and no login shell. It sits above the tenant id floor, like a
tenant, because tenant-facing commands never run as an identity below it. The
name is reserved: no tenant account can take it, so resolving it by name
never lands on a tenant. It is never root and never the `postgres` account,
which reaches the server as its superuser. psql reads the dump in restricted
mode, which refuses every meta-command. Every import gets a fresh key the
agent mints and never releases. A recognized outer `\restrict` / `\unrestrict`
wrapper from a patched pg_dump is removed first; its SQL and COPY data stay
unchanged. The dump's own key is never trusted to keep the import restricted.
Before any of the dump runs, the import refuses a login that is, or can
become, a superuser, a role with `CREATEROLE`, or a member of
`pg_execute_server_program`, `pg_read_server_files` or `pg_write_server_files`.
`CREATEROLE` can grant those memberships on older supported PostgreSQL
releases. The guard uses only the catalog schema while checking privileges,
so tenant-defined operators cannot hide a dangerous role. That schema setting
is local to the guard; the dump retains its normal session defaults.
A member without the account, or whose psql predates restricted mode, answers
`FailedPrecondition` before reading the dump.

### Database names

Tenant databases and database users share one MariaDB or PostgreSQL server
per node, and the agent creates them as the server superuser. A name is
therefore a claim: the agent grants the tenant everything on a database it
names and sets the password of a user it names. The engines refuse the
server's own schemas and accounts, and the preflight in front of every saved
desired-state change refuses names another tenant records, grants on
databases the tenant does not record, drops of objects another tenant still
records, and adopting a database or user that already exists unrecorded. The
app installer's shared database and the PostgreSQL cluster migration create
objects outside desired state; both require admission before creation and refuse
unrecorded existing objects. Admissions are durable before DDL and share a lock
with desired-state changes, preventing concurrent tenants from claiming the same
object. Imports require a recorded target. Reconciliation also checks unchanged
records so legacy conflicts cannot silently reapply foreign grants. MariaDB
reads `_` and `%` in a grant's database name as wildcards even inside
backticks, so a grant on `john__wp` would also open `john2_wp`; the agent
escapes them, and reconciliation replaces grants made before it did. Tenant
logins hold no grant on `performance_schema`, which shows every session's
statement text; the slow-query view reads only the tenant's own schema there
with the agent's access. A PostgreSQL tenant database refuses connections and
temporary tables from roles other than its owner and standalone users granted
on it. See
[Provisioners](provisioners.md#database) for the rules.

### cPanel document roots

A cPanel migration extracts document roots through the same worker
(`--file-op extract-cpanel-docroot`), so a migrated account's files belong to
the tenant rather than to root. The staging slot is root-owned `0700` and
lives outside every tenant home, so the agent opens it and streams it to the
worker's stdin instead of naming a path the dropped worker could not open. A
root agent accepts only resolved UID/GID values at or above the tenant id
floor and below 4294967295, and refuses
platforms where it cannot drop privileges; an integer conversion cannot turn a
tenant identity into root. Extraction uses `os.Root` to confine paths to the
tenant home, validates the gzip trailer before success, and replaces files by
rename so retries can overwrite read-only files without following existing
file symlinks or modifying hard-link targets.

### Backups

`restic backup` runs as root and reads the tenant home by path. A tenant
process could swap a directory for a symlink between restic listing it and
opening a file in it, and so copy `/etc/shadow` or another tenant's files into
its own snapshot, then download it. The agent therefore starts restic through
itself (`--backup-source-view`): in a private mount namespace it binds the home
onto itself recursively, sets it read-only and `nosymfollow`, checks both flags
with `statfs` and fails closed, then executes restic. The kernel then refuses
every symlink below the home as a path component, so a swapped entry fails
with `ELOOP` and the backup fails. The bind never reaches the host's mount
table. Only `restic backup` reads tenant paths; restore, browse, size checks
and downloads read the repository. A root agent off Linux refuses home backups.

### Backup restores

Restores write the tenant home through the same worker. restic runs as root
but only restores into a fresh root-only directory in the agent's stage; the
agent reads that tree, archiving symlinks as links without following them,
and streams it as tar to the worker, which writes it as the tenant through an
`os.Root` on the home. `RestoreTenant` empties the home first
(`--file-op restore-home`); `RestoreBackupPaths` places the paths under the
staging directory or, in overwrite mode, at their live locations, replacing
only the entries at restored names (`--file-op restore-paths`). A symlink the
tenant swaps in mid-restore can only redirect a write within the home, where
the tenant could write anyway. The home directory itself keeps its owner and
mode; setuid and setgid bits and special files are not restored.

Before any database is dropped, a whole-tenant restore checks that the live
home exists and is readable, writable and searchable through the same tenant
worker (`--file-op check-restore-home`), without changing it. Cleanup makes
read-only tenant directories accessible before removing them, so restrictive
snapshot modes do not block retries; links are unlinked without visiting
their targets.

### Vhost document roots

The agent writes each domain's document root into the nginx `root`
directive and the PHP-FPM pool config, labels it with `chcon` on RHEL, and
writes ACME HTTP-01 challenge files into it, all as root. A root therefore
has to resolve strictly inside the tenant home: relative roots are joined
to the home, absolute roots must already sit below it, and `..` segments,
whitespace, control characters, and nginx syntax characters are refused.
The home path itself passes the same syntax checks, including when the
document root is empty and defaults to `public_html`. Surrounding whitespace
on the supplied document root is trimmed before validation.
Server names and aliases must be plain hostnames so they cannot add
directives to `server_name`. The web provisioner checks every vhost and
the SSL provisioner every TLS vhost before either changes anything, the
renderers check again, and the certificate renewer refuses to build a
webroot outside the home, so a bad value from the panel fails the pass
instead of touching paths the tenant does not own. The check is lexical;
it does not follow symlinks.

WordPress installation uses this same resolver, so it cannot install into
the tenant home itself or into a path the vhost would reject or interpret
differently. Relative roots, absolute roots below the home, app subdirectories,
and cPanel-imported document roots remain supported.

### Symbolic links in document roots

nginx workers run as the web server user, which is a member of every tenant
group so it can traverse `0750` homes. Without a check, a tenant could create
a symbolic link in its own document root to another tenant's group-readable
file (a `wp-config.php`, for example) or to any host file the web server can
read, and fetch it as a static file.

Every tenant vhost the web and SSL provisioners write (domains and
subdomains, HTTP and HTTPS, with or without the WAF) renders this at server
level, from the shared vhost template:

```nginx
disable_symlinks if_not_owner from=/home/<username>;
```

For each request nginx opens every path component below the tenant home
without following it and refuses a symbolic link whose owner differs from
the owner of its target. The check starts below the home, not at the document
root. The home sits in a root-owned directory, so the tenant cannot replace
it, but the tenant owns the document root entry and every directory above it
inside the home. `from=$document_root` would skip exactly those entries, and a
tenant could replace its document root with a link to another tenant's
document root.

What this means for tenants:

- Links to the tenant's own files keep working, including a document root
  reached through a link the tenant owns (for example `current ->
  releases/42`). On RHEL the SELinux relabel refuses such a document root;
  see [SELinux labels on RHEL](#selinux-labels-on-rhel).
- A link to a file or directory owned by anyone else, another tenant or root,
  is refused. Where nginx serves the path directly (the ACME challenge
  location) the response is `403`. Elsewhere nginx moves on through the
  `try_files` list: a static site answers `404` (or its custom error page),
  and PHP or proxied sites hand the request to the front controller or
  backend, which run as the tenant and cannot read the target. Each refusal
  is logged at `crit` level in the domain's error log as `Too many levels of
  symbolic links`.
- nginx's autoindex module does not apply the check. A directory listing the
  tenant enabled still shows a link's name and its target's size and
  modification time, but never the target's content.

The check costs a few extra `openat` and `fstatat` calls per path component
below the home on every request. PHP is not affected by the directive:
php-fpm runs as the tenant inside its jail and cannot read another tenant's
files through a link in the first place. Suspended vhosts carry the same
directive, with the agent-owned suspended page directory as the prefix.

### SELinux labels on RHEL

On RHEL the web provisioner labels every document root `httpd_sys_content_t`
on each pass, as root, with a recursive `chcon`. Given a path, the kernel
resolves every directory on the way to it, links included, so a link the
tenant planted at any directory below its home would steer the relabel to any
directory on the host.

The agent therefore never hands `chcon` a document root path:

- Before any `chcon` runs, every document root is opened from the tenant
  home one entry at a time without following links (`internal/tenantfs`). A
  link at any component, the document root itself included, fails the pass
  with an error naming the link, and nothing is relabelled. A document root
  that does not exist yet is skipped.
- `chcon` receives the opened directory as its descriptor 3 and the operand
  `/proc/self/fd/3/.`, which reaches that directory without looking its path
  up again, so replacing the path after the check changes nothing.
- It runs as `chcon -h -R -P -t httpd_sys_content_t`: the walk never follows
  a link it meets inside the tree and labels the link itself, never its
  target.

The agent-owned log and error page directories are labelled by path with the
same flags.

Known limitation: RHEL web support is capability-gated (phase 2), and this
check is strict. A tenant that serves its site through a link, even one it
owns (for example `current -> releases/42`), must point the document root at
the real directory on RHEL, or the web pass fails there. Debian-family hosts
do not relabel and are not affected. Static sites are always served through such
a link, so they are not supported on RHEL.

### DAV file store

CalDAV/CardDAV resources live below the authenticated tenant home in `.dav/`.
The backend validates collection slugs and resource names. PUT requests do not
create arbitrary collections; clients must use the collection APIs first.

The backend runs as root, and the tenant can swap any entry below its home for
a link or a FIFO at any moment, also between a check and the operation that
follows it. The DAV store and backend therefore work only through
`internal/tenantfs`: the tenant home is the one path opened by name, and every
entry below it is reached one at a time without following links.

- Every request (`EnsureDAVRoot`) creates missing directories with `mkdirat`
  and sets their mode and the tenant's ownership through the descriptor each
  was opened with. The recipient history file is created exclusively and
  handed to the tenant through its descriptor; an existing one that the
  tenant does not own is replaced with a new empty file rather than changed
  in place, since it may be a hard link to a file the tenant must not get.
  History reconciliation holds the recorder's sidecar lock before inspecting
  ownership, through creation or replacement and the ownership handoff. This
  prevents concurrent provisioning from erasing newly recorded history using
  a stale ownership check.
- Every read and mutation (GET, PROPFIND listings, PUT, DELETE, MKCALENDAR,
  MKCOL, address book deletion and the migration imports) opens its
  collection once and works only relative to that handle, so a link swapped
  in afterwards changes nothing it touches and cannot redirect it to another
  tenant's files.
- A resource is written to a temporary file created with
  `O_EXCL|O_NOFOLLOW`, receives the tenant's ownership and mode through its
  descriptor, is synced and renamed into place. Deletes unlink only regular
  files.
- Individual calendar and contact resource reads are capped at 4 MiB,
  including PUT precondition checks and migration idempotency comparisons.
  The opened file's size is checked and the read remains bounded if the
  tenant grows it afterwards. Runtime PUT encoding has the same limit,
  advertised through `max-resource-size`; oversized PUTs return HTTP 413
  before changing the resource or its sequence. Import limits remain 1 MiB
  per event and 4 MiB per contact.
- The iCalendar, vCard and XML decoders recurse per nesting level and copy
  long parameters many times, and a stack overflow would end the agent. PUT,
  reads, listings and imports therefore check the raw bytes first.
  PUT also checks the encoded object before saving it. Calendar and contact
  listings include objects saved without the usual filename extension.
  For each object,
  components nest at most 16 deep, and the parameters of one object stay
  below a fixed amount of copying (one 64 KiB value fits). Other request
  bodies are capped at 256 KiB, 256 elements besides the hrefs of a multiget,
  256 bytes per name or namespace, and one request for object data.
  Oversized bodies and unsupported PUT content return 413. Invalid XML
  requests return 400.
- A file over the size or content limits that was placed directly in the home
  is left out of listings with a warning in the agent log, so the rest of the
  collection stays readable. Reading or overwriting it by name fails until it
  is removed or reduced.
- All calendar and contact requests of a tenant share a 512 MiB limit on the
  estimated memory of the objects they load. The agent reserves space
  for the declared size of a request body before buffering it, or for the
  largest body when the size is unknown. A body longer than its declared
  length returns 413 and an incomplete body returns 400. Metadata lookups
  reuse a single read allowance.
  The same budget covers directory names as the agent collects them for
  sorting and reads of the stored version before a PUT or DELETE.
  A request over the limit fails with 507,
  or with 503 when parallel requests use the memory; objects are never left
  out silently, because a client would take that for a deletion. A PROPFIND
  that names its properties and asks for no object data does not decode
  objects, so clients can synchronize larger collections by ETag. A refused
  object counts with its size each time a request names it.
- A calendar-query evaluates a time range only on series that are cheap to
  expand: one rule per object, at most 24 times a day, a range of at most 400
  days that ends within 290 years of the start, and 2 seconds for the whole
  query. The search includes recurring events that start before the range
  and end inside it. Property dates and occurrence starts include the
  range start and exclude its end. An end date alone sets an upper bound
  for property dates and single events.
  Clients filter dates again for tasks, explicit recurrence dates without
  a rule, dates that do not parse and events outside these limits.
  The agent returns these items if the other filters match.
- The recipient recorder reaches `.dav` the same way. Its history lock is
  opened or created without following a link and handed to the tenant only
  when the recorder created it, and the history is read and appended
  through descriptors that refuse links, FIFOs and files the tenant does
  not own. Waits for both the recorder mutex and history lock end with the
  caller's context, independently of any earlier request still holding them.
- The draft reference index (`.meta/draft-blob-refs.json`) is locked the
  same way through the `.meta` handle, read up to 16 MiB through a
  descriptor that refuses links and FIFOs, and replaced by a new file
  renamed into place. Writes enforce the same 16 MiB limit, including JSON
  formatting and the final newline. Draft saves reserve space for the largest
  IMAP revision before appending; deletes check the re-encoded index before
  removing mail. A size rejection leaves the prior index and mail unchanged.
  An existing empty index is treated as corrupt, so truncation cannot make
  the janitor delete attachments whose references are unknown. Waits for
  the draft mutex, index mutex and file lock end with the caller's context,
  including requests queued behind an earlier save or delete.
- Draft attachment blobs live in `.draft-blobs`, reached the same way. An
  upload goes to a temporary file created in that handle, receives mode
  0600 and the tenant's ownership through its descriptor, is synced and
  renamed into place only after its hash checks out. Blob and sweep locks
  are opened or created like the history lock. GET and HEAD refuse links
  and FIFOs without blocking, and reject files above the 50 MiB service
  limit. GET stops at the opened file's advertised size; verification of an
  existing blob also bounds its reads if the tenant grows the file. Uploads
  and imports cannot raise the service limit, and cancelled uploads leave
  the previous blob intact. Upload and janitor lock waits honor context
  cancellation. The janitor waits a bounded time for each tenant's sweep
  lock and ref index, then skips that tenant for the pass, so one tenant
  holding a lock cannot stop other tenants' sweeps. The janitor lists and
  removes entries only through the directory handle.
- Resource reads, precondition reads and the sequence file (`.meta/seq.json`)
  refuse links, FIFOs and other non-regular files instead of following or
  blocking on them, so a planted FIFO cannot stall the tenant's write lock.
  The sequence lock file is opened or created without following a link,
  so it can never create a file outside the tenant tree, and `seq.json` is
  replaced by rename and read with a 4 MiB cap. Sequence writes enforce the
  same cap after JSON encoding; an increment that would exceed it fails
  without replacing the readable file or advancing its counters. Writes are
  serialized per tenant home, so a tenant that holds its own sequence lock
  delays no other tenant. A wait for the sequence lock ends after 5 seconds
  and fails the request before it changes anything. Waits for the sequence
  lock and the write mutex also end with the request's context.

The DAV listener accepts only HTTP Basic over its HTTPS listener. The username
must be a full active mailbox address from desired state; suspended, missing,
or ambiguous mailboxes fail closed. Dovecot verifies passwords on cache misses:
the agent speaks Dovecot's auth client protocol (`AUTH` with `PLAIN`, service
`dav`) over its root-only socket `/run/dovecot/auth-client`, so the password
never appears in a process argument list, which any local user, other tenants
included, could read from `/proc`. Each connection announces its own client id,
because a Dovecot listener that serves login processes drops a connection
reusing the id of one still open. Successful
credentials are cached only as HKDF-derived HMAC tags with a
5-minute idle TTL and a 30-minute absolute TTL. The tag covers the mailbox's
desired password hash and the published password file's generation. Publishing
credentials after a failed apply invalidates logins cached while Dovecot still
used the old password. Missing or non-regular password files fail closed.
The agent rechecks mailbox ownership and the credential version after a
password check. Only a login that passes the recheck can establish trust
for the mailbox at that address. Authentication errors omit text from malformed Dovecot replies.
Failed authentication is
rate-limited per remote IP and mailbox. An address refused for 20 different
mailboxes within a minute is also locked for a minute, with an IPv6 /64 counted
as one address. The webmail panel sends the logins of all its users from one
address, so a mailbox that logged in from an address in the last 30 days
neither counts against it nor is refused by that lock. Cached sign-ins also
establish that history. Dovecot outages do not count against the address.
Each failure window starts with its first failed verdict. A password check
goes on when its client disconnects, for at most 30
seconds, so its verdict always counts. Running checks count towards both limits
until they end; a login that only running checks stand in the way of waits for
them instead of being refused. The limiter keeps at most 65536 entries, in
memory only. When full, it drops the least recently used idle login history.
It then drops unlocked entries before active locks. It keeps running
checks and both entries needed by the incoming login. If there is no
room for both entries, the login fails and all counters stay in place.
Unknown mailboxes still traverse the Dovecot verifier path so
missing-account and bad-password failures return the same 401 challenge shape.

Conditional DAV writes honor strong ETags through `If-Match` and
`If-None-Match`, so clients cannot silently overwrite a resource they did not
read or accidentally replace an existing object during create-only writes.
PUT and DELETE accept lists of tags across repeated header fields. Empty
conditions are rejected. Only a matching strong tag or a wildcard for an
existing object satisfies `If-Match`. A weak match also blocks a write
with `If-None-Match`. Address books have no entity tag, so only a wildcard
matches an existing book on DELETE.

Draft attachment uploads share the same Basic-auth chain. The
`/api/drafts/blob/{sha256}` handler requires a 64-character lowercase hex
hash in the URL; PUT streams the request body to a per-tenant temp file,
re-hashes mid-write, and rejects 400 on mismatch without leaving a partial
file or echoing the rejected hash in the response. Existing blobs do not
bypass that body verification, and a corrupt on-disk blob is replaced only
after the new body hashes to the URL segment. Uploads are capped at 50 MiB
and serialised with advisory flocks shared with the janitor so concurrent
puts and sweeps converge. A 24h janitor sweeps unreferenced blobs older than
24h and removes nothing for a tenant whose draft ref index cannot be read;
mtime is not bumped on idempotent re-uploads so a misbehaving client
cannot keep an abandoned blob alive forever.

Draft MIME operations at `/api/drafts/{uuid}` also run behind the DAV
Basic-auth middleware. The handler never receives the mailbox password, rejects
malformed IDs and media types before invoking the wrapper, caps request bodies
with `http.MaxBytesReader`, and uses redacted HTTP bodies for backend and input
errors. MIME downloads are served as `message/rfc822` with
`X-Content-Type-Options: nosniff`. Backend-unavailable cases return `503`;
`404` is reserved for drafts the wrapper reports as missing.

The agent-hosted `AgentDAVService.Snapshot` RPC uses the same desired-state
mailbox ownership model before walking DAV files. Snapshot contact records are
metadata-only: vCard bodies are parsed with bounded scalar extraction, folded
continuation lines are not copied into indexed fields, and symlinked DAV files
or oversized contact files are rejected instead of followed or loaded
unboundedly. Snapshot lists and reads only through directory handles opened
from the tenant home without following links, so a directory swapped for a
link mid-walk cannot stream another tenant's data, and a FIFO in place of a
file or directory fails the call instead of blocking it.

## Tenant web logs

nginx's master process runs as root and opens every `access_log` and
`error_log` path when it starts and on every reload. Those paths therefore
never point into a directory a tenant can write. A tenant who could replace a
log file, or the directory holding it, with a symlink would get root-opened
append access to any file on the host, with request lines and headers it
controls as the content (the CVE-2016-1247 class). Any tenant action that
reloads nginx would trigger it.

The web provisioner writes each tenant's access, error, and bandwidth logs to
`/var/log/phpanel/domlogs/<username>/`, the cPanel "domlogs" layout:

- `/var/log/phpanel/domlogs` is owned by the agent (root), mode `0755`.
- `<username>/` is owned by the agent with the tenant's group, mode `0750`.
  The tenant can read its own logs, and the web server user (a member of
  every tenant group) can reopen them after a log rotation signal, but
  neither can create, rename, or replace entries.

The systemd unit creates this tree with `LogsDirectory=phpanel/domlogs`.

Both directories are created and adjusted through descriptors opened with
`O_NOFOLLOW`. Every ancestor is checked before traversal or creation: it must
be owned by root (or the development agent user) and cannot be tenant-writable.
Trusted sticky system temporary directories are permitted for development.
A root-owned ancestor may be group-writable when its group is a system group
below the tenant id floor (`GID_MIN`), as Ubuntu's `root:syslog 0775`
`/var/log` is. This exception never applies to a non-root-owned directory,
even for a development agent. Failure to read a valid tenant floor refuses
the group-writable ancestor. A world-writable ancestor without the sticky
bit is refused.

Tenant creation explicitly requests a private primary group (`useradd -U`)
unless it supplies an already validated tenant-range group, and disables
default supplementary groups (`-G ""`). Host `USERGROUPS_ENAB`, `GROUP`, and
`GROUPS` defaults must not grant tenants system-group access. The web server
user is added to tenant groups, never the reverse. Operators must preserve
this boundary for existing accounts as well: do not add tenants to system
groups.

Trusted system symlinks are resolved through the same checked traversal.
The managed base and tenant directories must themselves belong to the agent;
they are never adopted from a tenant. Existing log entries must be regular,
single-link files. Symlinks, hardlinks, FIFOs, and directories fail provision
before any vhost is written. The SSL provisioner refuses to rewrite a TLS
vhost until the web provisioner has prepared the directory, because a vhost
that names a missing log directory fails `nginx -t` for every tenant on the
host. TLS readiness checks enforce the same ownership, ancestor, and entry
checks. Reconciliation rewrites suspended subdomain vhosts as well as primary
domains, so they cannot retain legacy home log paths. Deprovisioning removes the directory after the nginx reload that drops
the tenant's vhosts, and never follows a symlink while doing so. On RHEL the
web provisioner labels the directory `httpd_log_t` on every pass.

Logs the tenant's own processes write stay under `<home>/logs`: php-fpm runs
as the tenant inside nsjail and opens `php-fpm.log` itself. A node or python
app gets `runtime.log` as its stdout and stderr, so nothing a tenant prints
reaches the agent's journal and the output counts against the tenant's quota.
The agent opens that file through directory descriptors and checks the owner,
write permission, link count and inode before passing it to the app. It
rejects links and special files. If the log is unusable, the app still starts
and its output is discarded.
nsjail's own messages stay in the journal. The logrotate
policy has one stanza per directory. The domlogs stanza rotates as
`su root <tenant>`; the home stanza names those two files only and rotates as
`su <tenant> <tenant>`, so logrotate never creates, renames, or compresses
files as root inside a directory the tenant controls.

The agent reads tenant logs as root in LogService, the bandwidth reporter,
and the error reporter. Every such open goes through
`files.OpenConfinedRegular`: `openat2(RESOLVE_BENEATH)` beneath the log
directory, `O_NOFOLLOW` on the final component, `O_NONBLOCK` so a FIFO cannot
park the reader in `open(2)`, and an `fstat` on the opened descriptor that
rejects anything but a regular file. Reads stop at the size seen at open
time, and the usage reporters read at most 64 MiB of one file per pass, so a
planted FIFO or an oversized file cannot stall collection for other tenants.

## Tenant command deadlines

Tenant-facing subprocesses do not rely solely on the incoming RPC deadline.
The database SQL service wraps `mariadb` and `psql` calls in a 30-second local
deadline and rejects result streams above 10 MiB or 10,000 parsed rows.
WordPress operations wrap `wp-cli` calls in a 10-minute deadline and tarball
extraction in a 2-minute deadline. Extraction runs in-process from the agent's
own cache and checks cancellation between entries and during content reads.
If the caller supplies a shorter context deadline, the shorter deadline wins.

Git repository operations, like WordPress install, update and inventory, run
as the tenant user only after its account passes the reserved-name and tenant
id floor checks. Clone and pull calls have a 5-minute local deadline; status
and deploy calls have a 30-second local deadline. Git stdout and stderr are capped, interactive prompts are disabled,
hooks and `core.fsmonitor` are disabled, and command-line config plus
`GIT_ALLOW_PROTOCOL` restrict transports to `https`, so tenant-controlled
repository settings cannot start a hook or an fsmonitor, or switch a validated
URL to `git`, `ssh`, `file`, or `ext`. Clone URLs with embedded credentials are rejected
rather than storing or echoing secrets through Git configuration and errors.
A configuration lookup with cancellation or cgroup cleanup errors stops the
operation; it is never treated as an absent remote.

## Network isolation (nftables)

Host bootstrap and the system provisioner configure the agent's `inet phpanel`
table:

- New inbound TCP and UDP traffic to tenant listeners is dropped. Every agent
  start replaces the input chain, in one `nft -f` transaction, with a single rule:
  `socket cgroupv2 level 1 "phpanel" ct state new counter drop comment
  "phpanel-tenant-listeners"`. A new inbound connection or datagram for a socket
  opened by any process below `/sys/fs/cgroup/phpanel` (runtimes, cron jobs
  and tenant commands) is dropped, for IPv4 and IPv6, from
  loopback, other tenants and remote hosts alike. Runtimes serve unix sockets,
  so nothing legitimate is lost; the agent's own listeners are outside that
  cgroup. Replies to connections a tenant opens are not new and pass. The rule
  names the level-1 base rather than tenant leaves because nft resolves the
  path to a cgroup id when the rule loads; the base is created before the rule
  and never removed, and leaves can be recreated freely. The per-uid input rule
  older agents added could never match (the input hook sees no socket owner on
  a new connection) and the flush removes it. Startup stops if the firewall
  cannot be installed or verified while system provisioning is enabled.
  Startup and `--validate-bootstrap` require the exact managed input chain,
  attached to the input hook, with no earlier verdict or extra match conditions.
  They also inspect the table flags separately: a dormant table disables its
  hooks even when its chain listing still shows the expected rule.
  A missing rule or a stale cgroup id fails both checks. The output chain's
  per-uid rules survive input-chain replacement, including a failed load.
  The agent must run in the host's initial cgroup namespace, as the shipped
  systemd unit does.
- Tenant database clients for SQL requests, imports, exports and backups run
  under the same tenant cgroup as runtimes and other tenant commands. Client
  meta-commands cannot start a listener outside that protection. Each client
  gets its own command child; cancellation and exit drain that child without
  killing the tenant runtime. A missing tenant cgroup refuses the command.
  Dedicated database cluster imports retain their restricted client mode and
  separate unprivileged account on nodes without tenant system provisioning.
- Tenant processes (PHP, cron, wp-cli, git) cannot reach link-local addresses
  (`169.254.0.0/16` and `fe80::/10`) or the EC2 IPv6 metadata endpoint
  (`fd00:ec2::254`), where cloud metadata services hand out instance
  credentials. Loopback and private ranges stay reachable for the tenant's
  databases and Redis.
- Tenant processes cannot open TCP connections to port 25 (SMTP), 8891
  (OpenDKIM milter), 11332 (rspamd milter proxy), 11333 or 11334 (rspamd
  scanner and controller), on loopback or any other host, over IPv4 or IPv6
  (`meta skuid <uid> tcp dport { ... } drop`, comment `phpanel-uid-<uid>-mail`).
  Postfix relays loopback mail with any sender and rspamd signs it when the
  envelope and From domains match, a direct
  delivery to a remote MX leaves from the node's address that every hosted
  domain's SPF lists, and the milter and rspamd protocols carry no
  authentication. Tenant applications must send through authenticated
  submission on 587 or 465 with a mailbox login. The `sendmail` binary uses
  no TCP and follows the local sender policy in
  [Outbound mail senders](#outbound-mail-senders). Root and
  the mail service accounts are not tenant uids and are unaffected. The ports
  are `platform.TenantBlockedTCPPorts`; a test checks them against the milter
  ports host bootstrap renders. Existing nodes get the rule on the next
  reconcile.
- Tenant processes cannot connect to the postsrsd 1.x tables on
  127.0.0.1 ports 10001 and 10002. These ports remain available on
  remote hosts. PostSRSd 2.x uses a socket in the Postfix spool at
  `phpanel-srs/srs`. Before each start, systemd restricts the directory
  to root and the Postfix group.
- Per-uid rules are applied during provisioning and removed during
  deprovisioning.
- Each per-uid rule is installed only when it is not already in its chain, so
  a reconcile pass over a converged node is a no-op. A failed chain inspection
  stops rule changes instead of treating unknown state as a missing rule.

### CSM firewall and the control channel

CSM ships its own nftables firewall. Its allowlists are written for a cPanel
host: `tcp_in` deliberately leaves out SSH, and nothing covers the DAV
listener, the database cluster ports or the panel's control channel. Both
chains drop by default and outbound TCP ends in `reject with tcp reset`, so a
firewall applied without those entries locks the operator out of SSH and
severs the agent's uplink: every heartbeat and event drain fails with
"connection refused" and the node goes silent while looking healthy locally.

`provisioners.security.csm_config.auto_response` is the single switch for
blocking, default `false`. When it is `true` the agent's
`10-phpanel-runtime.yaml` sets `firewall.enabled: true`, since without the
firewall no CSM block is enforced. When it is `false` the fragment leaves the
key out (it never writes `enabled: false`), so the main config decides, and
still declares every port below so an operator who enables the firewall by
hand does not cut the node off.

Operators must list their admin addresses in `csm_config.infra_ips` before
turning `auto_response` on. CSM blocks every SSH login from an address outside
`infra_ips`, including the logins it reads from the last hour of `auth.log`
when it first starts. The agent adds only the panel and control hosts, so
blocking would lock the operator out. While `csm_config.infra_ips` lists
nothing beyond those hosts, the agent treats `auto_response: true` as
`false`: the agent does not enable the firewall, `auto_response` stays in visibility mode, and
the agent logs a warning that names `csm_config.infra_ips`. Every entry must be
an IP address or CIDR range; anything else, or a range covering every address
(`0.0.0.0/0`, `::/0`, including IPv4-mapped equivalents), fails CSM bootstrap.
IPv4-mapped prefixes shorter than `/96` are rejected; use IPv4 notation instead.

The exemption must include a usable unicast address beyond the panel and
control addresses. Private operator networks count. Loopback, unspecified and
multicast entries do not. IPv4-mapped spellings of a panel
address are still panel addresses. Panel and control hostnames are resolved
with a shared five-second deadline; failed or empty resolution keeps
auto-response in dry run. Bootstrap repeats the check on every rewrite,
including when an operator exemption is removed. Deprecated settings cannot
activate blocking. The guard does not disable an operator-enabled firewall.

A database cluster member (`db_cluster.role: member`) needs more care:
keepalived elects the VIP owner over VRRP (IP protocol 112), which CSM's
chains drop by default, so a firewall that drops it leaves every member
claiming the VIP. With `auto_response: true` and an operator address in
`infra_ips`, a member turns the firewall on only when both hold:

- `csm capabilities` lists `firewall.protocol_allow.v1`, and
- the etcd config the cluster bootstrap wrote
  (`/etc/phpanel/etcd/etcd.conf.yml`) names every other member by IP address.
  Its `initial-cluster` is the full member list the panel pushed; the agent
  validates the full list and its own advertised endpoint before excluding
  itself. Equivalent IPv6 and IPv4-mapped addresses count as one address.
  Missing or duplicate member names, malformed URLs, hostnames and addresses
  that cannot identify another host prevent automatic firewall activation.

The fragment then allows VRRP from and to those peers with
`firewall.protocol_allow`, including in visibility mode: an operator may
keep the firewall enabled when `auto_response` is false. If a later capability
probe or peer discovery fails, the agent reports an error and leaves its
previous member firewall fragment unchanged. Restore those prerequisites
and retry bootstrap before changing the policy.

Without those prerequisites on a fresh member, the agent omits firewall
activation and VRRP rules. This does not disable an operator-enabled firewall;
do not enable it on a member without a policy that passes VRRP. Host bootstrap
runs before the panel pushes the cluster, so automatic activation normally
waits until the first agent start after that push. CSM applies IPv6 peers only
while `firewall.ipv6` is on.

The fragment declares:

- `tcp_in`: every port sshd listens on, the DAV port from `dav.listen` when
  `dav.enabled` is true, and on a database cluster member etcd (2379, 2380),
  HAProxy (5000, 5001), PostgreSQL (5432) and the Patroni REST API (8008).
  The SSH ports come from `sshd -T` (its `port` lines and the ports of its
  `listenaddress` lines), else from `/etc/ssh/sshd_config` and its `Include`
  drop-ins, else 22. The cluster ports are the bootstrap defaults; a cluster
  bootstrapped on other ports needs them in an operator fragment. On a member
  with verified VRRP support and peers, only HAProxy (5000, 5001) stays in `tcp_in`,
  since web nodes reach it through the VIP from addresses the member does not
  know. The other members reach every port through `firewall.infra_ips`
  instead. The agent adds no public accepts for etcd, PostgreSQL or the
  Patroni REST API; existing operator permissions still apply.
  `tcp_in` has no source scoping in CSM; `firewall.infra_ips` is the only
  per-source inbound rule, and unlike the top-level list it keeps CSM's
  alerts about those addresses.
- `tcp_out`: the port of `control.panel_endpoint`, explicit remote webhook and
  active verdict callback ports, and remote application Redis and draft IMAP
  ports when those services are enabled. Loopback destinations and Redis Unix
  sockets need no added egress. Without verified VRRP support and peers,
  a fresh member also declares the same cluster ports here. With both
  prerequisites it uses `tcp_out_allow`, one entry per peer for 2379-2380,
  5432 and 8008. These entries grant no access to other destinations, but
  existing operator permissions still apply. Web-node config has no DB VIP endpoint, and
  tenant database settings never name a host the agent sees, so the agent
  cannot tell that a web node uses a cluster VIP. Operators must declare the
  outbound HAProxy ports (normally 5000 and 5001) there when tenants connect
  to one.
- `required_tcp_out`: all the declared outbound ports again. CSM checks this
  list without adding permissions: `csm doctor` warns when the effective
  outbound policy drops a required port, including a separate IPv6 policy.

Ports are range-checked and rendered in canonical decimal form. CSM appends
sequences across the main config and `conf.d`, so these entries add to the
lists in `/etc/csm/csm.yaml`, and it applies `tcp_in` to IPv6 when `tcp6_in` is
empty. CSM fills a list from its built-in defaults only when no file sets the
key, so keep the packaged lists in the main config: if it omits `tcp_in`, the
fragment's entries become the whole inbound policy.

The panel reaches the agent's gRPC port through `infra_ips`, which the
fragment writes at the top level with both the panel HTTP host and the
control endpoint host, plus `csm_config.infra_ips`. This preserves access when
the public panel is behind a proxy and the control endpoint uses a private
address. CSM's firewall accepts every port inbound from the
union of top-level and `firewall.infra_ips`, and it suppresses alerts only for
the top-level list. Metrics scrapers and other management hosts belong there
too; the agent never opens the metrics port.

## Outbound mail senders

A tenant may send mail only from its own addresses. Postfix enforces the
envelope sender on every path a tenant can reach.

- **Authenticated submission.** `smtpd_sender_login_maps`
  (`/etc/phpanel/mail/sender_logins`) gives every domain a tenant owns, and
  each mailbox it keeps on a domain it no longer owns, to all of that
  tenant's mailbox logins. Submission (587) and smtps (465) run
  `reject_sender_login_mismatch`, so a login may use any address of its own
  tenant and nothing else: a `MAIL FROM` on another tenant's domain, or on a
  domain nobody hosts, gets `553 5.7.1 Sender address rejected: not owned by
  user`. The port 25 listener runs `reject_authenticated_sender_login_mismatch`,
  which covers a client that authenticates there and leaves mail from other
  servers alone. It offers AUTH only after STARTTLS (`smtpd_tls_auth_only`),
  so no password crosses port 25 in clear text. A domain belongs to one tenant: a second tenant's claim fails
  that tenant's mail pass before any of its fragments change, like a
  duplicate mailbox. This also applies when either tenant has only
  forwarders, even though that tenant has no SMTP login.
- **Local sendmail.** On Postfix 3.6 and newer `local_login_sender_maps`
  limits the envelope sender postdrop accepts. `root` and `postfix` may use
  any sender. A tenant with a mailbox or forwarder on the node may use its
  bare username (cron output) and addresses on its own domains
  (`/etc/phpanel/mail/login_senders`). Every other account is refused, tenants
  without mail on the node included, as are system accounts such as
  `www-data` and the legacy `vmail` user. Bootstrap logs a warning and leaves
  sendmail unrestricted on an older Postfix (RHEL 9 ships 3.5); rspamd then
  signs no local mail (`sign_local = false`), since any local account could
  choose a hosted domain as envelope and From.
- **Sieve.** Dovecot's LMTP runs sendmail as root, so
  `local_login_sender_maps` does not cover Sieve mail; Dovecot sets its
  envelope sender instead. Redirects, vacation replies and notifications use
  the mailbox address for nonempty envelope senders. Vacation ignores the
  original recipient, which can come from client-supplied `ORCPT`, also when
  earlier config enables it. The managed empty `sieve_user_email` clears
  earlier alias settings, which could otherwise select a foreign sender
  for vacation replies. Empty values are valid on both Dovecot versions;
  login templates fail address validation on 2.4. Scripts can list aliases
  with vacation's `:addresses` without changing the envelope sender.
  Redirects would otherwise retain the original sender,
  and notifications could use the script's `:from`. Both can carry a forged
  From that matches that envelope and get signed for the forged domain.
  Redirects and notifications retain an incoming null envelope sender;
  rspamd does not sign those messages. Vacation does not reply to them.

## Forwarded mail (SRS)

A forwarder or catch-all relays mail from other servers. Kept as it is, the
original envelope sender fails SPF at the receiver, since the node is not
in that domain's SPF record. On the Debian family bootstrap installs the
distro `postsrsd` (1.x on Debian 13 and Ubuntu 24.04, 2.x on Ubuntu 26.04)
and configures it with the node hostname (`postconf -h myhostname`) as the
SRS domain. A relayed message from `alice@example.org` leaves with a sender
such as `SRS0=HHHH=TT=example.org=alice@<hostname>`.

- Senders in `/etc/phpanel/mail/srs_exclude` are not rewritten: every domain
  of a tenant with a mailbox or forwarder, remote-routed ones included, and
  each kept address. Their mail keeps its envelope and its SPF and DKIM
  alignment. Sieve redirects already use the mailbox address and are not
  rewritten either.
- A bounce to an SRS address is accepted at RCPT and goes back to the
  original sender. An address with a wrong signature is refused with 550.
  SRS addresses are valid for 21 days.
- Mail delivered to a mailbox on the node gets the original sender back
  (`lmtp_generic_maps`), so only mail that leaves over SMTP carries SRS.
- The node does not re-sign forwarded mail; the original DKIM signature
  carries DMARC alignment when it survives.

The agent owns `sender_canonical_maps`, `sender_canonical_classes`,
`recipient_canonical_maps`, `recipient_canonical_classes` and
`lmtp_generic_maps` in `main.cf`. Bootstrap checks that postsrsd rewrites
a sender to the node hostname and restores the original address. If setup
or either lookup fails, bootstrap removes the settings and logs a warning.
Forwarded mail then keeps its original sender. Bootstrap retries an
interrupted service update on the next start. While the settings are active,
bootstrap validation checks that `postsrsd` is enabled and running. Systemd
restarts it on failure. Postfix defers inbound mail during that outage.
RHEL nodes run without SRS.

The secret that signs SRS addresses is `/etc/postsrsd.secret` (`0600 root`,
the path the distro AppArmor profile allows). Bootstrap keeps an existing
secret and creates one only when it is missing or empty. It refuses links,
unexpected owners, oversized files and malformed primary keys. Anyone who reads it
can relay mail through the node. For the SRS domain to pass SPF, publish
`v=spf1 a -all` (or the node addresses) on the node hostname; the panel's
preflight warns when that record is missing. Bounces return to the node
that forwarded the message, so a tenant moved to another node needs no
secret transfer. Keep a retired node's hostname and secret reachable for
21 days, and copy `/etc/postsrsd.secret` to a node rebuilt under the same
hostname.

rspamd signs outbound DKIM on every mail node, whether or not spam filtering
is on; OpenDKIM only verifies inbound signatures. `dkim_signing` signs a
message only when all of these hold:

- it comes from a SASL-authenticated session or from the host itself
  (rspamd's `local_addrs` is replaced with `127.0.0.0/8` and `::1`; the
  default also trusts private networks),
- the header From domain equals the envelope sender domain, which Postfix
  has already bound to the tenant, and for a session also the login's
  domain,
- the envelope sender is not null, and
- the domain, compared exactly, has a key in the provisioner's key map.

A mailbox login therefore gets its own domain's signature only. Mail with a
header From on another domain is delivered unsigned, also when it is another
domain of the same tenant. Local sendmail is signed under the same envelope
rule, which is why `local_login_sender_maps` refuses every account without
mail on the node. Unauthenticated SMTP from loopback, which root and system
mail such as CSM alerts use, is local too and can be signed for any hosted
domain whose envelope and From match; tenant processes must not reach port 25
or the milter ports on loopback.

Tenant PHP in nsjail cannot reach the Postfix spool, so it cannot use
sendmail; tenant code outside a jail (cron jobs, a direct-launch runtime)
follows the sendmail policy above. Tenant applications send through
authenticated submission with one of the tenant's mailbox logins, or through
an outside relay. A tenant without a mailbox cannot authenticate to
submission. A forwarder-only tenant can still use local sendmail.

Postfix delivers to commands and files only from the root-owned aliases file
(`allow_mail_to_commands` and `allow_mail_to_files` are `alias`, reapplied at
every agent start). A `|command` or file path in a tenant's `~/.forward`
bounces with `mail to command is restricted` or `mail to file is restricted`:
Postfix's local delivery would run it as the tenant but outside the tenant's
cgroup and jail, so the tenant's limits, suspension and the tenant listener
drop rule (see Network isolation) would not apply.

## Mailbox suspension

`EmailAccount` carries three independent flags. Each withdraws one part of a
mailbox's service and clearing it restores that part; stored mail is never
touched.

- **`login_suspended`.** The mailbox's Dovecot passwd-file row carries the
  `nologin` passdb field. Dovecot's login processes then refuse IMAP and POP3
  after a correct password (`NO [CONTACTADMIN] Login disabled for this
  user`), master-user logins for webmail drafts included; a wrong password
  still answers as a wrong password. Dovecot's auth service answers such a
  request with OK and the field, and leaves refusing it to the client. The
  DAV verifier refuses it, bare (2.3) or as `nologin=` (2.4). Postfix SASL
  ignores it, so SMTP AUTH still succeeds and the login gets a row in
  `/etc/phpanel/mail/suspended_logins`, which `check_sasl_access` reads
  first in `smtpd_sender_restrictions` on port 25, submission and smtps:
  every `MAIL FROM`, the null sender included, gets `550 5.7.1`. Delivery is
  unchanged. Open Dovecot sessions are kicked (`doveadm kick`) after Dovecot
  has the new row; a pending marker retries a failed kick on the next pass.
- **`incoming_suspended`.** The address gets a row in
  `/etc/phpanel/mail/suspended_recipients`, which `check_recipient_access`
  reads in `smtpd_recipient_restrictions` on port 25 and, ahead of
  `permit_sasl_authenticated`, on submission and smtps: `RCPT TO` gets
  `550 5.2.1`. Postfix checks only the original recipient there, so
  forwarding into the mailbox is withdrawn when the aggregate maps are
  rebuilt, across every tenant on the node: its address leaves every
  forwarder's destinations, a forwarder left with none is refused at `RCPT`
  the same way, and a catch-all left with none is dropped, so its domain's
  unknown addresses get `550 5.1.1`. This repeats through chains of
  forwarders. A forwarder into a tagged address (`in+tag@`, by Postfix's
  `recipient_delimiter`) that has no row of its own, or into an address only
  a dropped catch-all took, is withdrawn too, so nothing is accepted and
  bounced later. Postfix's recipient access and sender login lookups fall
  back from `in+own@` to `in@`, so an address with its own mailbox or
  forwarder gets a `DUNNO` recipient row, and its domain's sender row when
  the base address has an exact one; `check_sasl_access` matches logins
  exactly. Extensions are split as Postfix splits them: never for
  `postmaster`, `MAILER-DAEMON` or the double-bounce sender, nor, with `-`
  among the delimiters and `owner_request_special` on, for `owner-*` and
  `*-request`. The rebuild reads `recipient_delimiter`,
  `owner_request_special` and `double_bounce_sender` with `postconf` and
  fails, to be retried, when it cannot. `/etc/phpanel/mail/suspended_transport`,
  which bootstrap puts first in `transport_maps` ahead of any operator
  tables, gives the mailbox the `error` transport as a backstop: any delivery
  that still reaches it, local sendmail or an alias extension Postfix
  propagates included, is refused (`5.2.1`), and smtpd refuses the address
  at `RCPT` too. A separate tagged mailbox gets a `:` row there, which keeps
  its normal delivery.
- **`outgoing_suspended`.** The login gets a `suspended_logins` row, and
  `sender_logins` gives the address to that login alone, so no other login
  of the tenant may use it as envelope sender (`553 5.7.1`). The managed
  Sieve scripts leave out the vacation reply and redirect filters, since
  Dovecot's LMTP sends those as root, outside the sender maps; the mailbox
  still receives and logs in.

Mail the tenant's Linux account hands to sendmail (cron, a direct-launch
runtime) skips smtpd. Delivery into an incoming-suspended mailbox bounces back
to its sender through the transport backstop, but its `login_senders` row
covers whole domains, so it can still use an outgoing-suspended address as
sender. Unauthenticated mail from other servers with an outgoing-suspended
address as sender is not refused either.

Host bootstrap seeds and compiles the three maps with the other hash maps
before Postfix reads them, and `--validate-bootstrap` fails a host whose
`main.cf` does not consult them. Bootstrap warns when an operator moved the
transport table behind their own tables.

## DNS zone transfers (port 853)

Transfers and NOTIFY between DNS cluster nodes use TLS on TCP 853 with TSIG
(hmac-sha256) and the peer's public key pin, from and to exact entered
addresses. Plain port 53 transfers are refused.

CSM admits 853 only from cluster peers (fragment
`/etc/csm/conf.d/20-phpanel-dns-cluster.yaml`). Port 853 in global `tcp_in`, a
wider trusted CIDR, a disabled firewall, or IPv6 filtering off on a node with
an IPv6 address blocks activation; single trusted hosts are listed as
warnings. If enforcement disappears later the node reports degraded, and
certificate issuance for panel-hosted domains waits until it is repaired.

## Secret handling

- **Database passwords in desired state** are retained in the agent bbolt state
  so database browsing, password rotations, and grants-only database-user
  updates continue to converge after an agent restart. The state file is local
  to the agent host and should remain mode `0600`; desired-state diffs compare
  password digests rather than plaintext values.
- **Sealed state secrets** (ACME account keys, backup settings, the Dovecot
  master credential, shared-database and Redis ACL passwords, and the DNS
  cluster snapshots that carry TSIG secrets) are encrypted
  with AES-256-GCM under one data key. The data key is stored wrapped by a key
  derived with HKDF-SHA256 from the state key file (`state.key_path`, default
  `/etc/phpanel/state.key`): 32 random bytes the agent creates once with mode
  `0600` and never rotates. The agent TLS key takes no part, so certificate
  renewal and re-registration leave sealed secrets readable. `/etc/machine-id`
  is not mixed in either: it is not secret, and binding to it would lose the
  data key when an image is re-sealed or a host is rebuilt. A copy of the
  state database or its snapshot without the key file does not expose the
  secrets. When the data key cannot be unwrapped the agent does not replace
  it; it reports `state_key_unavailable` and keeps the features that need it
  disabled (see [Backups and restore](backups-restore.md#state-key)). Redis
  is then withheld from new app installs, since the per-tenant ACL user
  cannot be provisioned. Migrated databases retain the legacy wrapping for
  rollback: the original agent identity key and machine ID can also decrypt
  them, so protect backups of that material as well. An incomplete migration
  pauses identity setup and retries without replacing either key. Only the
  operator can discard a data key lost with a replaced agent key, offline,
  with `phpanel-agent-tool reset-state-key --discard-secrets`; it keeps a copy
  of the previous database (see
  [Backups and restore](backups-restore.md#resetting-a-lost-data-key)).
- **Dovecot webmail master credentials** are generated on the agent host and
  sealed with the same AES-256-GCM state encryptor. Only the SHA512-CRYPT hash
  is rendered to Dovecot's `master-users` file, with group-readable access
  limited to the `dovecot` group. Manual rotation/removal through
  `phpanel-agent-tool` writes a JSON audit line to
  `/var/log/phpanel-agent/agent-tool-audit.log`.
- **App manifest file templates** are created mode `0600` before the completed
  app tree is assigned to the tenant. Templates may render database, Redis, or
  user-supplied credentials, so they are never made readable to other local
  tenants; public assets come from the verified application archive instead.
- **Maildir migration recovery** through
  `phpanel-agent-tool unblock-maildir-migrating` writes a JSON audit line to
  `/var/log/phpanel-agent/maildir-unblock.log` for the plan and each apply
  step. Apply mode requires an absolute archive root outside the tenant home
  before it removes any `Maildir.migrating` tree. The plan and every apply
  step reach the tenant's mail through `internal/tenantfs` descriptors: apply
  holds each mailbox directory open from archive to removal, files are
  compared, archived and merged through no-follow, non-blocking opens with
  reads bounded to each opened file's size. Changed source files fail the
  operation. Exclusive copies are staged inside an agent-owned 0700 directory
  held open until publication, so a tenant cannot substitute the temporary
  source entry. Files are linked in only where nothing exists yet with owner,
  mode and nanosecond modification time set through their own descriptors,
  and directories get their owner and mode the same way. Before retiring a
  migrating tree, the tool verifies the planned mailbox and Maildir identities
  and checks its contents against both completed copies. Stop tenant mail
  writers during recovery: these checks detect changes but do not lock out
  concurrent tenant filesystem operations.
- **Bootstrap tokens** are single-use and removed from the config file after successful registration.

## Update verification

The agent self-updates: it polls a release URL via `internal/update.UpdateService.Check()` on a configurable interval, decides whether to upgrade based on its own version compare, and verifies before swapping the binary. The panel does **not** push updates and does not gate them — it only knows about new versions through the heartbeat's `agent_version` field for fleet visibility.

Verification steps before installation:

1. **GPG signature** — the binary must be signed by a trusted key.
2. **SHA-256 checksum** — integrity verification against the expected hash.
3. **Self-test** — the new binary is executed with `--self-test` to verify it starts correctly before replacing the current binary.
4. **Rollback** — if the new binary fails to start after replacement, systemd activates the rollback unit to restore the previous version.

Operators who want to roll out a fleet upgrade in lock-step (rather than letting each agent pick the new version up on its next poll) can stage the release behind a feature flag in the release manifest the agents fetch.
