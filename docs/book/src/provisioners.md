# Provisioners

Provisioners are the core abstraction for managing services on the host. Each provisioner implements the `Provisioner` interface:

```go
type Provisioner interface {
    Name() string
    Provision(ctx context.Context, info *TenantInfo) error
    Deprovision(ctx context.Context, info *TenantInfo) error
    Suspend(ctx context.Context, info *TenantInfo) error
    Resume(ctx context.Context, info *TenantInfo) error
    Validate(ctx context.Context, info *TenantInfo) error
}
```

All operations are **idempotent** — calling `Provision()` with the same state twice is safe and produces no changes.

The orchestrator runs provisioners in dependency order: **system → cron → runtime → web → dns → ssl → db → mail**. Tenant deletion runs the chain in reverse, except that web runs before ssl: **mail → db → dns → web → ssl → runtime → cron → system**. Nothing is torn down while a later-stage resource still depends on it: the Linux user outlives the runtime processes and web configs that reference it, and the TLS vhosts are gone before ssl deletes the certificate files they name, which would otherwise fail `nginx -t` for every other tenant in between.

A failing provisioner does not stop the chain, with one exception. When the system stage fails for a tenant during provision or resume, the tenant has no verified Linux account, so the stages that act as that account (cron, runtime, web, ssl, mail) are skipped for that tenant and reported as failed rows naming the system error. dns and db still converge, and other tenants are unaffected. An identity refusal from a later stage also skips subsequent account stages: a web-only host validates both IDs before changing logs, group access, or logrotate, and a failed lookup or floor check prevents SSL and mail from applying. Suspend still withdraws service without an account, but only verified accounts receive nginx group access and logrotate policy. Delete keeps reverse order and checks account ownership before mail can remove home files; independent cleanup of agent-owned cron, runtime, web, and SSL state still runs if that check fails.

For a new suspended tenant the agent prepares the system account, DNS and
databases. It applies the suspended site and mail settings directly. It never
starts a runtime or schedules jobs. If setup fails, retries include creation.

Suspended tenants and status changes apply the same resource removals as provisioning. Domain and subdomain vhosts are withdrawn in the validated nginx change. Domain zones and domain certificate directories are removed, and database objects are dropped. SSL cleanup runs only after the web stage succeeds. A rejected nginx change restores removed vhosts and keeps their certificates. Invalid certificate removal names leave certificate files and issuance retry state unchanged. A change releases database admissions only when every required provisioner succeeds. On partial ApplyChange failure, desired state is saved and existing admissions remain held.

A failed ApplyChange also records, per tenant, that the change is incomplete and which domains, subdomains, databases, database users and cron jobs it still had to remove. Retry records survive a restart and contain no credentials.
The agent uses them as follows.

- Sending the same change again runs the provisioners again instead of reporting success for an empty difference. An unfinished resume runs as a resume.
- A repeated delete of a recorded resource removes it and reports the real result.
- After a successful reconciliation the agent retries the recorded removals in a separate pass. A removal that keeps failing is reported as a failed reconcile for that tenant and does not block its other changes.
- Deleting the account removes the recorded resources with it.

A site transfer waits for the previous account. Full sync withdraws the
old site before publishing it for the new account. The agent cancels stale
removals before publishing the site, even if another account later fails to sync.
Unreadable retry records stay on disk and fail reconciliation for the affected
account. Mailbox removals are tracked separately, see [Mail](#mail).

Older agents could list one site under two accounts. Both accounts can still
change, but a new account cannot claim the site while either keeps it. The
agent serializes withdrawals and reapplies the remaining account even if its
settings are unchanged. This restores the site after an interrupted sync.
An account marked for deletion does not count as a remaining owner.

Databases and logins awaiting removal remain reserved. Imports cannot use
a pending removal as evidence of ownership. A login that still owns another
database remains available. When a database returns with a different owner,
the agent retains the previous grant information through failures and
suspension so it can revoke the former owner's access.

## System

**Package:** `internal/provisioner/system/`

Creates and manages the Linux environment for each tenant:

- **User/group creation** — dedicated Linux user per tenant. Reserved system names are refused, the resolved uid/gid must clear the tenant id floor (`UID_MIN`/`GID_MIN` from `/etc/login.defs`, default 1000), and an existing same-named group is adopted only when its gid clears the floor. See [Tenant accounts](security.md#tenant-accounts).
- **Managed accounts only.** An existing account is provisioned, suspended, resumed, or deleted only after the agent proves it created it for this tenant (persisted identity with a matching home, or the managed account marker). Suspend and resume hand the verified uid/gid to the later stages just as provision does.
- **Home directory** — creates and sets permissions on `/home/<username>`. Reconciliation recreates a missing home through its existing, trusted parent and repairs home ownership, including after interrupted creation. Recovery requests mode `0750` subject to the agent's umask; existing directory modes and contents are preserved.
- **Standard subdirectories**: creates `public_html` and `logs` inside the home on every provision and chowns them to the tenant. Both are reached through a handle on the home without following symbolic links. If the tenant replaced either one with a link or a file, the agent refuses it and logs a warning, and the rest of the provision continues.
- **nftables rules** — per-tenant output rules that refuse IPv4 and IPv6 link-local addresses, the EC2 IPv6 metadata endpoint, and TCP ports 25, 8891, 11332, 11333 and 11334 on any host (tenant applications send mail through `sendmail` or authenticated submission). Tenant listeners are refused by one cgroup rule host bootstrap loads; see [Network isolation](security.md#network-isolation-nftables).
- **cgroups v2** — creates `/sys/fs/cgroup/phpanel/tenant-<username>` and writes its limits (CPU, memory, I/O, PIDs) for every tenant, including static-runtime tenants that the runtime stage never sees, because `phpanel-cgexec` attaches every tenant's cron jobs to it and refuses to run a job without it. A failure to create it fails the stage. Resume recreates it after a reboot. A CPU, memory, PIDs or I/O limit of zero means unlimited and writes `max`, so removing a cap from a plan clears it. An existing I/O control that rejects a write fails the stage, including when clearing a cap.
- **Disk quotas** — applies `DiskQuotaBytes` through the selected quota backend (see below). Non-fatal on error; the reconciler retries.
- **Change reporting** — the nftables rule and the quota cap both survive
  across reconcile ticks, so both are read back before they are applied:
  `nft list chain` for the per-uid rule, `zfs get refquota` or
  `LC_ALL=C repquota -uv -O csv` for the cap. The VFS read-back maps columns
  by header name and treats unresolved numeric uid rows as unknown; all four
  limits are compared, including the managed block-soft value of zero. Only a
  rule that was installed or a cap that actually differed counts as drift. A
  backend that cannot read the current cap applies it and reports a change,
  which is the safe direction.

On **deprovision**: removes user, group (including the private group `userdel` keeps because the web server user is a member), cgroup, firewall rules, and the per-tenant quota container (the ZFS dataset is destroyed; on VFS there is nothing to remove). On **suspend**: disables the user account and drops firewall rules.

If private-group removal fails after the account is deleted, teardown retains the
persisted identity and retries group cleanup. It only removes the same-named
group whose GID still matches that identity. Failed or malformed account lookups
stop deletion; an absent account does not reach `userdel`.

### Disk quota backends

The quota mechanism is selected once at startup from the filesystem backing `tenants.home_base` (`internal/quota`). It is orthogonal to the Debian/RHEL platform split — ZFS runs on either.

- **VFS** (ext4, xfs) — the Linux quota subsystem. Host bootstrap loads the `quota_v2` format module (installing `linux-modules-extra-<kernel>` on Ubuntu kernels that keep it there), enables `usrquota` and runs `quotacheck`/`quotaon`; per-tenant caps are applied with `setquota -u`, and usage is read with `repquota`. Both target the filesystem that *contains* the home base rather than the home base path: on a single-disk host `/home` is a directory on `/`, and repquota rejects a path that is not a mount point. Because a root-filesystem report also contains unrelated Unix accounts, usage events are emitted only for persisted tenant identities whose current UID, GID, and home still match. Existing accounts must match that identity or the agent-managed account marker and expected home before adoption. I/O bandwidth limits are enforced via the cgroup v2 `io.max` controller on the whole disk holding the tenant home; a home on a partition is limited on its parent disk, since `io.max` rejects partitions.
- **ZFS** - dataset-per-tenant. Each tenant home is its own dataset (`<home_dataset>/<tenant>`) created before the user, repaired after UID/GID lookup, carrying `refquota` as the hard cap and `snapdir=hidden`. Each provision reads those properties and sets only one that drifted, because a `mountpoint` set remounts the dataset and fails while the tenant's runtime has files open. Existing datasets must also be mounted before ownership repair or later provisioning. An unmounted dataset is mounted explicitly; unreadable properties or a failed mount stop provisioning. `refquota` enforces synchronously, excludes snapshots from the tenant's visible cap, and gives exact usage via `zfs list`. The dataset and the empty mountpoint it leaves are removed on deprovision. Cleanup validates the home path before destroying the dataset and refuses to remove files, symlinks, or nonempty directories in place of the mountpoint. The parent dataset is auto-detected from the home-base mount source, so no extra configuration is required. Note: cgroup `io.max` per-tenant I/O limits do **not** apply on ZFS (I/O is buffered in the ARC and issued by ZFS kernel threads outside the tenant cgroup). For ZFS hosts an opt-in soft throttle is available instead (see below).

Device-mapper/LVM and md RAID volumes keep their own block-device identity;
resolution does not descend to their physical members. If the home cannot be
statted or sysfs cannot resolve a valid device (including when `/sys` is absent),
`io.max` is left unchanged while the other cgroup limits are applied.

### Soft I/O throttle (ZFS)

`runtimes.io_throttle` is a filesystem-independent, opt-in (default-off), Linux-only control for hosts where cgroup `io.max` cannot bite (notably ZFS). An eBPF program attached to the read/write syscall-exit tracepoints charges each tenant's logical I/O to its cgroup and ancestor counters during each syscall, so completed command cgroups remain accounted for between samples; a control loop freezes an over-budget tenant's cgroup (`cgroup.freeze`) for a bounded slice of each window to duty-cycle it back toward its `io_read_bps` / `io_write_bps` budget. It is a soft, best-effort control: coarse, latency-bursty, leaky on write bursts, and measured in logical (syscall-layer) rather than physical disk bytes. A tenant is never frozen for more than `max_fraction` of a window or `max_freeze`, and the agent guarantees no tenant is left frozen on shutdown, panic, or a prior crash. On a kernel without eBPF or the cgroup freezer the agent logs and disables it. Design: `docs/design/w2-soft-io-throttle.md`. Hard per-tenant I/O caps on ZFS still require a per-tenant block device (zvol or loopback image) and remain out of scope.

## Runtime

**Package:** `internal/provisioner/runtime/`

Manages application sandboxes and process supervision:

- **nsjail sandboxing** (Linux) — PID, mount, UTS, IPC namespaces + seccomp + cgroups v2. Each tenant process runs in its own sandbox. Wall-clock and cumulative CPU-time limits are disabled for long-running runtimes; CPU bandwidth remains enforced by the tenant cgroup. nsjail's own file size, address space and open file caps (1 MiB, 4 GiB, 32 files) are lifted too: the file limit follows the disk quota, memory the tenant cgroup, and open files the host's hard limit. The jail's read-only `/dev` tmpfs is mode 755: the tmpfs default 1777 made the kernel refuse every `O_CREAT` open of `/dev/null` (`fopen("/dev/null", "w")`, shell `> /dev/null`) by the tenant. Existing jail configs are updated on the next reconcile, restarting each affected pool once. Unchanged pools keep running on subsequent passes.
- **Direct launcher** (macOS, or Linux without nsjail): no jail; a root agent runs the runtime as the tenant's uid and gid or refuses the launch.
- **Process supervision** — starts, monitors, and restarts runtime processes with exponential backoff from 1 to 60 seconds. After five failures in a row the supervisor reports the runtime degraded and stops restarting it until the next reconcile pass. A run that stays up for 60 seconds or more starts a new count.
- **Config rendering** — generates runtime-specific configs (PHP-FPM pool, gunicorn, node) from templates.
- **Health checks**: the runtime must answer a protocol probe on its socket (FastCGI for php-fpm, HTTP otherwise), and the socket must still be the one the agent bound.
- **Socket isolation**: the agent binds each pool's socket in `<socket_dir>/<username>/` (agent-owned `0710`, tenant group) and passes the listener to the runtime; no socket directory is mounted into a jail. See [Socket isolation](runtimes.md#socket-isolation).

**Supported runtimes:**

| Runtime | Process | Config template |
|---------|---------|----------------|
| PHP | php-fpm (one pool per PHP version in use — MultiPHP) | `php-fpm-pool.conf.tmpl` |
| Python | gunicorn | `gunicorn.conf.tmpl` |
| Node.js | node | `node.conf.tmpl` |
| Static | (none — nginx serves directly) | — |

Runtime definitions are loaded from `configs/runtimes/`.

**Per-domain PHP (MultiPHP).** A PHP tenant runs one php-fpm pool per
distinct PHP version its vhosts resolve to. `Domain.php_version` overrides
the tenant default per domain; subdomains follow their parent domain
(longest-suffix match on the FQDN). The default-version pool keeps the
historical `<username>.sock`, `<username>.conf` and `[<username>]` pool
names; override pools use `<username>.php-<version>.sock`,
`php-<version>.conf` and `[<username>.php-<version>]` (the dot separator
sits outside the username alphabet, so pool names can never collide with
another tenant's). The plan's `max_entry_procs` budget (default 10 when
unset) is split across the tenant's pools; a desired pool count larger than
that budget is rejected instead of exceeding the ceiling. The tenant cgroup
`pids.max` remains the aggregate process cap. Pools whose version is no
longer referenced are stopped and their conf, jail, and socket files removed.
When a default-version change transfers the unsuffixed paths between pools,
all previous owners stop and their socket inodes are unlinked before any
replacement starts.
Each pool has its own jail config so version-specific seccomp profiles cannot
bleed across pools. A pool whose launch spec, generated files, and jail config
are unchanged is left running — reconcile passes do not restart healthy
runtimes.

## Web (Nginx)

**Package:** `internal/provisioner/web/nginx/`

Generates and manages nginx virtual host configurations:

- **Vhost generation**: per-domain nginx config with proxy pass to the runtime socket in the tenant's private socket directory, resolved through the same helper the runtime provisioner binds with. Compatibility socket links survive reloads so draining workers can still use old paths; runtime teardown removes them.
- **Rate limiting** — configurable request rate limits per tenant.
- **Redirects**: renders tenant-managed HTTP redirects from `Domain.redirects` as nginx `return` rules after validating source paths and `http`/`https` targets. A whole-site redirect (source `/` keeping the path) takes the place of the root location, since a second `location /` fails `nginx -t`; ACME challenges and protected directories keep their own longer prefixes.
- **Custom error pages**: writes tenant-managed HTML for 403/404/500 from `Domain.error_pages` into a collision-resistant internal per-domain directory under the agent config tree and points nginx `error_page` at it. The serving `location` is marked `internal` so the files are only reachable through an error-page redirect, and `fastcgi_intercept_errors`/`proxy_intercept_errors` are enabled so upstream 500s are replaced too. Empty content clears an override; unsupported status codes, invalid UTF-8, and bodies over 64 KiB are rejected before current files are replaced. Page and protected-directory `htpasswd` files are replaced by rename when their content or access permissions change, and pages for cleared codes are removed, so nginx never finds one missing or half written.
- **Per-domain WAF** — renders `modsecurity on` + a per-domain rules file (engine mode + OWASP CRS + the vendored CSM rule pack) for domains with `waf_mode` on/detect; subdomains follow their parent. Domain names and WAF readiness are preflighted before mutation, and rule/vhost files are installed atomically without following destination symlinks. Web and SSL vhost mutations plus renewal reloads are serialized; certificate activation verifies that the exact requested rules file already converged. Fails closed when the host WAF base is missing. See [Web Application Firewall](waf.md).
- **Page cache**: for PHP domains with `page_cache` set and a plan with cache space, adds nginx `fastcgi_cache` to the PHP location, declares a per-account zone under `/var/cache/nginx/phpanel/` and skips logged-in, cart and session traffic; subdomains follow their parent. See [Page Cache](page-cache.md).
- **Site controls** — renders tenant-managed hotlink protection, IP allow/deny rules, and directory listing mode from the domain state. Hotlink hosts, redirect targets, extensions, and IP/CIDR rules are validated before writing nginx config; ACME challenges and PHP dotfile protections keep precedence over tenant rules.
- **Protected directories**: authenticates requests while retaining the site's PHP, dotfile and hotlink handlers within protected paths. Authentication does not turn PHP scripts or hidden configuration files into downloadable static content. HTTP and HTTPS use the same handlers. The `htpasswd` files are root-owned `0640` in the tenant's group, in a `0750` directory per tenant: nginx workers read them through the web server user's membership in that group, and other tenants cannot read them. The agent checks both directories before writing and restores traversal for nginx. After a successful suspension reload, it removes unused password files. Resuming the site recreates them from desired state.
  Realms must be valid UTF-8 and cannot contain `$` or control characters, even
  at either end. Surrounding spaces are trimmed; a blank realm uses
  `Protected Area`. The value `off` is rejected because nginx would disable
  authentication. Quotes, backslashes and Unicode text are preserved in the
  authentication prompt. The encoded nginx argument must fit its parser buffer.
  Invalid realms fail before active site files change.
- **Location conflicts**: Duplicate exact or prefix locations are rejected, including duplicates across redirects, protected directories and directory index rules. Repeated protection of `/` is also rejected. Tenant locations at or below `/.well-known/acme-challenge` or `/__phpanel_errors` are reserved. The web pass renders every domain and subdomain before changing any files. A rejected render leaves active vhosts, credentials and error pages unchanged. Correct the conflicting settings and retry provisioning.
- **Per-directory index rules** — `Domain.directory_index_rules` overrides the whole-site listing mode for individual path prefixes. Each rule renders as a plain-prefix `location` (deliberately not `^~`) carrying `autoindex on` (`enabled`) or `autoindex off` (`disabled`); `enabled` also suppresses the front-controller fallback so a directory with no index file is listed. Because the location is a plain prefix, nginx still consults the server-level regex locations and they keep precedence: PHP FastCGI, the dotfile deny, and the hotlink gate all continue to apply inside the override subtree, so `.php` keeps executing through the same handler the rest of the site uses and `.env` stays blocked. The override block itself only adds `autoindex` plus the directory fallback. Paths are normalised, checked for unsafe nginx characters, confined to the document root, and rejected when they cover ACME challenges, the internal error-page path, or a protected directory.
- **Document roots and server names**: a document root is either tenant-relative (resolved under the tenant home; empty means `public_html`) or an absolute path that already sits below the tenant home. A root that resolves to the home itself or outside it, contains a `..` segment, or carries whitespace, control characters, or nginx syntax characters (`; { } ' " # $ \`) is rejected. The domain name and every server alias must be plain hostnames; wildcard aliases are not supported. Aliases support the full 253-byte DNS name (plus an optional trailing dot); primary names must also fit the generated `.conf` filename. These checks run before any vhost, log dir, or SELinux label changes, so one bad value fails the whole tenant pass and leaves the last known-good vhosts in place. The same resolver feeds the PHP-FPM pool `chdir` and the ACME HTTP-01 webroot, so none of them can point outside the home.
- **Symlink guard**: every tenant vhost sets `disable_symlinks if_not_owner from=<tenant home>` at server level, so nginx serves a symbolic link only when the link and its target have the same owner. A link to another tenant's or the host's files is refused (`403`, or `404` / the front controller through `try_files`); links a tenant makes to its own files keep working. The SSL provisioner renders the same template, and suspended vhosts carry the guard too. See [Symbolic links in document roots](security.md#symbolic-links-in-document-roots).
- **SELinux labels (RHEL)**: labels the tenant log dir `httpd_log_t` and each document root and error page dir `httpd_sys_content_t` on every pass with `chcon -h -R -P`. Document roots are opened from the tenant home without following links before any `chcon` runs and reach `chcon` as an open descriptor, never as a path; a link at any component below the home fails the pass. See [SELinux labels on RHEL](security.md#selinux-labels-on-rhel).
- **Dedicated addresses**: every server block of an account with dedicated addresses also listens on them, and the account's default domain is `default_server` there, so a request for the bare address reaches its site. See [Dedicated addresses](#dedicated-addresses).
- **TLS activation** — enables HTTPS when certificates are available (coordinates with SSL provisioner).
- **HTTP/2 on TLS vhosts**: after host bootstrap the agent reads the installed release with `nginx -v`, including on development hosts without a detected platform. nginx 1.25.1 and newer get the standalone `http2 on;` directive. Older releases, such as the 1.24.0 that Ubuntu 24.04 ships, reject that directive and fail `nginx -t` for the whole host, so they get the `listen 443 ssl http2;` parameter. Tenant, subdomain, suspended and MTA-STS server blocks all follow the detected form. When the release cannot be read, the agent logs a warning and uses the listen parameter accepted by both old and new HTTP/2-capable nginx releases.
- **Long server names**: host bootstrap installs `/etc/nginx/conf.d/phpanel-server-names-hash.conf`
  with `server_names_hash_bucket_size 512;`. Vhosts with hotlink protection set
  `referer_hash_bucket_size 512;`. The default bucket can be too small for
  accepted names; 512 holds the 253-byte maximum of an alias. A primary name
  is limited to 244 bytes so its `<name>-access.log` fits a file name.
  Bootstrap runs `nginx -t` even when the snippet is unchanged. Failed or
  interrupted checks remain visible on later bootstrap attempts until
  validation succeeds. If nginx rejects a changed snippet, bootstrap restores
  its previous state and checks again. If that check also rejects the config,
  the change stays so separate repairs can converge. An operator's existing
  `server_names_hash_bucket_size` conflicts with the managed directive and
  must itself hold the longest server name.
- **Validation**: runs `nginx -t` before reloading. Each pass records the vhosts,
  WAF files and shared config it changes. A rejected pass restores those entries
  before releasing the config lock. If nginx rejects the restored config too,
  the new changes stay so separate repairs can converge. A check that cannot
  start or is interrupted leaves the current files in place. An unavailable
  recheck keeps the restored files and reports both errors. Custom certificate
  installs and ACME vhost rewrites follow the same policy. Custom certificate
  restoration also restores the prior ACME renewal records. Certificate
  installation, validation and restoration hold the certificate lock after
  the nginx config lock. Error pages removed from desired state stay on disk
  until the replacement vhost passes validation and reload succeeds.
  If web fails, the orchestrator defers SSL work for that tenant, including
  certificate cleanup, until a successful web pass.
  Tenant deletion also retains log rotation until nginx accepts the removal.
- **Reload** — validates and runs `systemctl reload nginx` only after a managed
  vhost, WAF rules file, or included shared/tenant config actually changes.
  Identical files are left untouched. A failed reload remains pending for the
  next reconcile, and the first web pass after an agent restart reloads the
  converged on-disk config so an earlier failure cannot leave nginx stale.
- **Tenant logs**: every vhost writes `<domain>-access.log`, `<domain>-error.log`, and the shared `bandwidth.log` to `/var/log/phpanel/domlogs/<username>/`, never to the tenant home. nginx's root master opens these paths on every reload, so they must not sit where a tenant can plant a symlink. The directory is agent-owned with the tenant's group and mode `0750`, and is created without following symlinks; the tenant group comes from the system stage or, on a web-only pass, from the host account. See [Tenant web logs](security.md#tenant-web-logs).
- **Log rotation** installs three rules in `/etc/logrotate.d/phpanel-<username>`. Access and error logs use `*-*.log` and copytruncate. The separate `bandwidth.log` rule uses rename, nginx USR1 and delayed compression for [monthly accounting](usage-reporting.md#bandwidth). Both run as root with the tenant group in the root-owned domlogs tree. The PHP-FPM log in the home directory uses copytruncate as the tenant. All three rotate daily or at 256M and retain 14 rotations.
- **Fail-closed provision**: a failure to create the tenant log dir, to resolve the tenant group for it, or to add the web-server user to the tenant group fails the provision before any vhost is written; these failure modes previously produced a "successfully" provisioned tenant that served only 502/404.
- **Upgrading from home-dir logs**: the first reconcile after the upgrade rewrites every vhost, reloads nginx, and replaces the logrotate policy, so nothing points nginx at `<home>/logs` afterwards. Files nginx wrote there before are left in place: the tenant owns that directory and nginx no longer opens anything in it. Visitor statistics, log tails, and error counts start from the new files; the month's bandwidth total carries over.

### Site rules

Each domain carries its own rules, which the vhost renders as server-level
directives. They are panel input, checked with the same code as a static
site's `pidgin.toml`, so both accept and refuse the same paths, targets and
headers. A path is exact, or ends in `/*` for a folder and everything below
it. No rule touches `/.well-known/acme-challenge/`.

- **Redirects**: a redirect whose source ends in `/*`, whose target is a path
  on the domain, or whose target uses `:splat` becomes a server-level rule
  matched against the raw request. The request's query string follows
  unless the target has its own. Such a redirect cannot also preserve the
  path. Other redirects keep their exact or prefix locations and match
  the normalized path. Exact redirects take priority over folders, even
  for external targets. A more specific prefix or folder wins over a
  broader wildcard. Repeating an exact source or a wildcard is an error.
- **Denied paths** (`site_rules.deny_paths`) answer `403` before any redirect,
  with the domain's 403 page if it has one, even with a catch-all
  redirect. Use a password or IP restrictions to close a whole site.
  A path that ends in `.php` also covers what follows the script name, such
  as `/x.php/y`, because PHP runs the script for those too. The agent
  refuses `/*`.
- **Headers** (`site_rules.headers`) are set on every answer for the paths
  they name, from the decoded path of the original request, so an error page
  gets the headers of the address asked for. Redirects and denials keep
  those headers too. A later rule's value wins. If the application also
  sends the header, it appears twice. Only successful responses and
  redirects receive `Cache-Control`.
- **Asset caching** (`site_rules.asset_cache`) sends
  `Cache-Control: public, max-age=2592000` for scripts, styles, images,
  fonts and media served directly as files. This default skips application
  responses, redirects, authenticated requests, hotlink-protected files
  and sites with IP access rules. An explicit `Cache-Control` header
  overrides the default.
- **Front controllers** (`site_rules.front_controllers`, PHP sites only):
  requests for missing files in the folder go to its script, as WordPress in
  a subfolder expects. Path `/` changes the script of the whole site, which is
  `/index.php` by default. Protected folders, folders with listing
  disabled and requests that pass hotlink checks use the deepest matching
  folder's script. Enabling directory listing suppresses the folder fallback.
  The agent refuses a front controller at or inside a protected folder to
  preserve password protection. Paths and scripts may hold letters, digits
  and `- . _ ~ /`. Scripts end in `.php`.

The optional `canonical_name` on a domain must be the domain or one of its
aliases. Other names redirect to that address with HTTP 301, keeping the path
and query. The redirect targets HTTPS once a certificate is present. Every
name serves the HTTP-01 challenge directly, with the same symlink guard as
the site. The domain's ACME certificate includes its aliases, and a custom
certificate must cover them too. A suspended account keeps every alias on
its suspension page. The agent checks all aliases before replacing any
site with that page.

### Static sites

A domain with `static_site` set serves the live release of a static site,
whatever the account's runtime. The releases come from
[`SiteService`](grpc-services.md#siteservice) and live in the account's home:

```text
<home>/sites/<domain>/
  releases/<release id>/    the published files
  current                   link to the live release
  previous                  link to the one before it
```

An account with the setting for earlier versions has more in this folder, see
[Earlier versions](#earlier-versions).

Before the first deployment, the site returns HTTP 404 with an
unpublished page and `Cache-Control: no-store`. The page uses the effective
owner or reseller identity in the tenant push. With no branding it shows
the domain alone. Changes take effect when the agent receives the updated
tenant and reconciles the vhost.

The built-in pages use the first supported language in the browser’s
`Accept-Language` list, skipping entries with zero weight. Romanian
(`ro`, including `ro-RO` and `ro-MD`) and English (`en`) are supported.
English is the fallback. nginx sends `Content-Language` and
`Vary: Accept-Language` for these pages, so the browser needs no JavaScript.
Custom pages keep their own text and language settings.

After publishing, a site can supply any of these HTML files at the root of
its build. Use root-relative links for assets. The original HTTP status is
preserved, and switching versions also switches the files.

| File | Used for |
| --- | --- |
| `403.html` | Access denied |
| `404.html` | Missing pages and assets |
| `500.html` | Internal server errors |
| `503.html` | Temporary unavailability |

For a 404, `not_found` in `pidgin.toml` takes precedence. An explicit error
page configured in the panel comes next, then the matching file in the
current release. Otherwise nginx serves the agent's branded page. SPA
routes still serve the application. Suspension uses a separate page that
published files cannot override. The agent stores defaults outside the
tenant's home and keeps branding values out of the nginx configuration.

The node needs nginx 1.21.1 or newer on the Debian family. Older releases let
control characters through in a requested address, which a redirect could send
back. RHEL is not supported: the SELinux relabel refuses a document root behind a
link. Subdomains cannot be static sites yet.

`SiteService.GetAccountState` reports the user or home still present, the
applied disk limit in MiB, and the domains loaded by nginx. When only some
vhosts are suspended, both `serving` and `suspended` are false. Without sites,
the account status supplies those flags. A partially removed account stays
in the agent state until a retry of the deletion completes. The reconciler
skips it so it cannot recreate resources in the meantime.

On a dedicated static node, nginx uses one 64 MB request zone. Each account
has its own budget of 30 requests per second per client address, shared among
the account's sites. Other hosting nodes keep one zone per account.

Before the first deployment, `placeholder: true` serves an uncached bilingual
404 page. The agent ignores the account's files and site rules until the
panel clears the flag. A placeholder cannot have a release ID.

A static site takes its headers from `pidgin.toml` and ignores the
domain's `site_rules`, including denied paths. Domain redirects still apply.

- **Serving**: a page is found by its exact name, by its name plus `.html`, or as
  a folder with an `index.html`. Names starting with a dot, other than
  `.well-known`, and PHP files answer `404`. A missing script, style, image or
  font is a `404`, never a page in its place, and so is any other file whose name
  holds a content hash. Such a name that the live release does not have is looked
  up through `previous` before the answer is `404`, so a page loaded just
  before a deploy still gets its files, also while the deploy switches. A page
  that two deploys have overtaken gets a `404` for files only its release had.
  Every file below `_astro/`, `_next/static/`, `_nuxt/` and `_app/immutable/`
  counts as one, and below `assets/` a name that ends in `-` and eight
  characters before its extension.
- **Rules file**: the redirects, headers and client-side routing of the live
  release are rendered to `/etc/phpanel/static/<domain>.conf`, which the vhost
  includes. `<domain>.accepted` beside it is a copy of the rules nginx last
  accepted. Both belong to the agent; do not edit them. A missing rules file is put
  back before every `nginx -t` the agent runs.
- **A release with bad rules does not go live**: its rules are checked with
  `nginx -t` first. A refusal keeps the previous release and its rules.
- **Reloads**: a release whose rules are the same as those in force goes live
  without a reload. Changed rules need one. Sites that change together share it,
  and groups of changes are at least five seconds apart.
- **When new rules apply**: the new files are served at once, the new rules once
  nginx has reloaded and started its new workers. That is normally well under a
  second, but `Deploy` and `Activate` can return just before it. If the file
  worker and the reload both hang until their timeouts, new files can be served
  with the old rules for about 85 seconds, and for about a minute more while a
  failed change is undone. A file worker that timed out can take a second more to
  end, each time. If the agent is killed between the switch and the
  reload, the old rules stay until the account is applied after its restart.
- **A switch that hangs**: while the links of a site move, no other domain's
  config changes on the node. A switch therefore gets 3 seconds, or 10 when its
  rules changed too, and its undo as long again. After one that ran out of time
  the account's activations are refused for a minute, and for twice as long each
  time it happens again, up to an hour. The agent's log names the account. A
  `Deploy` refused that way keeps the release it unpacked, and the same call again
  goes on from it. Without one the release counts as any other that is kept.
- **`pidgin.toml` edited over SFTP**: an edit of a release's settings on the node
  takes effect when that release is activated again or the agent restarts. The
  regular passes do not look for it. They read the settings again only while the
  site has a warning, after a switch whose outcome is unknown, or when the panel
  names another release than the one the agent last got from it.
- **Header paths**: an exact `for = "/page"` covers only that address, not
  `/page.html`, `/page/` or `/page/index.html`. `for = "/page/*"` covers `/page`
  and everything below it. Header names may hold only letters, digits and `-`, so
  a name such as `X_Foo` is refused.
- **Versions kept**, for an account without the setting for
  [earlier versions](#earlier-versions): one live version and one rollback per
  site. The rollback is the version that was live just before the switch,
  regardless of build date.
  After a successful publish or rollback, the agent prunes surplus versions
  and their settings. The hourly pass retries incomplete cleanup. If the
  previous link is missing, the newest other version can occupy that slot.
  During a full upload, a quota failure may also prune surplus versions.
  Incremental extraction preserves history on quota failure. The live and
  previous versions remain protected in both cases.
- **Before upgrading**: review and back up any history you need. The first
  cleanup on an upgraded node can retire older versions of existing sites.
  Budget for two retained trees plus the incoming tree during a switch.
  Cloning depends on the filesystem and may still incur quota charges.
- **Upgrade**: static sites share `conf.d/phpanel-static-sites.conf`. The first
  web pass after the upgrade installs it on every nginx node, also without static
  sites, and reloads nginx once.
- **Downgrade**: turn the static sites of the node off in the panel before you
  install an agent without this feature, and let the accounts be applied. Such an
  agent does not know the setting. It serves the domain like any other of the
  account, with `sites/<domain>/current` as its document root: the redirects,
  headers and client-side routing are gone, PHP files of the release run if the
  account has PHP, and HTTP-01 issues and renews no certificate, as its challenge
  does not go through a link. The releases stay in the home. After the next
  upgrade the sites can be turned on again. Once an account has the setting for
  earlier versions, do not downgrade to an agent that
  [does not know it](#earlier-versions).

A host certificate or MTA-STS change also runs `nginx -t` before its reload. A
node whose nginx config is invalid for another reason reports that error there,
and nginx keeps its running config.

On **suspend**, nginx serves an agent-managed HTTP 503 page for the domain
and its aliases. It shows the primary domain and optional provider branding.
Only the provider name in the footer links to a configured contact URL.
The page omits support buttons, email addresses and the reason for the hold.
A traffic-only pause shows a pause icon and a neutral invitation for the
owner to review usage privately. Other holds keep the general unavailable
page. No public page promises a restoration date or exposes account usage.
Browser language selection follows the built-in
static pages, with English as the fallback. The response carries
`Cache-Control: no-store`, `Content-Language` and `Vary: Accept-Language`.
A CDN may still hold responses cached before suspension.

The page needs no scripts, web fonts or external styles. A configured logo
is optional. Customer files, including `index.html` and `503.html`, cannot
replace it. Static domains continue serving HTTP-01 tokens from the agent's
own challenge directory. Suspension vhosts write no per-tenant logs.

On **deprovision**: removes the vhost, validates and reloads, then removes the tenant logrotate policy and domlogs directory without following symlinks.

Error-page reconciliation also repairs an unexpected directory, symlink or FIFO at a managed page filename without following links or replacing unrelated current pages.

#### Earlier versions

`Tenant.static_revisions.keep` says how many earlier versions of each site an
account keeps, from 0 (off) to 5. They live in the customer's home and count in
the account's quota. They are not a backup: they sit on the same disk as the
site. This section is about accounts that have the setting, also with 0. For the
others, see **Versions kept** above.

```text
<home>/sites/<domain>/
  releases/<id>/            the live version, complete
  releases/<id>.toml        its settings, if it has any
  releases/<id>.manifest    its list of files
  current                   link to the live version
  previous                  link to the assets kept for open pages
  assets/<id>/              those assets
  revisions/<id>.manifest   one for each earlier version
  revisions/objects/<key>   a file the live version no longer has
  .history                  the last 50 versions that were replaced
```

A key is the SHA-256 of a file's path and content together. A manifest lists the
files of a version with their keys, and holds its settings. Two rules hold
whenever a site is settled:

1. Every file an earlier version needs is in `revisions/objects/`, or in the live
   version at the same path. When a file is missing, the next settling marks the
   version `incomplete`.
2. A file of the live version shares its inode with nothing else. An edit over
   SFTP changes only the live site, never a stored file. An earlier version that
   needed the old content lacks it from then on.

**Publishing.** The new version is built from hard links to the files of the live
one that did not change, after their content was checked. Only the other files
are written. After the switch the agent *settles* the version replaced: the files
that the new version lacks get a second name in `revisions/objects/`, then the
old folder goes. That also ends the sharing of files. The earlier version is the
site as it stood when it was replaced, with what the customer changed over SFTP.
It costs the files that changed or were deleted and a manifest.

Settling can stop at any point and be repeated. It is part of the call that
switched versions and may take up to 2 minutes there. What is left is done by the
next call that changes the site, by `ApplyRevisions` and by the hourly round. A
publish does not fail because of it. A version that never went live is no earlier
version, and goes after two hours.

A deploy for an account with the setting holds the lock of that account, so a suspension or
a password change of it waits until the deploy is done. On a node with a release volume this
is so for every account.

The first publish of a site also waits until all its files are on disk: 11 to 16 s for
50,000 files on 2 processors, against 3 s without that.

**Going back.** `Activate` finds every file of the earlier version and checks its
content, builds the version from links, switches to it and settles the one that was
live. If files were edited or deleted since, it changes nothing and answers
[`revision_incomplete`](grpc-services.md#siteservice). The caller can accept that:
changed files stay as they are now, and files that are gone stay out.

The panel allows 40 seconds for the call. Measured on Linux servers with nothing in the
cache:

| Site | Time of the call |
|------|------------------|
| 50,000 files, all changed, 8 processors | 33.8 s at worst |
| 50,000 files, all changed, 2 processors and 4 GB of memory | 36.2 s at worst |
| 50,000 files, 500 changed | 15.8 s |
| 2 GiB | 3.4 to 9.7 s |

In the slowest, visitors get the other version after about 13 seconds; the rest is
settling, which can also be done later.

**Pages that are open.** `previous` leads to the
[hashed assets](#static-sites) that the live version no longer has. With earlier
versions on they stay until the next switch, as links to `revisions/objects/` where
that is possible. With `keep` 0 they stay for one hour, and the hourly round then
removes them. While a version is being settled, `previous` still leads to its assets.

**When the quota is full.** The agent removes history, one step at a time, until
the call fits: first the assets this site keeps for open pages, then its earlier
versions from the oldest, then the assets and at last the earlier versions of the
account's other sites, those replaced first going first. The live versions and the
version a call goes back to always stay. So does the history of a site without a live
version, and of one that is still on the release volume. A full disk of the node
removes nothing.

- For an incremental upload the agent knows the space it needs beforehand. If all
  history together would not be enough, it refuses with `quota_exceeded` and
  removes nothing. If it cannot read how much the account may still write, history
  goes while writing, as for a full archive.
- A full archive shows only while it is written which files changed. A publish
  that is refused in the end can cost earlier versions.
- The limit on the number of files also shows only while writing, for every kind of
  upload. History goes version by version, and the call can still end refused with
  all history gone that may go.
- The old and the new version must fit together, apart from the files they share.
- If there is no room even for the manifest of the version replaced after all that,
  the publish stands and that version is not kept.

**Turning it off.** With `keep` 0 the agent removes all earlier versions.
[`ApplyRevisions`](grpc-services.md#siteservice) does it at once.

**What to expect.** These limits are accepted on purpose:

- One version more than `keep` can stay until the next call that changes the site,
  or the hourly round.
- If settling fails for another reason than the quota, for example a file in the old
  version that cannot be read, publishing goes on. If it still fails at the next
  publish, the version replaced before is not kept: its folder goes after two hours,
  and older versions that needed its files are marked `incomplete`. The agent's log
  has the reason.
- If a worker dies after a switch but before it answers, the agent puts the
  old links back. A visitor who loaded a page of the new version in that moment can
  get one `404` for each page.
- When not even one link fits after all history that may go is gone, open
  pages can miss their old scripts. Normally that lasts a moment, or until
  the next settling if the worker stops just then. If there is still no room for
  the link, those assets are given up.
- A domain that left the account is no longer settled. Its folder in the home stays
  as it is, with its earlier versions, which still make room on a full quota. With
  `keep` 0 `ApplyRevisions` removes those too. The assets for open pages stay if the
  site has a live version.
- A site that is still on the release volume has limits of its own, see
  [Move off the release volume](#move-off-the-release-volume).

**Changes made by the customer.** The customer can change everything here over SFTP.
A manifest that was damaged is listed as `incomplete`, and `Activate` answers
`release_missing` for it. While there is one, no object of that site is removed;
`DeleteRelease` removes it. A link or a file in place of one of the folders answers
`path_conflict` or stops the settling, and does not touch the live site.

- A file or a link of the customer named `assets` or `revisions` in the folder of a site
  stops all settling of that site. The agent never removes or renames it. Publishing goes
  on, but no new earlier version is kept: a version replaced stays complete until the next
  publish, and goes when it is over two hours old. The agent's log names the file, when
  settling fails and once when the versions are listed. Ask the customer to rename it. The
  next publish or the hourly round then settles the site.
- A customer who deletes the link `current` and then publishes loses the version that was
  live: without the link nothing says which one it was, so it does not become an earlier
  version. Its folder goes with that publish, or once it was published over two hours ago. To
  keep it, put the link back before publishing.
- A folder that the agent may not read is left out of the numbers of `GetRevisions` and
  `ApplyRevisions`. The log names it, and `ApplyRevisions` answers `settled=false` until it
  can be read again.

**No downgrade.** Once an account has the setting, do not install an agent that does
not report [`static_revisions_v1`](control-channel.md#node-capabilities). It does not
know this layout. If it happened, install the new agent again and remove nothing in the
homes or on the release volume by hand: the new agent settles what it finds.

## SSL

**Package:** `internal/provisioner/ssl/`

Manages TLS certificates:

- **ACME issuance** — delegates to `ACMEHelper` for Let's Encrypt / ZeroSSL certificate issuance. Issuance failures fail the provision: every domain that ends the pass without a certificate is reported in the returned error (the orchestrator marks the tenant unconverged; valid certs are skipped). A domain the CA refused is retried on its own after a persisted backoff (15 minutes doubling to one hour) and reported with its last CA error until then; see [ACME & SSL Certificates](acme-ssl.md). Certificates that did issue are still installed and nginx is reloaded before the error surfaces.
- **Custom certificates**: checks every supplied pair before changing certificates
  or vhosts. Every chain block must parse as an X.509 certificate. Malformed
  PEM blocks and PEM headers in either input are refused. Keys must be
  unencrypted PKCS#1, SEC1 or PKCS#8 with the matching PEM label. The key must
  match the leaf, and the leaf must cover the domain name. Rejection messages
  omit submitted PEM labels and certificate fields. Existing certificate pairs
  and vhosts stay intact on preflight failure. Unchanged pairs are left alone.
  A pass reloads nginx only when a certificate or vhost changed, or to retry
  an earlier reload failure. Host TLS policy is still checked by `nginx -t`.
- **Vhost inputs**: before any certificate is installed or vhost rewritten, every SSL-enabled domain's server name, aliases, and document root pass the web provisioner's checks.
- **TLS vhost rewrites**: render through the web provisioner's own renderer (`nginx.RenderVHostWithDirs`) with the same agent-owned trees, so the HTTPS server block keeps the domain's protected directories (`auth_basic`), custom error pages, WAF rules, symlink guard and domlogs paths. A rewrite of a converged vhost produces the same bytes and writes nothing; only a changed vhost is written and reloaded. A rewrite (custom certificate or post-issuance ACME) is refused until the web provisioner has prepared the tenant's log dir, because a vhost naming a missing log directory fails `nginx -t` for the whole host.
- **Certificate info** — reads and returns certificate metadata (expiry, SANs, issuer).
- **Deprovision** — removes cert directories for domains **and subdomains**, and deletes the tenant's stored ACME bundle records (previously only the background renewer pruned them, and never when the web server manages its own TLS).

See [ACME & SSL Certificates](acme-ssl.md) for the full ACME subsystem documentation.

## DNS (Knot)

**Package:** `internal/provisioner/dns/knot/`

Manages Knot DNS zones and records via the `knotc` command-line tool:

- **Host bootstrap** — imports the distro Knot configuration into confdb,
  ensures the authoritative listener uses the host's IPv4 and IPv6 addresses,
  except loopback and link-local, and repairs a missing live `server.listen`
  without replacing an operator-managed binding. It restarts Knot only when
  something Knot reads at startup changed (`KNOTD_ARGS`, a new confdb import,
  repaired confdb access, the transfer identity files) or when the running
  daemon does not use confdb; an agent start otherwise leaves Knot serving and
  starts it only when it is stopped. Interrupted identity and DNS listener
  updates retain their pending restart for the next agent start.
- **Zone lifecycle** — creates and deletes zones through Knot config
  transactions. Deleting a configured zone first freezes it and purges its
  data, zone file, journal and timers (`zone-purge`), so a re-added zone
  starts without the old records; its DNSSEC keys stay, so a re-add keeps
  the DS record at the parent valid. The configuration lock covers the
  existence check and purge, and an unknown probe result stops deletion.
  Retrying deletion of a confirmed absent zone succeeds without a purge.
  Interrupted freeze or purge commands still attempt a bounded thaw,
  independent of caller cancellation; cleanup failures are reported.
  A configured zone left without its bootstrap SOA by an
  interrupted earlier pass is detected and repaired on the next reconcile;
  secondary zones awaiting their initial transfer are left for their primary.
  Bootstrap SOAs use a 60-second negative-cache TTL so transient DNS-01 names
  become visible within the ACME propagation window. Reconciliation migrates
  the exact legacy bootstrap SOA shape transactionally and increments its
  serial for secondaries, while preserving operator-managed SOAs. The SOA
  record TTL remains 3600 seconds; RFC 2308 trims the copy in a negative reply
  to the smaller 60-second minimum.
  The SOA MNAME is `Domain.soa_mname` when the panel sends it (usually its
  first published nameserver), otherwise the zone name. The agent validates it
  as a hostname and rejects the zone on an invalid value before any Knot
  change; the tenant's other domains are still provisioned and the pass
  reports the failure. SOA expire is 1209600 seconds (14 days), so secondaries keep serving
  that long after they last reached the primary. On a primary whose SOA still
  has the agent's own timers and RNAME, reconciliation rewrites a differing
  MNAME or the old 604800-second expire in one zone transaction with the next
  serial (0 is skipped on wrap); an empty `soa_mname` keeps the current MNAME.
  Legacy bootstrap SOAs receive these values and the current negative TTL
  in that same transaction, so a successful apply needs no second pass.
  Secondaries are never read or rewritten: they receive the SOA by transfer.
- **Configuration serialization** - tenant provisioning, DNS RPCs and the
  ACME DNS-01 solver share one cancellable gate for Knot transactions. Knot
  opens a configuration transaction only while no zone transaction is open,
  and one transaction per zone, so a configuration change waits for open zone
  transactions and holds new ones back; zone transactions on different zones
  run together. Canceled requests cannot acquire a free transaction slot.
  Failed configuration and zone mutations or commits attempt an abort with
  an independent five-second cleanup timeout before releasing the gate,
  including SOA updates and ACME challenges. A zone begin that fails without
  Knot's answer, including a killed control process, is aborted the same way,
  since Knot may have opened it. When a begin finds the zone already in a
  transaction that no request of the agent holds, the agent aborts it and
  begins again once, but only on tenant zones and DNS cluster zones it owns;
  an open transaction on an operator zone is left alone. A configuration
  begin refused because a zone transaction is open aborts open transactions
  on those zones and begins again once; a configuration begin that fails
  without Knot's answer is aborted, including host TLS setup. Requests already
  canceled before begin do not send commands or abort another transaction.
  Startup recovery aborts open transactions on those zones before host setup.
  Each abort is logged.
  Cleanup errors are reported alongside the original failure. Diagnostics include Knot's stdout except
  for secret writes and configuration commits, whose output can expose
  transfer credentials.
- **Record sync** — reads current zone state via `knotc zone-read`,
  computes a delta against desired records, applies changes in a single
  zone transaction, and reports drift only when that transaction changes
  records. Zone create/delete failures stop provisioning
  immediately. If record sync fails for one zone during tenant provisioning,
  the provisioner still attempts the remaining domains, then reports the
  joined per-zone failures so the orchestrator marks DNS unsuccessful and
  the next reconcile can retry.
- **Supported record types** — A, AAAA, CNAME, MX, TXT, NS, SRV, CAA.
- **CAA records** — the data is flags, tag and value (`0 issue "letsencrypt.org"`).
  Flags are 0 to 255, the tag is 1 to 15 letters and digits, and the value is
  quoted or a single word, with `\"`, `\\` and `\DDD` escapes. Knot's zone
  file scanner reads an unquoted `;` as a comment and a parenthesis as a line
  group, so data that would change meaning is refused before any zone write,
  failing the sync like any invalid record. Records are compared and written in
  the form `knotc zone-read` prints, so the same record spelled differently
  does not rewrite the zone on every sync. A zone's CAA records now take part
  in the sync, so CAA records added outside the panel are removed like any
  other unmanaged record.
- **TXT records** use zone file syntax when the first character after any
  spaces or tabs is `"`. Separate quoted strings or bare words with blanks.
  The agent accepts `\"`, `\\` and `\DDD` escapes. It rejects unquoted comments
  and parentheses, missing closing quotes and line breaks in zone file text.
  Otherwise the input is plain text. Leading and trailing blanks are part
  of the value. Quotes, backslashes and bytes outside printable ASCII are
  escaped for Knot.
  In both forms, the agent splits each string into chunks of at most 255
  bytes (RFC 1035 section 3.3.14). If the result exceeds 65535 bytes including
  quotes, escapes and separators, the sync fails before the record transaction
  starts. The agent compares records in the form `knotc zone-read` prints.
  A record previously split into words is replaced on the next sync.
- **Protected records** — SOA, apex NS, and `_acme-challenge` TXT records are excluded from sync (managed by the system / ACME provisioner respectively).
- **Trailing dots** — Knot uses FQDN with trailing dots; the provisioner handles normalization.
- **Zone health** — exposes Knot zone role, serial, next-event, expiry
  data, and additional `zone-status` diagnostics through the agent
  `DNSService.ZoneHealth` RPC for the panel's admin DNS drill-down.
- **Zone promotion** — `DNSService.PromoteZone` converts a secondary zone to
  primary only after validating the zone name, required transfer ACL ID, and
  notify remote IDs, then confirming Knot currently reports the zone as
  secondary; validation happens before the Knot config transaction begins.
- **DNSSEC lifecycle** — `DNSService.SetDNSSEC`, `DNSSECStatus`,
  `RotateDNSSECKey`, and `ConfirmDNSSECKSKSubmitted` wrap Knot's
  automatic signing controls. Config changes run inside Knot config
  transactions, signing/rollover commands are executed through `knotc`, and
  DS/key material is read back with `keymgr` for panel display.
- **Clustering** — supports primary/secondary zone replication. See [DNS Clustering](dns-clustering.md).

## Database

**Package:** `internal/provisioner/db/`

Multi-engine database provisioning with safe SQL escaping:

- **Engines** — MariaDB and PostgreSQL, dispatched based on the requested engine.
- **Operations** — create/drop databases, create/drop users, grant/revoke privileges.
- **Standalone users/grants** — reconciles `Tenant.database_users` separately
  from database-owner users, including per-database privilege sets and removal
  before a referenced database is dropped. On PostgreSQL a table grant also
  sets default privileges for the database owner, so tables the owner creates
  later reach the user too. Removing or narrowing a grant clears that user's
  public-table defaults from former owners and legacy superuser entries too,
  preserving other users, schemas and object types. Default-grant SQL uses a
  catalog-only search path so tenant functions and operators cannot execute
  with the provisioner's rights. Defaults are published before existing tables
  are updated; reconciliation waits up to five seconds for transactions that
  could have copied the old defaults. An open or prepared transaction that
  prevents convergence returns an error for retry after it is resolved.
  Removing a PostgreSQL user first checks every database it depends on before
  changing any of them. Its objects pass to each database's owner, and its
  privileges and default privileges are revoked, including database-only
  grants. Owned objects outside the user's recorded database grant targets
  require operator resolution; they are never handed to another tenant.
  Transfers to owners with elevated server privileges, directly or
  through role membership, are refused, as are users that own a database or
  tablespace. Cleanup SQL uses a catalog-only search path. Bounded catalog
  locks protect the ownership checks and keep concurrent object creation from
  losing data between transfer and privilege cleanup (five-second lock wait,
  thirty-second statement limit). Pending or prepared transactions referencing
  the role fail preflight. A conflict returns an error; reconciliation
  can safely retry after the conflicting transaction finishes.
- **Removals** - every pass attempts each removal and reports the failures
  together, so one that fails does not stop the others or the sync of live
  databases and users. A login that still owns another database of the account
  is kept until the last one goes. On MariaDB the grants on a dropped database
  are deleted with it. On PostgreSQL (13 or later) open connections are closed
  and a template mark or a connection ban set by the owner is lifted first.
- **SQL escaping** — driver-specific escaping (backticks for MariaDB, double quotes for PostgreSQL) to prevent injection.
  MariaDB database-level grants also escape `_`, `%` and `\` in the database
  name, which a grant otherwise reads as wildcards. Each pass revokes a grant
  left under the bare name after the escaped grant is in place, from the owner
  and, on an owner change, from the former owner.
  Periodic reconciliation also checks cached shared app databases for old
  wildcard and statement statistics grants without changing their logins.
  The MariaDB slow-query view holds the tenant lock and checks ownership
  before reading statistics over the local socket. Conflicting records
  prevent the read.
- **PostgreSQL database access** -- a tenant database revokes the default
  `CONNECT` and `TEMPORARY` rights of `PUBLIC` when it is created, restored
  from a backup, and on every pass. Only its owner and standalone users granted
  on it can connect. A standalone user's database grants are replaced in
  one transaction so a refresh keeps connection access uninterrupted.
  After a restore, resuming the suspended tenant reapplies standalone grants.
- **Reserved names** -- the engines run as the server superuser, so they refuse
  a database, owner, user or grant target that belongs to the server before
  running any command: `mysql`, `information_schema`, `performance_schema`,
  `sys`, `root`, `mariadb.sys`, `mysql.sys`, `mysql.session` and
  `mysql.infoschema` on MariaDB; `postgres`, `template0`, `template1`,
  `public` and the HA roles `replicator`, `patroni` and `pgbouncer` on
  PostgreSQL. Case does not matter. The agent also refuses `pg_*` roles and
  PostgreSQL identifiers longer than 63 bytes, which the server would truncate.
  A name only the other engine uses stays valid, so an
  older MariaDB database called `postgres` keeps reconciling. The panel refuses
  both lists and the `pg_` prefix for every new name.
- **Tenant ownership** -- before `SyncState` or `ApplyChange` provisions
  anything, admission validates database names, owners, users and grants against
  both the current and requested state. Names belonging to another tenant and
  unrecorded objects already on the server are refused. MariaDB database names
  are compared conservatively without case; PostgreSQL identifiers and login
  names use exact case. The `mysql` and `mariadb` engine aliases share a server.
  In-place engine changes are refused before persisting the request.
  Grants must target the tenant's own database (its app-installer shared database
  excepted). Another tenant's shared database name is refused for both MariaDB
  databases and users. Unchanged entries are checked too because provisioning and periodic
  reconciliation reapply their DDL. Conflicting legacy records require operator
  resolution; uniquely owned legacy names continue to work without a prefix.
- **Admission and recovery** -- provisioning, reconciliation, migration creation
  and shared-app database creation hold the affected tenant's lock; different
  tenants proceed in parallel. Admission probes the server, then re-checks
  ownership and records the new names in one bbolt transaction, so of two
  tenants racing for a name only the first to record keeps it. Approved
  new names are recorded in bbolt before DDL, without credentials. A partial
  failure or restart can retry those names safely even if desired state was not
  saved. Migration-created and shared-app objects are recognized by later desired
  state pushes. Existing encrypted shared-app records remain ownership evidence.
  A successful removal releases its admissions; failed removals and incomplete
  creations retain theirs until resolved. A PostgreSQL replica skips desired-state existence
  checks and DDL; migration creation on a replica returns `created=false` without
  recording admission. Ownership records are local to the agent and must be
  included in its state backups. An agent that lost both desired state and
  admission records refuses to re-adopt existing objects from a panel push;
  restore a state snapshot (see [Backups and restore](backups-restore.md)).
- **Password handling** — database passwords remain in desired state so
  database browsing and grants-only reconciliation survive agent restarts;
  diffing compares digests so unchanged credentials do not create noisy drift.
  SQL that sets a password reaches the client on standard input, never its
  command line, and failures report only the server's error code.
  Neither engine accepts embedded NUL bytes in password statements.
  PostgreSQL role passwords cannot contain the enclosing block delimiter
  `$_phpanel_$`.
- **MariaDB errors** - Tenants see the server message for their own queries,
  exports and imports. The agent disables statement echoes when the client
  supports it and filters echoed SQL from query, import and dump errors.
  An incomplete echo without a diagnostic gives a generic client error.
  Statistics reads, provisioning, backups, restores and cPanel imports
  omit server messages and report only the error code when available.
- **Change reporting** — the DDL is idempotent (`CREATE ... IF NOT EXISTS`,
  `DO` blocks guarded on `pg_roles`), which gives no usable signal, so both
  engines probe first: `information_schema.SCHEMATA` / `mysql.user` for
  MariaDB, `pg_roles` / `pg_database` for PostgreSQL. Only a database, role or
  user that was actually created, an owner rename, a password that differs
  from the one already applied, or a grant set that differs from the previous
  state counts as drift. Removing legacy MariaDB grants also counts. The rotation check compares against the previous
  state rather than asking whether the password looks like a digest:
  passwords stay in the desired state in plaintext, so the digest test was
  true on every reconcile tick. The same check gates `ALTER USER` / `ALTER
  ROLE`, so a no-op pass does not silently rewrite password metadata or a
  freshly salted PostgreSQL verifier while reporting zero changes. Update,
  resume, and periodic reconcile paths all supply the applicable stored state
  as that previous snapshot.

## Dedicated addresses

`Tenant.addresses` gives an account its own IPv4 and, optionally, IPv6
address. The operator adds the addresses to the host's interfaces (netplan,
ifupdown, cloud-init); the agent never changes interfaces, and
`ServerStatus` reports the addresses it finds so the panel can check them.

- **Web**: each server block of the account keeps `listen 80;`/`listen 443`
  and adds `<ipv4>:80` and `<ipv4>:443`; with an IPv6 address it also adds
  `[::]` and `[<ipv6>]`. The default domain's blocks carry `default_server`
  on the dedicated addresses. Requests to a dedicated address are matched
  only against the account's own server blocks, so other accounts are not
  served there; the account stays reachable on the shared address while DNS
  changes. nginx binds the wildcard socket of a port and matches the address
  from it, so an address missing from the host does not fail `nginx -t`.
  Suspended vhosts listen the same way.
- **Mail**: when the panel sets `helo_name` (the address's PTR name), the
  mail provisioner adds a `ph_ip_<hex>` smtp transport to `master.cf` bound to
  the account's addresses with that HELO name, and maps eligible sender
  domains to it in `sender_transport` (`sender_dependent_default_transport_maps`).
  An unverified domain gets no route, even if it also appears under another
  spelling or as an alias. Aliases follow their domain. Subdomains follow
  the closest matching domain or alias and lose the route without a parent.
  An independently verified child domain keeps its own route.
  With only one family bound the transport prefers it.
  An address not on a local interface, or a missing
  HELO name, keeps the account's mail on the shared address and the result
  says why; the next reconcile picks up an address added later. The transport
  is added before the map names it and removed after the map drops it.
  A sender domain already assigned to another account cannot be routed
  through a dedicated address, including through an alias or subdomain.
  If a transport update fails, retry the account to finish publication.
  Inbound mail, `mail.<domain>` and MX stay on the node's shared address.
- **Mail DNS**: `GetMailDNS` excludes both assigned and pending addresses
  from the node's mail addresses.

Two accounts cannot hold the same address. To move or swap addresses,
include both accounts in one `SyncState`. The current owners give up their
addresses before the recipients start using them. A failed transfer keeps
the addresses reserved. Retry the full sync to complete it. For separate
updates, wait for the release to succeed before assigning the address.
See [gRPC services](grpc-services.md).

## Mail

**Package:** `internal/provisioner/mail/`

Manages email accounts through Postfix and Dovecot configuration files.
Tenant applications send mail through PHP `mail()` (the `sendmail` binary) or
through authenticated submission on 587 or 465 with a mailbox login; the tenant
firewall refuses tenant uids SMTP on port 25 and the milter and rspamd ports
(see [Network isolation](security.md#network-isolation-nftables)).

- **Change reporting** — every managed file goes through the same
  content-and-mode comparison the web and DNS provisioners use, and the
  provisioner reloads postfix, dovecot and rspamd only when a pass actually
  wrote something. A durable pending marker retries a failed
  service reload on the next reconcile instead of mistaking converged files
  for a fully applied change. `postmap` recompiles only maps whose source
  changed or whose compiled `.db` is missing or older; compiled-map repair
  is not reported as desired-state drift and stops after the output is current.

- **Postfix** — manages virtual mailbox maps, per-address uid/gid maps,
  and virtual alias maps. Mailbox paths are emitted relative to
  `virtual_mailbox_base=/home`; uid/gid hash maps deliver each mailbox as the
  owning tenant identity. Runs `postmap` after changes. A mailbox, uid, gid
  or alias key that two tenants both emit fails the aggregate rebuild and
  names both tenants, since `postmap` would keep only one of the rows.
  Mailbox and alias claims are also checked before candidate fragments are
  written, so a rejected claim cannot block another tenant's next rebuild.
- **Sender ownership** -- each tenant with a mailbox or forwarder contributes
  rows to two more hash maps. `sender_logins` (`smtpd_sender_login_maps`)
  maps `@<domain>` for every domain the tenant owns, and the exact address
  of each mailbox kept on a domain it no longer owns, to all of the tenant's
  mailbox logins. `login_senders` (`local_login_sender_maps`) maps the
  tenant's Linux account to its bare username, those `@<domain>` patterns
  and kept addresses. A tenant without mailboxes or forwarders contributes
  no rows, and removing a domain or mailbox withdraws its rows on the same
  pass. Domain claims include forwarder-only tenants through their local
  sender permissions. A conflicting claim fails that tenant's pass before
  any fragment is written; unrelated tenants can still reconcile.
  Sender permissions are written first. Either sender fragment reserves its
  domains after a partial failure until reconciliation withdraws the claim.
  See [Security](security.md#outbound-mail-senders) for the Postfix
  restrictions that read them.
- **Forwarded senders (SRS)** -- the same pass writes `srs_exclude`, a
  regexp table that returns every `@<domain>` and kept address in
  `login_senders` unchanged. Bootstrap builds the table from the published
  sender policy before enabling SRS. Postfix tries the full address in every
  table before an `@<domain>` key. The regexp matches the full address so
  hosted senders keep their envelopes. A change reloads Postfix with the
  other maps. See
  [Security](security.md#forwarded-mail-srs).
- **Mailbox suspension** -- each tenant contributes rows to three more hash
  maps: `suspended_recipients` (`check_recipient_access`) and
  `suspended_transport` (`transport_maps`, the delivery backstop) for its
  incoming-suspended mailboxes, and `suspended_logins` (`check_sasl_access`)
  for its login- and outgoing-suspended mailboxes. The aggregate rebuild
  withdraws forwarding into incoming-suspended mailboxes across tenants and
  through chains, and refuses the forwarders it leaves without a
  destination. All three are written before the alias map and passwd-file rows
  they accompany, and compiled before every other map, so a partial pass
  never publishes a suspended mailbox's service. A login-suspended row
  carries `nologin`; its sessions are kicked after the reload, retried from
  a pending marker in the tenant fragment directory. Outgoing suspension
  leaves the vacation reply and redirect filters out of the managed Sieve
  scripts. See [Security](security.md#mailbox-suspension).
- **Address validation** -- Postfix looks every recipient up in the alias maps
  of all tenants, so addresses are checked before they are written anywhere.
  A local part is a dot-atom of ASCII letters, digits, `_`, `-`, `+`, and `=`,
  at most 64 characters; a domain is a host name with at least two labels.
  Quoted local parts are not supported. A mailbox must be on one of the
  tenant's own domains: Postfix treats every domain in the node-wide
  `virtual_mailbox_domains` as local, so a foreign domain there would bounce
  every tenant's mail to it. Older agents kept a deleted domain's mailboxes,
  so a mailbox already published for the tenant in the aggregate map keeps working
  on a domain the tenant no longer owns, reported once per agent run as a
  `mail_foreign_domain_mailbox` event, until the panel deletes it; it cannot
  be added back on that domain. A forwarder source is a full address
  or an `@domain` catch-all on one of the tenant's own domains, and its
  destination is a full address. Forwarder fields are never trimmed:
  whitespace or a control character in either one is an error. A rejected
  mailbox or forwarder fails the tenant's mail provisioning with an error that
  names it. Mailboxes (including their password hashes, owner IDs, and home)
  and forwarders are validated before the first fragment write, so rejection
  leaves every tenant fragment unchanged. Other tenants' aggregate rebuilds
  keep serving the rejected tenant's last good configuration. Deleting a
  domain also removes forwarders whose source belongs to that domain from
  the agent's desired state and alias maps; destinations on the deleted
  domain do not remove forwarders belonging to other domains. A source can
  forward to several destinations: the agent stores one forwarder per source
  and destination pair, and the alias map carries all destinations of a
  source in one row, sorted and comma-separated. A forwarder `DELETE` that
  names a destination removes that pair; one that names only the source
  removes every destination of it. Sources match without regard to case,
  destinations exactly. An `UPDATE` can change the destination of a source
  with one destination and is refused as ambiguous for a source with several;
  replace such a pair with `DELETE` and `CREATE`. An `UPDATE` of an existing pair is
  idempotent; replacing a destination by source alone requires exactly one
  existing destination. For multiple destinations, delete the old pair and
  create the new pair.
- **Dovecot** — manages passwd-file authentication with per-mailbox uid/gid/home
  fields and the mailbox quota (both `quota_rule` for Dovecot 2.3 and
  `quota_storage_size` for 2.4, which ignores the older field), plus managed Sieve autoresponder and active filter scripts under each
  mailbox's Dovecot home. The scripts and the directories above them are
  reached from the tenant home without following symlinks, so a symlinked
  mailbox path fails the pass instead of redirecting a root write (see
  [Security](security.md#mail-storage)). Passwords are stored as hashed values. The managed
  IMAP protocol configuration permits 50 simultaneous connections per mailbox
  and source address. This accommodates webmail's pooled connection for every
  logged-in session and its additional IDLE connection for each session with an
  open tab, all of which reach Dovecot from the panel host's address.
  Mail is Maildir++ below each mailbox home with INBOX at the Maildir root on
  Dovecot 2.3 and 2.4 alike, so mailboxes copied between hosts or imported from
  cPanel keep their INBOX. Sieve redirects, vacation replies and
  notifications use the mailbox address for nonempty envelope senders
  (`sieve_redirect_envelope_from = recipient`,
  `sieve_vacation_send_from_recipient = yes`,
  `sieve_notify_mailto_envelope_from = recipient`), so rspamd never signs
  them for a From domain other than the mailbox's own. Vacation ignores
  original-recipient metadata (`sieve_vacation_use_original_recipient = no`),
  and an empty `sieve_user_email` clears earlier alias settings. This keeps
  vacation from selecting a foreign envelope sender and is valid on both
  Dovecot 2.3 and 2.4. Scripts that need vacation replies for aliases must
  list those aliases with `:addresses`;
  replies still use the mailbox envelope. Redirects and notifications keep
  an incoming null envelope sender and remain unsigned (see
  [Security](security.md#outbound-mail-senders)).
- **Dovecot FTS** — on Dovecot 2.4+ the host bootstrap enables the bundled
  `fts-flatcurve` backend in `/etc/dovecot/conf.d/99.5-phpanel-fts.conf`,
  validates the snippet with `doveconf -n`, and rolls it back if validation
  fails so mail delivery stays available without full-text indexing. Dovecot
  2.3 hosts remove any stale FTS snippet and continue using normal IMAP
  SEARCH scans.
- **Webmail draft master credential** — renders `/etc/dovecot/master-users`
  as `0640 root:dovecot` and a version-specific
  `/etc/dovecot/conf.d/95-phpanel-webmail-master.conf` passdb snippet for the
  draft IMAP bridge. The master password is generated locally, encrypted in
  the agent state store, never sent to the panel, and every changed snippet is
  checked with `doveconf -n` before Dovecot is reloaded. Operators can rotate
  or remove this credential with `phpanel-agent-tool rotate-dovecot-master`
  and `phpanel-agent-tool remove-dovecot-master`.
- **DKIM** -- generates one 2048-bit key per verified domain with a mailbox
  or forwarder, including a catch-all alone, under the fixed `phpanel` selector.
  rspamd signs; OpenDKIM only verifies inbound mail.
  rspamd's key map (`/etc/phpanel/mail/dkim/signing_keys`,
  the `path_map` of its `dkim_signing` module) requires a mailbox or forwarder
  and a sender permission in `login_senders`. Losing either stops signing.
  The key stays on disk for reuse. Remote routing still permits signing
  while a mailbox or forwarder remains. Missing, unreadable or malformed aggregate
  mail maps stop the rebuild before the key map changes. Every pass sets each
  listed key directory to `0750` and key to `0640`, owner `opendkim` (an
  older agent's OpenDKIM signs with it after a rollback) and group `_rspamd`,
  through descriptors that refuse a symlink.
- **Service reload** -- tenant passes reload Postfix, Dovecot and rspamd after
  changes. Bootstrap reloads rspamd even when its files match, so an earlier
  failed reload is retried at the next agent start.
- **Legacy Maildir migration** — `internal/mail/migrate` lists all
  `/var/mail/vhosts/<domain>/<local>/Maildir` candidates, but the bootstrap
  pass filters that list against desired tenant email state and passes only
  selected mailbox refs into `Migrate`. If two tenants claim the same address,
  the migration pass refuses to move data until desired state is corrected.
  Post-migration reload failures are logged and retried by the next normal
  provisioning/reload path; they do not roll back a completed move.
  Everything below the tenant home is reached through `internal/tenantfs`
  descriptors, so a link, hard link or FIFO the tenant plants during the move
  is refused or skipped, never followed, chowned or opened blocking.
  Concurrent deliveries are never overwritten. If destination directories move,
  source files change during copying, or the operation is canceled, migration
  fails and retains the legacy data for an idempotent retry.
  If a failed operator run leaves
  `/home/<tenant>/Maildir/<domain>/<local>/Maildir.migrating`, run
  `phpanel-agent-tool unblock-maildir-migrating --tenant <tenant-id>` first in
  dry-run mode. Apply mode requires `--archive-root` to be an absolute path
  outside the tenant home; it archives each migrating tree, merges only missing
  regular files and directories, removes the migrating tree, restarts Dovecot,
  and runs `doveadm force-resync` for each affected mailbox address. Both
  modes walk the tenant's mail through `internal/tenantfs`, so a link or FIFO
  the tenant plants is refused, never followed or blocked on. Copies are
  staged in a private directory and retain the source timestamp precision.
  Before removal, apply checks that the planned directories remain in place
  and every source entry is present in both the live Maildir and archive.
  If mail changes during recovery, apply reports an error, retains the
  migrating tree, and restores Dovecot; stop tenant mail writers before retrying.

Domains with `mail_routing=remote` remain valid web/DNS resources but are
omitted from `virtual_mailbox_domains`, so Postfix does not accept inbound mail
for them locally.

When the panel sets `mail_unverified`, the domain loses local delivery,
forwarders, sender permissions, DKIM signing and MTA-STS. Its mailboxes
keep their logins and stored messages. Managed vacation replies and Sieve
redirects pause. Recipient restrictions and spam settings for these
mailboxes no longer affect mail sent to the domain elsewhere.

Deleting the domain while keeping its mailboxes does not restore service.
The legacy exception for a removed domain requires prior sender permission
in both the tenant and published maps. Another tenant cannot activate a
domain with retained unverified mailboxes on the same node. Verification
restores service according to the domain's routing and mailbox settings.

On **deprovision**: removes all virtual map entries and passwd-file entries for the tenant, removes each `<home>/Maildir/<domain>` tree including its managed Sieve scripts without following symlinks, and reloads services. Symlinks at a domain or mailbox entry are unlinked without opening their targets, including when mailbox rows are still present.

When a mailbox leaves desired state while its tenant stays (an Email `DELETE`,
or a full `SyncState` without it), the pass that drops it from the maps also
deletes `<home>/Maildir/<domain>/<local>`, with its Maildir, Dovecot index and
quota files and Sieve scripts, and any legacy `<vmailHome>/<domain>/<local>`
tree, after the services reload. A mailbox created again under that address
starts empty. A link at the mailbox entry is unlinked without opening its
target; a link above it fails the pass. An address still in desired state in
another letter case keeps its storage. Pending deletions are recorded before
fragments change and survive failed reloads, failed cleanup, and restarts.
The mail stage remains scheduled while tenant mail state exists, even after
the last mailbox leaves desired state. Recreation first finishes any pending
deletion; malformed cleanup history fails the pass before storage changes.
Suspension leaves mail running, so a
suspend pass applies mail changes, this removal included, like a provision
pass for an account the system stage verified. Without a verified account it
changes nothing and reports a pending removal as an error.


## Static request limits and Cloudflare

Dedicated Static nodes share a request zone keyed by hosting account and client IP. The rate is 60 requests per second with a burst allowance of 100 without delay. Rate and connection refusals on these vhosts return HTTP 429. The connection cap remains 100 per IP. Other profiles retain their existing limits.

When Cloudflare connects directly to this dedicated origin, review the IPv4 and IPv6 ranges in `configs/static-cloudflare.conf.example` against the published lists linked in that file. Install the reviewed file in nginx conf.d as `static-cloudflare.conf` only on the intended node. This requires the nginx realip module. Validate with `nginx -t`, reload and compare a proxied request with a direct request carrying an untrusted header. Review the ranges when Cloudflare changes them. Never trust arbitrary remote peers to set the client IP. If another proxy sits between Cloudflare and nginx, verify its handling of forwarded addresses separately.

## Managed release storage

**Deprecated.** `tenants.static_release_root` and `tenants.static_release_quotas` are
still accepted, but do not set them on a new node. Accounts with the setting for
[earlier versions](#earlier-versions) keep everything in the home. See
[Move off the release volume](#move-off-the-release-volume). The other parts of this
section are about accounts without that setting.

This optional backend is for dedicated static nodes. With the setting
absent, the agent keeps releases in the home as before. With the backend
enabled, the writable live tree stays in the home, so normal File Manager
edits, backups and the account's hard disk and inode limits still apply.
The old release and the extracted candidate use a separate filesystem.
The agent checks the proposed total of live files and saved settings across
the account before a switch. It counts each site once, including changes
made since publication. Other home files and filesystem allocation overhead
still use space. A build may pass the logical check and hit a hard limit.

**Sizing the nginx file limit.** Each domain can open separate access and
error logs. At 1,000 sites the common soft limit of 1,024 descriptors is
too low even for configuration validation. Check the actual limits in
`/proc/<pid>/limits` for the agent, nginx master and workers. A tested
starting point for 1,000 sites is 65,536. On systemd hosts, use a service
drop-in with `LimitNOFILE=65536:524288` when the existing hard limit is
524,288. Keep a higher existing limit. Validate with `nginx -t`, reload
systemd and restart nginx in a maintenance window. A configuration reload
alone leaves the existing master process in place. Check the new limits
and both origin and public HTTP responses after the restart.

For the opt-in Linux test use a disposable host, a private network
namespace with loopback, and a shell with `ulimit -Sn 65536`. Set
`PH_TEST_ROUTING_1000=1` and `PHPANEL_TEST_NGINX=/usr/sbin/nginx` for
`go test -count=1 -timeout 15m -run '^TestRoutingWithLiveNginx$' ./internal/sites`.
It runs as root, creates and removes two temporary system accounts and
serves 1,000 test sites plus one neighbour on port 80. Never run this on a
customer node.

### Move off the release volume

An account with the [setting for earlier versions](#earlier-versions), also with
`keep` 0, keeps nothing on the volume. If it has no directory there, the agent makes
none and does not check the volume for room. Otherwise the agent moves its sites into
the home one by one, each at the first `Deploy`, `Activate` or `DeleteRelease`, in
`ApplyRevisions`, when a provisioning pass links a site that has no live version, or in
the hourly round, which gives each site 2 minutes. Accounts without the setting stay on
the volume.

The version before the live one becomes an earlier version in the home. Only files
that differ are copied, and they are checked before the copy on the volume goes. With
`keep` 0 only the assets for open pages are copied, and that version is gone. All other
versions of the site on the volume are removed, also older ones that were live. If the
call asks for one of them, the site stays on the volume for now.

A site that cannot be moved works as before, on the volume, and the next call tries
again. The log says `the site stays on the release volume` with the reason, for
example too little quota for the files that differ, a file that cannot be read, or
links that do not say which version is live. After another failure, such as a timeout,
the log says `move the site off the release volume`, and `Activate` can fail with
`INTERNAL`: call again. Moving removes no history to make room.
Until such a site is moved:

- A publish leaves only one version before the live one, whatever `keep` says.
- A call for a version that only the volume has, and that never was live, makes it
  live there. It can remove the version before the previous one.
- Two publishes there can leave earlier versions in the home that lack files. They
  are listed as `incomplete`.
- Its history makes no room for others, so a publish of another site of the
  account can be refused with `quota_exceeded`.
- Going back to an earlier version in the home answers `UNAVAILABLE` until the site
  is moved.

The first call for a site also moves it, so it can take longer. Moving copies one
file at a time. A site of 50,000 files took 134 seconds with `keep` 5 and 55 seconds with
`keep` 0, so the 2 minutes of one hourly round can be too short for it. A move that is
stopped, for example by the 2 minutes of the hourly round, goes on at the next try: the
files it already copied are read and compared, and only missing or changed ones are
copied. This also holds for the assets with `keep` 0. Run `ApplyRevisions` for the
account first.

The move starts over when what it copied is taken back:

- when a call makes a version live on the volume in between: a publish, or going back to a
  version that only the volume has;
- when a provisioning pass reads the live version of the site;
- when the move itself finds that the site has to stay for now, for example on a full
  quota or because a file cannot be read.

To take a node off the volume:

1. Check that the volume is mounted: `findmnt --mountpoint <root>` must print it. If
   instead each account has a mount of its own below the root, check each one with
   `findmnt --mountpoint <root>/<tenant-id>`; the root itself can then be a plain folder.
   Stop if one that the node's configuration has is missing: a volume that is not
   mounted looks empty, and so would its backup. An account that never had a mount has
   none to check.
2. Back up the homes and the volume together, outside the node.
3. Upgrade the agent. Have the panel send the setting for every account of the
   node, also those that keep nothing. An account with a published site needs `keep` of
   at least 1 to keep its rollback. With `keep` 0 the move deletes the version before the
   live one for good. Send 0 only where the customer chose that.
4. Repeat `ApplyRevisions` for each account until it answers `settled=true`. Allow 15
   minutes for each call: only one that gets through all sites of the account can answer
   that, see [the figures](grpc-services.md#siteservice). A site
   whose move failed counts as not settled until a later call, even when the rest of the
   work was done. Where the root is a plain folder with a mount for each account, an account
   that never had a mount there answers `settled=false` for ever. You can leave it out if the
   node's configuration has no mount for it and no `current` or `previous` of its sites
   leads to `managed/`.
5. Check the mounts again as in step 1. Right after that run `find <root> -type f` as
   root. It must print nothing. An `aquota.user` file directly on the volume belongs to
   its quotas and does not count. `settled` does not speak for domains that left their
   account, nor for accounts that are not on the node, so this check is needed too. For
   files it prints, see [below](#files-left-on-the-volume).
6. Make sure that the panel no longer asks for room on a release volume when it
   checks the capacity of this node.
7. Only then remove `static_release_root` and `static_release_quotas` from the
   configuration and restart the agent.
8. Before you unmount the volume, remove its mount from the requirements of the agent's
   systemd unit, or the agent may not start.

**When the volume is not mounted.** `ApplyRevisions` checks this too. The root must be on
another device than the home and than the folder it is in, or the account's own folder
must be a mount. Otherwise the call changes nothing, answers `settled=false`, and logs
`the release volume is not mounted`. The agent cannot see everything: when the root is a
mount and an account's own mount below it is missing, the empty folder looks like that of
an account without versions. Only `findmnt` shows that. Meanwhile sites that are in the
home work as usual, and calls for a site whose links lead to the volume fail. If a move was
stopped before and the account has `keep` 0, a publish or the hourly round can remove what
tells of it. The next move then deletes the version before the live one, also when `keep`
was raised meanwhile.

**Do not remove the settings earlier.** Without them the agent takes it that there is no
volume:

- A version that `previous` leads to on the volume is not listed, and nobody can go back to
  it. The link stays, and the log names the version once for each site after a start of the
  agent. If the settings come back, the site is moved with that version, with `keep` at
  least 1.
- While a version is live, a publish or going back replaces that link. Then nothing tells
  any more that the version on the volume was live.
- If `current` leads to the volume, calls for the site answer `path_conflict` or
  `FAILED_PRECONDITION`. Do not remove that link: put the settings back.
- Earlier versions in the home can go that tell which version on the volume is still
  needed.

If the settings were removed too early, back up the volume before you put them back. The
next move of a site deletes every version there that no link names.

#### Files left on the volume

Files under `<root>/<tenant-id>/sites/<domain>` can belong to a domain that left its
account. No later call moves them, and `settled` can be true all the same. If a move of
the domain was stopped and the account has `keep` 0, it stays false. The safe way is to
add the domain to the account again, with `keep` at least 1, and repeat `ApplyRevisions`.
With `keep` 0 the move deletes the version before the live one.

If that is not possible, look at `<home>/sites/<domain>/current` with `readlink`. Remove
the folder on the volume only if `current` leads to `releases/<id>` and that folder is
there in the home. In every other case, for example when it leads to `managed/<id>` or is
missing, the volume can have the only copy of the live version: do not remove it. If the
folder may go:

1. Back up `<root>/<tenant-id>/sites/<domain>`. It can hold the rollback of the site.
2. Remove that folder.
3. As the user of the account, remove the link `managed` in `<home>/sites/<domain>`, and
   `previous` if it leads to `managed/<id>`. With that `previous` left there, the site is
   never settled if the domain comes back while the settings are there.

If the site cannot come back, because the account has no use for the domain, or `current`
or the whole folder of the site is gone from the home, back up the folder on the volume,
and remove it only after the owner of the node agrees. Until then the volume stays.

A folder `<root>/<tenant-id>` can also belong to an account that is not on this node any
more. The agent does not remove it with the account unless `static_release_quotas` is on.
`ApplyRevisions` answers `NOT_FOUND` for such an account. Find out from the panel whose it
was. If the account should be here, have the panel send it again. If it was deleted, back
the folder up, and remove it only after the owner of the node agrees. If the call answers
`FAILED_PRECONDITION`, the account is being removed: let that finish first.

### Prepare a node

1. Take a consistent backup and stop concurrent writes for migration.
   Use a separate persistent filesystem mounted outside the homes and both
   staging roots. Set `tenants.static_release_root` to that mount, for
   example `/srv/static-releases`. The parent must be root-owned and only
   root may write it. Allow nginx and the tenant to traverse it.
2. Choose either automatic quotas (below) or manual preparation.
   For manual preparation, before enrolling each account, provision `<root>/<tenant-id>` with
   mode `0750` and the home owner's numeric UID and GID. Use the panel
   tenant ID. The worker refuses a wrong owner, unsafe parent, missing
   directory or a volume sharing the home device. Provision an independent
   quota and inode budget on the managed volume. The agent does not
   create mounts or change those quotas. Keep unused directories inaccessible
   before reusing a UID. Back up or retire them with the account.
3. Allow room for the previous release, incoming build and a temporary copy
   of the live files during an update. Budget separately for upload slots
   and node headroom. The agent serializes managed volume admission during
   extraction and preparation. Monitor both volumes. A small network
   delta can still require copying two full trees between filesystems.
4. Test an update, rollback, restore and direct edit on a disposable account.
   Existing history in a home stays charged until it is rotated out.
   Review the first cleanup before enabling this policy on existing nodes.
   Do not disable the mount or downgrade with managed links still in use.

### Automatic release quotas

On a dedicated Static node, mount ext4 with user quotas already enforced.
Install quotaon, setquota and repquota. Confirm `quotaon -pu /srv/static-releases`
reports enforcement on. Keep the root and every parent directory owned by
root and unwritable by group and others. Use a persistent UUID and require
both mounts in the agent systemd unit. Avoid nested mounts.
After backing up both trees and recording the current limits, enable

```yaml
tenants:
  static_release_root: /srv/static-releases
  static_release_quotas: true
```

The account must have a canonical lowercase UUID and a finite disk limit.
The agent uses its verified Unix IDs, creates the UUID directory with mode
0750 and checks the applied quota with repquota. A 512 MiB plan gets a
2 GiB release cap. In general the cap is four times the plan disk limit
and four times the larger of 50,000 and the plan hard inode limit.
The hard cap does not reserve blocks. For account creation and disk
increases the agent checks for free space on the release volume using
`1 GiB + 2 × account disk + min(account disk, 2 GiB + 256 MiB)`.

The first GiB protects the node. Two account-sized allowances cover saved
versions and a snapshot of editable live files. The tenant lock allows
one incoming site at a time. Its 2 GiB extraction ceiling includes files
reused by incremental deploys. The extra 256 MiB covers block rounding
and metadata for up to 50,000 entries on the usual 4 KiB filesystem.
A 15 GiB account needs 33.25 GiB available. The 512 MiB and 2 GiB plans
keep their existing requirements.

The worker still checks actual space before extraction and snapshotting.
Old versions on different domains can add up to more than the live files.
Size separately for concurrent customers, retained files and interrupted
operations. The agent never orders capacity.

The agent refuses missing mounts, wrong owners and failed quota checks.
A failed resume leaves the account locked. Suspension proceeds even when
the volume is unavailable. Reconciliation retries and corrects changed limits.
Reducing a cap does not erase existing data. If usage exceeds the new cap,
writes can fail until usage drops or the cap is raised. On confirmed account
teardown the agent removes that account's managed directory and clears
its release quota before freeing the UID. Review retention before enabling.

For a disposable Linux integration run, isolate mounts and users, create
`phqlab` with UID and GID 42017 and a home at `/srv/labhome`, and mount an
empty 6 GiB ext4 loop device with user quotas at `/srv/quota-lab`.
Run `PHPANEL_RELEASE_QUOTA_LAB=private-loopback go test -race -count=1 -run TestReleaseLoopback ./internal/quota`
as root only inside that environment.

### Switch and recover

The unprivileged worker copies the old tree before changing any live link.
It keeps nginx on the old content through a temporary link while it makes
room for the new tree in the home. Only the final link changes run under
the nginx configuration lock. During recovery the worker reads the pending
ID and original rollback link, then restores the editable copy or completes
a committed move. A reconciliation pass or retry runs recovery. If a
volume fails, restore access and free space on it before retrying. Keep
the managed volume available while serving, including for previous assets.

File Manager mutations and panel restores share the account lock with
publishing. Independent shell and SFTP writers do not take this lock.
Quiesce them during publishes and restores. The managed backend requires
regular files and directories. Resolve symlinks inside a build before
using it. Treat `managed`, `current`, `previous` and `.ph-*` in each
site directory as agent metadata. Keep a separate source backup.
