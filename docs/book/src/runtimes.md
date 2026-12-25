# Runtime Templates

Runtime definitions tell the agent how to install, configure, launch, and
health-check tenant application runtimes. Built-in definitions cover PHP,
Python, Node.js, and static sites; operators can override them on disk or let
the panel push the managed operator layer through `SetRuntimes`.

## Definition Layers

Definitions are loaded from three layers:

1. Built-in YAML files embedded in the agent binary.
2. Operator-maintained YAML files in `runtimes.definitions_dir`.
3. Panel-managed YAML files in `runtimes.definitions_dir/operator`.

Later layers override earlier layers by runtime name. The panel-managed layer is
authoritative for runtimes sent by `SetRuntimes`: files present in the operator
subdirectory but absent from the push are removed.

The default paths are:

```yaml
runtimes:
  definitions_dir: "/etc/phpanel/runtimes"
  nsjail_profiles_dir: "/etc/phpanel/nsjail"
  require_nsjail: true
```

## Schema

Each YAML file contains one runtime family and one or more versions:

```yaml
name: php
versions:
  - id: "8.4"
    binary: /usr/sbin/php-fpm8.4
    args: ["--nodaemonize", "--fpm-config", "{{.FpmConfigPath}}"]
    socket_type: unix
    packages:
      debian:
        - php8.4-fpm
        - php8.4-cli
      rhel:
        - php84-php-fpm
        - php84-php-cli
    config_template: "php-fpm-pool.conf.tmpl"
    nsjail_profile: "php.cfg"
    env:
      APP_ENV: production
    health_check:
      type: socket_connect
      timeout: 5s
```

| Field | Required | Description |
|---|---:|---|
| `name` | yes | Runtime family selected by tenants, for example `php`, `python`, `node`, or `static`. |
| `versions[].id` | yes | Version selected by tenants. |
| `versions[].binary` | no | Executable path. Empty means no process is launched. |
| `versions[].args` | no | Process arguments. Values may use runtime template placeholders. |
| `versions[].socket_type` | no | `unix` for supervised app sockets, or `none` for static/no-process runtimes. |
| `versions[].socket_path` | no | Deprecated. The agent always places the socket itself (see [Socket isolation](#socket-isolation)). When set, it must render to that path (`{{.SocketDir}}/{{.Username}}.sock`) or to the pre-isolation `<socket_dir>/<username>.sock` spelling that definitions materialised by earlier agents carry; any other value fails provisioning. |
| `versions[].packages` | no | Package names by exact distro (for example `debian-13`) or platform family (`debian` or `rhel`). Exact distro keys take precedence. |
| `versions[].config_template` | no | Generated config template name. `php-fpm-pool.conf.tmpl` is supported today. |
| `versions[].nsjail_profile` | no | Relative seccomp policy file under `runtimes.nsjail_profiles_dir`. |
| `versions[].env` | no | Environment variables for the runtime process. Values may use runtime template placeholders. See [Runtime Environment](#runtime-environment). |
| `versions[].health_check` | no | `socket_connect` requires each new process to answer on its socket (see [Health Checks](#health-checks)). `none` skips the probe. |

The static runtime uses `socket_type: none` and does not launch a process:

```yaml
name: static
versions:
  - id: "1"
    socket_type: none
    health_check:
      type: none
```

## Template Placeholders

The agent renders Go `text/template` placeholders in `args`, `socket_path`, and
`env` values.

| Placeholder | Description |
|---|---|
| `{{.Username}}` | Tenant system username. |
| `{{.HomeDir}}` | Tenant home directory. |
| `{{.Entrypoint}}` | Tenant runtime entrypoint from panel state. Required for Node.js and Python. |
| `{{.ListenFD}}` | The descriptor number of the pool's listening socket, always `3`. A unix runtime serves this descriptor (see [Socket isolation](#socket-isolation)). |
| `{{.SocketDir}}` | The tenant's socket directory, `<socket_dir>/<username>` (usually `/run/phpanel/<username>`). Only valid in `socket_path`. |
| `{{.SocketPath}}` | Socket path for this pool inside the tenant socket directory: `<username>.sock` for the default PHP pool and for single-process runtimes, `<username>.php-<version>.sock` for MultiPHP override pools. Only valid in `socket_path`. |
| `{{.Workers}}` | Worker count, default `2`, overridden by tenant runtime setting `workers`. |
| `{{.RuntimeConfigDir}}` | Per-tenant generated runtime config directory. |
| `{{.FpmConfigPath}}` | Generated PHP-FPM pool config path. |
| `{{index .Settings "key"}}` | Tenant runtime setting lookup. |

A definition whose `args` or `env` use `{{.SocketDir}}` or `{{.SocketPath}}`
is refused both at `SetRuntimes` and at pool rendering, even if the reference
is in an inactive branch. Serve `{{.ListenFD}}` instead.

Tenant-provided runtime environment values override definition-level values
with the same key. The final environment is rendered in stable key order so
unchanged runtime processes remain eligible for the reconcile skip guard.

## Runtime Environment

The runtime environment is the definition's `env` merged with the tenant's
runtime `env` from panel state (tenant values win). It is meant for the
tenant's own application process.

With nsjail it is written into the tenant's jail config as `envar` entries.
nsjail clears the jailed process's environment and sets exactly those
entries, so the values reach the runtime without ever being placed in the
environment of the nsjail process itself, which runs as root. The jail config
can therefore carry tenant secrets and is written mode `0600`. A change to the
environment changes the jail config and restarts the pool. If an attempt saves
the config but fails before restarting, the next successful reconcile still
replaces the process, even if the requested environment changes again in the
meantime. This also handles supervisor crash restarts during a failed reconcile.

Tenant env is untrusted and is checked before anything is written or started:

- names must match `[A-Za-z_][A-Za-z0-9_]*`, at most 128 bytes;
- `LD_*` (any case) and `GCONV_PATH` are refused, since they make the dynamic
  loader or glibc load a shared object;
- values may not contain NUL, CR, or LF and are at most 4096 bytes;
- at most 64 variables;
- `PHPANEL_LISTEN_FD` and `FPM_SOCKETS` are refused, since the agent sets them.

The direct launcher (macOS development, or Linux without nsjail when
`runtimes.require_nsjail` is off) has no jail: the runtime binary is the
launched process. A root agent starts it as the tenant's uid and gid, which
must clear the tenant id floor, or refuses the launch; it gets the definition
env and none of the agent's own environment. An unprivileged agent (a
development box) runs it as itself. Tenant env is refused there with an error;
definition env still applies to that process.

On upgrade from a root-run direct PHP master, the agent moves an existing
root-owned `logs/php-fpm.log` to a unique `.php-fpm.log.root-*` name in the same
directory before launching PHP. The archive keeps its original inode,
ownership, permissions and contents; operators can retrieve it as root. PHP
creates a fresh log as the tenant. This migration uses directory descriptors
and does not follow symlinks, open special files, or change an existing file's
ownership. Tenant-owned logs and jailed launches are unchanged.

What a node or python app prints goes to `<home>/logs/runtime.log`, which the
tenant owns and logrotate rotates daily. All apps of the account share it.
Rotation copies and truncates the log so a running app keeps writing to it.
The app still starts if the log is unsafe, but its output is discarded.

## PHP Settings

A PHP tenant's runtime settings (the panel's php.ini overrides) are written into
each pool file as `php_admin_value[<directive>] = <value>`, so `ini_set()` cannot
undo them. `workers` is the agent's own setting and is not written. The agent
accepts only the directives the panel offers, each with a fixed value syntax:

| Directives | Value |
|---|---|
| `memory_limit`, `post_max_size`, `upload_max_filesize` | Digits with an optional `K`, `M`, or `G` suffix. |
| `max_execution_time`, `max_input_time`, `max_file_uploads`, `max_input_vars`, `error_reporting`, `default_socket_timeout`, `session.gc_maxlifetime` | An integer with an optional sign. |
| `display_errors` | `on`, `off`, `true`, `false`, `1`, or `0`, in any case. |
| `date.timezone` | A time zone name: letters, digits, `_`, `+`, `-`, and `/`, starting with a letter. |

Values are at most 128 bytes. Any other directive, and any value outside its
syntax (newlines, `[`, `]`, `;`, quotes, `=`, `${...}`, spaces, or expression
operators that php-fpm would parse as configuration), fails the tenant's PHP
provisioning with an error naming the directive. The running pools keep their
last valid configuration; nothing is silently dropped. A directive added to the
panel's allowlist must also be added to the agent before tenants can use it.

nginx rounds `post_max_size` up to whole MiB for `client_max_body_size`,
with a minimum of 10 MiB and a maximum of 512 MiB. Setting `post_max_size`
to zero selects that maximum. The [WAF](waf.md) in blocking mode caps
the result at 64 MiB for the domain and its subdomains. Detection mode
leaves the nginx limit unchanged. A lower disk quota always takes precedence,
down to the exact byte. PHP still applies its own limits.

## Packages

Package installation happens during tenant runtime provisioning. The agent
first looks up the concrete `Platform.String()` key and then falls back to the
`Platform.ID()` family key.

Package keys can target either a whole platform family or one exact distro.
Exact distro keys take precedence over family keys:

| Key | Platforms |
|---|---|
| `debian` | Debian and Ubuntu package providers. |
| `rhel` | AlmaLinux/RHEL-family package providers. |
| `<distro>-<version>` | One detected distro release, for example `debian-13`, `ubuntu-26.04`, or `almalinux-10`. |

### PHP extensions

Every built-in PHP version installs the distro's PHP base modules plus
`mysql`, `pgsql`, `curl`, `mbstring`, `xml`, `zip`, `gd`, `intl` and `bcmath`,
and the PECL and bundled extensions `imagick`, `redis`, `igbinary`, `soap`,
`gmp` and `sqlite3` (Debian family). The packages enable each module for every
SAPI by default. There is no per-tenant choice. OPcache
ships with the CLI package on 8.3 and 8.4 and is built into 8.5. The heartbeat
reports which of the six have FPM configuration entries (see
[Node capabilities](control-channel.md#node-capabilities)). `imagick` reads
ImageMagick's `policy.xml` under `/etc`, which the jail sees read-only.

On-disk copies of the built-in files that an earlier release wrote and nobody
edited are replaced with the current built-in at startup, so an upgraded node
installs the new packages. Edited copies and symbolic links stay operator
overrides and keep their own package lists. Replacing a built-in copy leaves
other hard links to the old file unchanged.

When a runtime version declares packages but neither its exact distro nor its
platform family has an entry, provisioning rejects that version before package
installation or process launch. This prevents a fleet-wide catalog entry from
trying to launch an interpreter that the current host cannot install.

The built-in Python catalog follows the first-release distro matrix:

| Host distro | Built-in Python | Required application server |
|---|---:|---|
| Ubuntu 26.04 | 3.14 | `python3-gunicorn` |
| Ubuntu 24.04 | 3.12 | `python3-gunicorn` |
| Debian 13 | 3.13 | `python3-gunicorn` |

The AlmaLinux 10 definition retains Python 3.12 with `python3-gunicorn`
from EPEL, but RHEL-family release validation is deferred beyond 1.0.

Edited on-disk runtime definitions override the built-ins. On Ubuntu 24.04,
if an older Python 3.12 definition lacks an Ubuntu package mapping, add
`ubuntu-24.04: [python3.12, python3.12-venv, python3-pip, python3-gunicorn]`
under that version's `packages` and restart the agent. Preserve any local
customizations.

Package installation is synchronous today. If a package cannot be installed,
including a missing package that no configured source offers, tenant provisioning
fails and the error is returned to the panel. Installed packages remain usable
when their source is offline or removed. Package database or repository query
failures stop provisioning instead of reporting a partial result as availability.

This is also the first-release behavior. Host bootstrap installs the package
union for every registered runtime definition, skipping and logging packages
the host cannot install, so provision-time package install
normally has nothing new to do. A failed package manager run, such as a mirror
dropping connections, is repeated after 30 seconds and again after 2 minutes
before bootstrap continues; agent startup waits for these attempts. Packages no
configured source offers are not retried. Stopping the agent during a retry
wait ends bootstrap without running later setup steps or triggering rollback.
Bootstrap validation checks the binaries for installed or available PHP versions.
On Ubuntu 26.04 the agent uses the distro PHP archive and removes only its own
obsolete supplemental source list;
operator-owned lists and lists on unknown releases are preserved with an error.
Keeping the provision-time install synchronous
is the fallback for operator-pushed runtime definitions that add packages after
bootstrap; failures are visible as `runtime_progress` events with
`step=package_install` and `status=failed`.

## Health Checks

`socket_connect` checks a pool at launch. After a crash, the next reconciliation
checks the replacement process even though it uses the same socket. Enabling
the check on a running pool also requires a reply on the next reconciliation.
The timeout defaults to ten seconds. php-fpm must return a complete FastCGI
management reply to `FCGI_GET_VALUES`. Other runtimes must answer a malformed
request line with an HTTP status line. Accepting a connection alone does not
count.

The agent verifies socket identity, owner, group and permissions on every
reconciliation. It repeats these checks before each retry, after a reply and
at timeout. Setting `type: none` skips the protocol probe. The socket must
still belong to the pool.

Once a process has answered, the agent skips further probes while that process
keeps running so busy workers can finish their requests. A restarted process
that does not answer in time is reported as not ready but keeps running.
It may be busy with requests queued while it was down. The agent checks again
on the next reconciliation. A wrong answer or a replaced socket stops the
pool, removes its socket and returns an error. Closing the connection partway
through a reply counts as a wrong answer.
Canceling a recheck leaves the pool running. A process that restarts during a
check must pass its own check before the agent reports recovery.

## Socket Isolation

nginx reaches every socketed runtime at `<socket_dir>/<username>/<pool>.sock`.
Both sides resolve that path through `provisioner.TenantSocketPath`, so they
cannot disagree. The agent, not the runtime, binds the socket:

| Path | Owner | Mode | Who creates entries |
|---|---|---:|---|
| `<socket_dir>` (default `/run/phpanel`) | root | `0755` | the agent only |
| `<socket_dir>/<username>` | root, tenant group | `0710` | the agent only |
| `<socket_dir>/<username>/<pool>.sock` | root, tenant group | `0660` | the agent only |

Before each launch the agent binds the pool's socket in the tenant directory
and passes the listening descriptor to the runtime as file descriptor 3. The
runtime never sees a socket directory: nsjail passes the descriptor
(`pass_fd`) and mounts no socket path into the jail. The tenant cannot remove,
rename, or replace a name in its socket directory, so it cannot point its own
vhost's backend at another tenant's pool or at any other socket the web server
can open. The web server reaches the socket through its membership in the
tenant group, which grants traversal but not listing or writing.

Each runtime serves the passed descriptor:

| Runtime | How it serves descriptor 3 |
|---|---|
| php-fpm | The agent sets `FPM_SOCKETS=<socket path>=3`; the pool's `listen` line names the same path, so php-fpm adopts the descriptor instead of binding. |
| gunicorn | `--bind fd://{{.ListenFD}}` in the definition's `args`. |
| node | The definition preloads `/usr/lib/phpanel/node-socket-wrapper.js`, shipped in the agent package. The application's first `listen()` call serves the descriptor, whatever port or path it names. |

Every unix runtime also gets `PHPANEL_LISTEN_FD=3` in its environment. An
operator definition for another server must serve that descriptor.

The listener stays open while the supervisor restarts a crashed runtime, so
connections can queue. Reconciliation reports a restart in progress and
leaves the queue intact. Runtimes keep running while the agent restarts. When
the new agent starts a pool, it first stops the copy the previous agent left:
it checks the inherited listening socket even if the app changed its process
title. It also recognizes the jail monitor and stops descendants inside the
tenant's cgroup. If inspection or cleanup fails, the new pool waits for the
next reconciliation. Other pools and scheduled jobs keep running.

If the supervisor gives up, the agent closes the
listener. The next reconciliation starts a new pool. Replacing, stopping,
suspending or deleting a pool closes its listener and removes the socket.
The agent refuses to launch while the shared directory is writable by anyone
but the agent, and before binding replaces anything at the tenant directory
name that is not its own directory, resetting the owner and mode through a
descriptor opened with `O_NOFOLLOW`. Bootstrap rejects noncanonical paths
(including trailing slashes) and symlinks at the shared directory before
changing ownership or permissions. Cleanup applies the same shared-directory
checks and walks tenant socket entries through `O_NOFOLLOW` directory
descriptors: a leftover directory symlink is removed itself, never followed.
Enumeration errors fail reconciliation instead of silently skipping cleanup.
Deprovision removes the tenant's socket directory.

Agents before this release let each tenant own its socket directory and bind
its own socket. On upgrade the first reconcile replaces each tenant-owned
directory with the agent-owned one and restarts every pool on the new socket.
Unmodified python and node definitions that earlier agents wrote to the
definitions directory are replaced with the current ones; a definition the
operator changed that still binds the socket path is refused until it serves
`{{.ListenFD}}`.

### Migration From The Shared Directory

Earlier agents made `<socket_dir>` world-writable with the sticky bit and every
pool listened directly in it. On an upgraded node:

1. Host bootstrap makes `<socket_dir>` root-owned `0755` on agent start, then
   removes entries named after a tenant that the tenant does not own: sockets or
   per-tenant directories owned by another uid, entries for accounts that no
   longer exist, and any non-socket at a socket name. Sockets the named tenant
   owns stay, because nginx still routes to them, and so does a tenant
   directory the agent owns with mode `0710`. Compatibility symlinks are
   kept only if root owns them, the tenant account still exists, and the target
   is exactly `<username>/<socket-name>`; ownership alone is not trusted.
2. The first reconcile moves each pool into the tenant directory. Once the pool
   is running, the agent atomically publishes a root-owned symlink at the old
   name. It does so even if reboot, bootstrap cleanup, or a runtime exit removed
   that name: nginx may still use it. Every desired pool, including new tenants,
   gets this alias, and subsequent reconciles repair missing aliases without
   restarting healthy pools.
3. The web provisioner rewrites the tenant's vhosts to the new path. Aliases
   survive both failed and successful reloads: reload success only acknowledges
   a signal, and draining nginx workers may still use the previous paths. The
   runtime provisioner keeps the aliases until the pool is no longer desired,
   suspended, or deprovisioned.

Old names that no desired pool answers to are removed during the move, and
suspend and deprovision remove any that remain.

## nsjail Profiles

When the Linux production launcher is sandboxed, the runtime provisioner writes
a per-tenant `nsjail.cfg` and launches the runtime through nsjail. The
`nsjail_profile` value is resolved relative to `runtimes.nsjail_profiles_dir`;
absolute paths and `..` escapes are invalid. A runtime that declares no
`nsjail_profile` has no seccomp policy by design and runs under namespace and
cgroup confinement only.

Production nodes should keep `runtimes.require_nsjail: true`. With that setting
enabled, Linux startup fails closed if the nsjail binary is unavailable, and a
Provision fails closed if a runtime declares an `nsjail_profile` whose file is
missing from `runtimes.nsjail_profiles_dir` or is not a regular file — the
tenant is not launched without its seccomp filter. With `require_nsjail` unset
(development or explicitly accepted risk), a missing or invalid profile is
tolerated and the rendered config skips the seccomp block while keeping
namespace and cgroup confinement.

The jail's `/etc` is generated: the tenant's own account, the host's name
resolution files and a read-only allowlist of host paths. See
[Jail /etc](security.md#jail-etc). A runtime that reads another file under
`/etc` must have it added to that allowlist.

The agent copies nonempty `/etc/hosts` and `/etc/resolv.conf` into each
jail. Missing files stay absent. Each source, including the target of a
resolver symlink, must be a world-readable regular file of at most 256 KiB.
Otherwise provisioning stops before replacing the running pool. Direct
launches use the host resolver without taking these copies.

On RHEL, the jail includes the system crypto policy back ends. A Remi
PHP-FPM pool also gets read-only access to its version's `root/usr`,
`php.ini` and `php.d`. Other Remi versions and host pool definitions stay
outside the jail.

### Core Scheduling

`runtimes.use_core_scheduling: true` puts every tenant jail in its own Linux
core-scheduling group (`PR_SCHED_CORE`), so one tenant's threads never share an
SMT sibling with another tenant's. It is opt-in and off by default because it
depends on the host: the kernel must be 5.14 or newer and built with
`CONFIG_SCHED_CORE`, the machine must have SMT, and the installed nsjail must
know the `use_core_scheduling` config field (ph-panel-nsjail 3.6-3 or newer).

The agent probes both at startup. When either is missing it logs a warning with
the reason and renders jails without the field, rather than honouring the
request: nsjail aborts a launch whose `PR_SCHED_CORE_CREATE` fails, and an older
nsjail refuses to parse a config carrying an unknown field, so a blind request
would take every tenant runtime on the node down.

## Push And Migration Behavior

`SetRuntimes` writes the panel-managed YAML layer and hot-reloads the in-memory
runtime registry. New provisions and reconciliations use the reloaded
definitions. Existing tenant supervisors keep running the already-resolved
binary and arguments until the tenant is reprovisioned, resumed, or reconciled
through a runtime-changing desired-state diff. This next-provision behavior is
the release behavior for the first OSS release; it avoids surprise restarts when
an operator edits the catalog.

Before removing or narrowing a runtime version in production, migrate affected
tenants in the panel to a supported target version and verify the manual runtime
catalog push result. With per-domain PHP (MultiPHP) a version can also be
referenced by `Domain.php_version` overrides: a pool whose version disappears
from the catalog fails its next provision (sibling pools keep running and the
error is reported), so clear or migrate domain overrides too. If that partial
plan would transfer a config, jail, or socket path from the unresolved pool to
a sibling, the sibling is not started and the incumbent's files remain
untouched until the catalog is valid again.

A PHP tenant runs one pool per distinct version referenced by its domains and
subdomains. Unchanged pools are left running across provisions and reconcile
passes; a pool restarts only when its launch spec, generated pool config, or
pool-specific jail config actually changed, and pools no longer referenced
are stopped and their conf, jail, and socket files removed. The default pool
uses `nsjail.cfg`; override pools use `nsjail-php-<version>.cfg`, preventing a
version-specific seccomp profile from being reused by a sibling pool.
The domains of a pool share its settings, so the pool sets no `doc_root`: PHP
would then open every script below that one root. It runs the script path nginx
sends for the requested domain.
If a default-version change transfers those paths between two desired pools,
the agent stops every old owner and unlinks its socket before launching either
replacement.
Suspend keeps rendered configuration and the tenant socket directory but stops
every pool and unlinks its socket; Resume provisions the pools again without a
stale inode blocking bind.
If a process cannot be stopped, suspend and deprovision fail and preserve that
process's socket plus the shared config and cgroup state for an idempotent retry.

Runtime provisioning emits `runtime_progress` events when the control channel is
enabled. The panel stores those events in `node_events` with the operation,
step, status, tenant, runtime, version, and error metadata.
