# Threat Model

This model covers the privileged agent process, local desired-state store,
tenant provisioners, runtime launchers, and agent-hosted gRPC services. The
panel-side control-plane model is documented in the panel book.

## Assets

- The agent private key and CA certificate in `certs_dir`.
- The state key at `state.key_path`, which wraps the key that encrypts
  secrets in the state database.
- The encrypted bbolt desired-state database, backup configuration, ACME
  account keys, runtime definitions, and queued events.
- Tenant Unix users, home directories, databases, mailboxes, DNS zones,
  cron entries, runtime sockets, and cgroup/nftables state.
- Host-level services managed by the agent: Nginx, Knot, MariaDB,
  PostgreSQL, Postfix, Dovecot, OpenDKIM, rspamd, restic, and nsjail.

## Trust Boundaries

- Panel to agent gRPC: normal calls require mutual TLS, a chain to the panel
  CA, and the panel's own leaf (CN `phpanel-core` with client-auth usage).
  Agent leaves share that CA, so the chain alone does not identify the
  panel. Bootstrap is constrained to the first registration flow.
- Agent process to tenant runtime: tenant code is untrusted and must run as
  the tenant user inside nsjail when production isolation is required.
- Agent process to file worker: file operations run in a subprocess that
  drops to tenant UID/GID and confines paths to the tenant home.
- Agent to host package/system tools: package managers and service reloads
  are trusted host operations and must be driven only from validated desired
  state.
- Agent to S3-compatible backup storage: restic encryption protects backup
  contents if object storage is disclosed.

## Primary Threats And Controls

| Threat | Control |
|---|---|
| Forged panel command | mTLS verification against the bootstrapped CA, then an identity check that accepts only the panel's own leaf (CN `phpanel-core`, client-auth usage) on every non-bootstrap RPC. |
| Hijacked registration before the panel bootstraps the agent | Both bootstrap RPCs verify the peer's leaf against the pinned CA and require the panel identity; `Finalize` also needs a prior token-checked `Initiate` on the same transport connection and verifies the issued certificate against the pinned CA and the agent key before any write. Once registered, both RPCs refuse. |
| Compromised node calls another node's agent | Agent leaves chain to the same CA but carry the node UUID as CN, so every agent refuses them with `PermissionDenied`; root on one node does not reach the file, database, migration, or provisioning RPCs of another. |
| Stolen or copied agent state file | State secrets are AES-256-GCM encrypted under a data key wrapped by a key derived from the state key file, which lives outside the state directory; a copied state file or snapshot still needs the state key or, for migrated databases, the original identity key and machine ID for the retained legacy wrapping. |
| Tenant path traversal through FileService | Linux reads and chmod use `openat2` with `RESOLVE_BENEATH`; the other path operations walk the path from a descriptor of the home and refuse a link that leads out of it; file workers drop privileges before accessing tenant paths. |
| Tenant plants a symbolic link or FIFO where the agent writes as root | Root-phase writes into a tenant home go through `internal/tenantfs`: each entry is opened with `O_NOFOLLOW` and `O_NONBLOCK` relative to an open directory, files are replaced by temporary file and rename, and ownership is set only through descriptors. |
| Tenant reads another tenant's files | Unix ownership, home-directory confinement, nsjail mount namespace, and file-worker privilege dropping. |
| Tenant reads host or other tenants' configuration from a runtime | The jail's generated `/etc` lists only the tenant's account and an allowlist of read-only host paths. Cron jobs and tenant commands still run outside a jail. |
| Tenant steers the RHEL SELinux relabel with a symbolic link | Document roots are opened from the tenant home without following links before any `chcon` runs, and `chcon -h -R -P` receives the opened directory as a descriptor, so neither a planted nor a later-swapped link redirects it. See [SELinux labels on RHEL](security.md#selinux-labels-on-rhel). |
| Tenant serves another tenant's files through a symbolic link in its document root | The web server user is in every tenant group, so every tenant vhost sets `disable_symlinks if_not_owner` from the tenant home down; nginx refuses a link whose owner differs from its target's. Directory listings still show a link target's size and time. See [Symbolic links in document roots](security.md#symbolic-links-in-document-roots). |
| Tenant redirects a root-opened log path with a symlink | nginx writes tenant logs to the root-owned `/var/log/phpanel/domlogs/<username>/`, never under the tenant home; the agent creates those directories without following symlinks and reads tenant logs only as confined, non-blocking, regular-file opens. See [Tenant web logs](security.md#tenant-web-logs). |
| Hostile static site archive | The file worker unpacks it as the tenant, so quota and permissions apply. Names and links that lead out of the archive are refused, and everything a small archive can multiply is bounded before anything is written: the extracted size, the number of entries with the folders their paths imply, the depth of a path, the targets of links, the headers of a `.tar.gz` and the list of a `.zip`. See [Static site releases](security.md#static-site-releases). |
| Tenant injects nginx directives through `pidgin.toml` | Settings are parsed and every value is escaped before it is written to an agent-owned rules file, which must pass `nginx -t`. See [Static site releases](security.md#static-site-releases). |
| One static site's rules break nginx for every tenant | Refused rules are replaced by the last accepted ones before the config lock is released. A missing rules file is put back before every check, and one that a killed agent left unchecked is replaced. |
| Tenant escapes runtime sandbox | nsjail namespaces, seccomp profile, cgroup v2 limits, nftables rules, and optional `runtimes.require_nsjail` fail-closed startup. |
| Tenant observes another tenant through an SMT side channel | Opt-in `runtimes.use_core_scheduling` gives each jail its own core-scheduling cookie, so the scheduler never co-locates two tenants on sibling hyperthreads. Needs kernel >= 5.14 with `CONFIG_SCHED_CORE` and nsjail >= 3.6-3; the agent probes both and logs when it cannot honour the request. |
| Tenant exhausts host resources | cgroup CPU/memory/pids/io controls on every tenant, applied to runtime processes and to cron jobs (which do not run outside the tenant cgroup), disk quotas, and per-tenant service configuration. On ZFS, where cgroup `io.max` does not apply, an opt-in soft I/O throttle duty-cycles over-budget tenants via the cgroup freezer. |
| Soft I/O throttle starves a tenant | The freezer enforcer caps any freeze to `max_fraction` of a window and `max_freeze`, never holds a freeze across windows, and guarantees a thaw on slice end, shutdown, panic, and stale-freeze cleanup at startup, so a tenant is slowed, not halted. |
| Compromised backup repository | restic encrypts snapshots before upload; repository passphrases live in the agent's encrypted state. |
| Malicious update payload | GPG signature, SHA-256 checksum verification, self-test before swap, and systemd rollback. |
| Drift or partial provisioning | Desired state is persisted locally; operations are idempotent; reconciler and orphan inventory expose drift. |

## Assumptions

- Operators protect root access on the agent host and install the agent only
  on supported Linux distributions.
- Production runtime isolation sets `runtimes.require_nsjail: true`; optional
  direct-launch fallback is for development or explicitly accepted risk.
- The panel CA fingerprint used at bootstrap is transferred over a trusted
  operator channel.
- Host packages such as Nginx, database servers, mail daemons, restic, and
  nsjail are installed from trusted distro or configured package sources.

## Out Of Scope

- Physical host compromise or malicious root on the agent host.
- Vulnerabilities inside tenant applications, except where agent isolation
  boundaries fail.
- Kernel container-escape vulnerabilities that bypass namespaces/seccomp.
- Object-storage provider compromise beyond disclosure of encrypted restic
  repository data.
