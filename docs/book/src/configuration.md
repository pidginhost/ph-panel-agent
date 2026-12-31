# Configuration

The agent reads its configuration from a YAML file (default: `/etc/phpanel/agent.yaml`). Environment variables can override any setting using the `PHPANEL_` prefix with double underscores for nesting (e.g., `PHPANEL_BOOTSTRAP__TOKEN=xxx`).

A complete example is provided in [`configs/agent.example.yaml`](https://github.com/pidginhost/ph-panel-agent/blob/main/configs/agent.example.yaml).

## CSM integration

When `provisioners.security.csm: "csm"` is enabled, phpanel-agent renders only `/etc/csm/conf.d/00-phpanel.yaml`, `/etc/csm/conf.d/10-phpanel-runtime.yaml`, `/etc/csm/runtime.env`, and the matching systemd drop-in. A DNS cluster node also gets `/etc/csm/conf.d/20-phpanel-dns-cluster.yaml` (see [DNS Clustering](dns-clustering.md#firewall)). It never edits the main CSM config (`/etc/csm/csm.yaml`, or the legacy `/opt/csm/csm.yaml`). The panel-generated installer fills `webhook_hmac` and `verdict_hmac`; leave them empty only for standalone CSM because the agent will generate local secrets the panel cannot verify.

CSM's web UI and API listen on `127.0.0.1:<webui_port>` (default 9443) and are
not reachable from the network. The agent generates one admin token on first
use, stores it at `/etc/phpanel/csm/webui-admin-token` (mode `0600`, directory
`0700`) and renders it as the `phpanel-agent` token in the runtime fragment,
which is written mode `0600`. The token never leaves the node: the panel lists
and lifts CSM blocks through the agent's
[`CSMService`](grpc-services.md#csmservice), which calls CSM's API on loopback.

The keys `webui_token`, `upstream_url` and `upstream_token` are deprecated.
Existing files that set them still load; the agent logs a warning and ignores
them. It no longer renders the old `phpanel-readonly` token or
`reputation.upstream`, and `runtime.env` no longer carries `CSM_UPSTREAM_TOKEN`.

The CSM profile reads reputation from rspamd's controller. The agent installs
rspamd only when `mail.spam` is `rspamd`, so on other nodes the runtime
fragment turns `reputation.rspamd` off.

Before restarting for a managed `conf.d` change, the agent validates the merged
CSM configuration and re-hashes what it changed. When `csm capabilities` lists
`confd.rehash.fragment.v1`, it runs `csm rehash --fragment <name>` for each
changed agent fragment (`00-phpanel.yaml`, `10-phpanel-runtime.yaml`,
`20-phpanel-dns-cluster.yaml`) and
nothing else:

- Exit 0: the fragments are re-hashed and CSM restarts.
- Exit 5 (no per-fragment baseline yet): the agent falls back once to the
  whole-directory `csm rehash` described below.
- Exit 4: something else in `conf.d`, the main config or the CSM binary
  changed. The agent neither re-hashes nor restarts, and bootstrap reports an
  error carrying CSM's output. Long output keeps its last 2 KiB, where CSM
  names the reason. Treat it as possible tampering: review the
  changes before accepting them with `csm rehash`. The next bootstrap retries
  the pending update and restart.
- Any other failure: an error, and no restart.

A CSM without the capability, or without the `capabilities` command, gets the
whole-directory `csm rehash`, and the agent emits a warning naming the
fragments it changed for an auditable trust update. A failure of that rehash
stops service start and restart too. Environment-only and systemd-only
changes never trigger a rehash. A validation failure leaves the running daemon
untouched. Before publishing each managed file, the agent records a pending
update beside it. Pending updates survive failed validation, rehash or restart
and are retried on the next bootstrap, even when the rendered bytes match.
Only successful service reconciliation clears them. Retrying a rejected
fragment update still requires the integrity check to pass.

After a change the agent enables CSM and restarts it. A restart starts a
stopped unit, so a first install starts CSM once, on the new configuration.
After a configuration change it then runs `csm baseline`, which is a request
to the running daemon. CSM records a baseline only on a host with no CSM
history yet and otherwise asks for `--confirm`, which the agent never passes.
Baseline is best effort: a failure is a warning, and the agent stops waiting
after two minutes while the daemon finishes the scan.

The runtime fragment sets `account_roots` to `<tenants.home_base>/*/public_html`.
CSM scans those trees and limits file remediation and quarantine restore to
them. Panel document roots default to `public_html` and its subdirectories; a
domain with a custom root elsewhere in the home (such as an addon domain
imported from cPanel at `<home>/<domain>`) is not scanned. Add such roots in an
operator `conf.d` fragment. The agent never renders `<home_base>/*`, which
would expose mail and private files to remediation. A `home_base` that is not
an absolute path below `/`, or that holds a glob character, renders no root.
CSM's unit grants write access to `/home` only; for another `home_base`, install
the drop-in `csm systemd-roots` prints.

CSM and rspamd's spam filtering share a local Redis-compatible state backend.
Enabling either consumer installs and starts `redis-server` on Debian-family
hosts or `valkey` on RHEL-family hosts. `phpanel-agent --validate-bootstrap` fails its
`redis service` check unless the matching unit is both enabled and active.

`auto_response: true` means live blocking once `infra_ips` lists an operator address (see below). The rendered CSM fragment writes `dry_run: false` and turns on CSM's firewall, which enforces the blocks; the default `false` keeps CSM in visibility mode with `dry_run: true` and leaves the firewall to the main config. Either way the fragment declares the SSH, DAV, database cluster and control-channel ports the node needs; see [CSM firewall and the control channel](security.md#csm-firewall-and-the-control-channel). On a database cluster member it turns the firewall on only when CSM reports `firewall.protocol_allow.v1` and the agent knows every other member's address, so keepalived's VRRP keeps passing; the cluster ports are then scoped to those members. Verified peer rules remain in visibility mode. If those prerequisites later fail, bootstrap reports an error and preserves the previous member firewall fragment.

List the operators' admin addresses in `csm_config.infra_ips` before you turn `auto_response` on. CSM blocks every SSH login from an address outside `infra_ips`, including the logins it reads from the last hour of `auth.log` when it first starts, and the agent adds only the panel and control hosts to that list. Blocking without an operator address there locks the operator out of the node. So while `csm_config.infra_ips` holds nothing beyond those hosts, the agent does not enable CSM's firewall, renders `auto_response` in visibility mode (`enabled: false`, `dry_run: true`), and logs a warning that names `csm_config.infra_ips`. This also applies to database cluster members. Each entry must be an IP address or CIDR range. A hostname, a malformed entry or a range covering every address (`0.0.0.0/0`, `::/0`, including IPv4-mapped equivalents) fails CSM bootstrap with an error that names the entry. IPv4-mapped CIDRs shorter than `/96` are rejected; use IPv4 notation instead.

An operator exemption must contain a usable unicast address beyond the panel and control addresses. Private admin networks count; loopback, unspecified and multicast entries do not. Equivalent IPv4-mapped addresses count as the same address. The agent resolves panel and control hostnames with a shared five-second deadline before comparing them. Failed or empty resolution keeps auto-response in dry run and logs a warning. These checks run again when bootstrap rewrites the runtime settings; deprecated settings cannot bypass them. An independently enabled CSM firewall remains under operator control.

## Minimal configuration

This is the minimum needed for first boot (registration with core):

```yaml
bootstrap:
  token: "your-bootstrap-token"
  core_ca_fingerprint: "sha256:abcdef..."

server:
  listen: ":9090"

state:
  path: "/var/lib/phpanel/agent.state"
```

After successful registration, the `bootstrap` block is removed automatically and the agent runs with just:

```yaml
server:
  listen: ":9090"

state:
  path: "/var/lib/phpanel/agent.state"
```

All other fields have sensible defaults.

## Host configuration edits

Edits to the agent configuration, Knot configuration and quota mount settings
preserve operator symlinks, including links to a missing file when its parent
directory exists. Existing files keep their owner, group and permissions,
including Linux access ACLs and SELinux labels. Directory defaults do not grant
extra access to replacement files. Invalid targets and metadata errors leave
the previous configuration in place.

These edits use atomic replacement. The containing directory is synced before
success is reported. A sync error leaves the new contents in place. Knot and
quota setup retry the sync even when the contents already match. Bootstrap
secret removal errors are logged after registration has completed.

## Full configuration

Every available option with defaults and explanations:

```yaml
# ── Bootstrap (first boot only) ──────────────────────────────────────
# Removed automatically after successful registration with core.
bootstrap:
  token: ""                             # One-time token provided by core
  core_ca_fingerprint: ""               # SHA-256 fingerprint of core's CA cert

# ── Paths ─────────────────────────────────────────────────────────────
certs_dir: "/etc/phpanel/certs"         # mTLS certs (agent cert, key, CA)

# ── Server ────────────────────────────────────────────────────────────
server:
  listen: ":9090"                       # gRPC listen address

# ── Tenant-facing DAV listener ────────────────────────────────────────
dav:
  enabled: false                        # Enable CalDAV/CardDAV HTTPS listener
  listen: ":8843"                       # DAV bind address
  cert_file: "/etc/phpanel/certs/host.crt"
  key_file: "/etc/phpanel/certs/host.key"
  acme_hostname: ""                     # Optional public DAV FQDN on the managed host cert
  draft:
    enabled: false                      # Enable /api/drafts/{uuid}; requires dav.enabled
    imap_host: ""                       # Empty = localhost; set DNS name for public certs
    imap_port: 993                      # Empty/0 = 993
    imap_tls_server_name: ""            # Required when imap_host is localhost or an IP
    imap_root_ca_file: ""               # Optional PEM bundle; empty uses system roots
    imap_master_user: "phpanel-webmail" # Empty uses this fixed provisioned user
    imap_timeout: "10s"                 # Empty/0 = 10s; valid range 1s..1m
    max_body_bytes: 52428800            # 50 MiB; 0 keeps the built-in default

# ── Metrics ───────────────────────────────────────────────────────────
metrics:
  listen: ":9100"                       # Prometheus endpoint (/metrics)

# ── State ─────────────────────────────────────────────────────────────
state:
  path: "/var/lib/phpanel/agent.state"  # bbolt database (encrypted)
  key_path: "/etc/phpanel/state.key"    # state key, created once, never rotated
  idempotency_ttl: "24h"                # ApplyChange response cache window

# ── Observability ─────────────────────────────────────────────────────
observability:
  log_level: "info"                     # debug, info, warn, error
  log_format: "json"                    # json or text
  health_check_interval: "60s"          # Service health check frequency
  otlp_endpoint: ""                     # e.g. http://collector:4317; empty disables tracing
  otlp_insecure: false                  # allow plaintext OTLP/gRPC for trusted networks
  service_name: "phpanel-agent"         # OpenTelemetry service.name

# ── Provisioners ──────────────────────────────────────────────────────
# Which services the agent manages on this server.
provisioners:
  web: "nginx"                          # "" (disabled) or "nginx"
  dns: "knot"                           # "" (disabled) or "knot"
  db:                                   # List of database engines
    - "mariadb"                         # "mariadb" / "mysql" / "postgresql"
    - "postgresql"
  mail:
    smtp: "postfix"                     # "" (disabled) or "postfix"
    imap: "dovecot"                     # "" (disabled) or "dovecot"
    spam: "rspamd"                      # "" (no spam filtering) or "rspamd"
    outbound_rate_limit_per_hour: 100    # rspamd cap per authenticated sender
    outbound_rate_limit_burst: 200       # burst allowance before throttling

# ── Tenants ───────────────────────────────────────────────────────────
tenants:
  home_base: "/home"                    # Base dir for tenant home directories
  socket_dir: "/run/phpanel"            # Root of per-tenant runtime socket dirs
  migration_staging_root: "/var/lib/phpanel-agent/migrations"   # Staged account migration archives
  static_staging_root: "/var/lib/phpanel-agent/static-uploads"  # Static site deploy uploads
  default_limits:
    cpu_cores: 1                        # CPU core limit per tenant
    memory_mb: 512                      # Memory limit (MB)
    disk_gb: 10                         # Disk quota (GB)
    pids_max: 50                        # Max processes
    io_read_mbps: 50                    # I/O read bandwidth (MB/s)
    io_write_mbps: 25                   # I/O write bandwidth (MB/s)

# ── SSL / ACME ────────────────────────────────────────────────────────
ssl:
  cert_dir: "/etc/phpanel/certs/domains"
  acme:
    email: "admin@example.com"          # ACME account email (empty = use the fleet email, else idle)
    provider: "letsencrypt"             # letsencrypt, letsencrypt-staging, zerossl, custom
    # directory_url: ""                 # custom only: https ACME directory
    # ca_bundle: ""                     # custom only: PEM file with the CA's root
    challenge: "http-01"                # dns-01: Knot DNS-01 for zones this node hosts
    renewal_interval: "12h"             # How often to check for renewals
    renewal_window: "720h"              # Renew certs expiring within this window
    dns_providers:                      # Cloudflare DNS-01; Knot needs no entry
      cloudflare:
        api_token: "your-api-token"

# ── Runtimes ──────────────────────────────────────────────────────────
runtimes:
  definitions_dir: "/etc/phpanel/runtimes"    # Runtime YAML definitions
  nsjail_profiles_dir: "/etc/phpanel/nsjail"  # nsjail sandbox profiles

# ── Reconciliation ────────────────────────────────────────────────────
reconciliation:
  interval: "30m"                       # Drift check interval
  auto_fix: true                        # Automatically fix divergence

# ── Updates ───────────────────────────────────────────────────────────
updates:
  auto_update: false                    # Enable automatic updates
  allow_hot_patch: true                 # Allow live patching without restart
  gpg_key: "/etc/phpanel/release.gpg"   # GPG key for release verification

# ── Control channel (agent → panel) ───────────────────────────────────
# Persistent outbound mTLS connection from the agent to the panel's
# ControlService. See docs/control-channel.md for the full design.
control:
  enabled: false                        # Off by default; opt-in per deployment
  panel_endpoint: ""                    # host:port of the panel's ControlService
  heartbeat_interval: "15s"             # Liveness cadence
  heartbeat_timeout: "5s"               # Per-RPC deadline (≤ heartbeat_interval)
  event_outbox_size: 10000              # Local event buffer cap, applied to events and to usage samples separately; oldest drop on overflow
```

When `dav.draft.enabled` is true, `dav.enabled` must also be true. The draft
route provisions the local Dovecot master credential and connects to Dovecot
over IMAPS. If `imap_host` is empty it defaults to `localhost`; for `localhost`
or numeric IP addresses, set `imap_tls_server_name` to the DNS name on the
Dovecot certificate so TLS verification remains strict. `imap_master_user`
must be empty or `phpanel-webmail`; the agent provisions and rotates that
fixed Dovecot master-user entry.

When `dav.acme_hostname` is set, the host-certificate issuer adds that public
DAV FQDN to `/etc/phpanel/certs/host.crt` if it resolves to one of the host's
non-loopback IP addresses. Invalid or non-local names are left out of the SAN
set so Postfix, Dovecot, and the existing DAV listener certificate are not
broken by a stray DAV hostname. The DAV listener hot-reloads the managed host
cert/key after renewal; custom `dav.cert_file` and `dav.key_file` paths remain
operator-managed. When the certificate files do not exist yet at startup, as on
a first boot whose host certificate could not be issued, the listener starts and
refuses TLS handshakes until the files appear instead of stopping the agent.

When `control.enabled` is true, `observability.health_check_interval` also
drives service-health sampling. The agent checks only the systemd units implied
by enabled provisioners and emits `service_up` / `service_down` events at
startup and on state changes. Metadata includes `service`, `unit`, `state`,
`previous_state`, `runbook_key`, and `runbook_path`.

## Reference

### Bootstrap

Set before first start. Core connects to this agent and provisions mTLS certificates. Both fields are removed automatically after successful registration.

```yaml
bootstrap:
  token: ""                     # One-time token provided by core
  core_ca_fingerprint: ""       # SHA-256 fingerprint of core's CA cert
```

### State

```yaml
state:
  path: "/var/lib/phpanel/agent.state"  # bbolt database
  key_path: "/etc/phpanel/state.key"    # state key file
  idempotency_ttl: "24h"
  snapshot_interval: "6h"
```

`key_path` holds the state key: 32 random bytes the agent creates on first
start with mode `0600` and never rewrites. The key that encrypts ACME
accounts, backup settings and other secrets in the state database is
wrapped with a key derived from it. The agent refuses a key file that is a
symlink, is not exactly 32 bytes, grants group or other access, or is owned
by another user. The path must not be inside `certs_dir`, whose identity
files are replaced on certificate renewal and removed for re-registration,
and must not be `state.path` or its `.snapshot` or `.replaced` siblings.
These checks resolve relative paths and directory symlinks, and also reject
identity files that alias the state key through a symlink or hard link. Both
the daemon and the operator tool enforce the checks before opening state.
The agent service must be able to write its directory on first start; the
shipped systemd unit does not restrict filesystem writes (see
[Deployment](deployment.md#systemd)).
Back the file up with the state snapshot but store it apart from it; see
[Backups and restore](backups-restore.md#state-key).

### Provisioners

Controls which services the agent manages. Each can be set to empty string `""` to disable.

```yaml
provisioners:
  web: "nginx"
  dns: "knot"
  db: ["mariadb", "postgresql"]
  mail:
    smtp: "postfix"
    imap: "dovecot"
    spam: "rspamd"
    outbound_rate_limit_per_hour: 100
    outbound_rate_limit_burst: 200
```

**Validation rules:**
- `web`: `""` or `"nginx"`
- `dns`: `""` or `"knot"`
- `db`: list of `"mariadb"`, `"mysql"`, or `"postgresql"`
- `mail.smtp` and `mail.imap` must both be set or both empty (no partial mail config)

**Static hosting node.** Start with a clean Debian or Ubuntu host and nginx
1.21.1 or later. Set this top-level key before the first start.

```yaml
profile: "static"
```

The agent reads a static site's preferred hostname from the domain. It also
accepts the older site setting from 1.6.0 during an upgrade.

A suspended static account stays locked when its disk or inode limits change.
The agent applies the new limits after verifying the account identity. If the
quota backend fails, the agent logs the error and retries during reconciliation.

The agent provisions Linux users, quotas, nginx and certificates. File access,
versioned deployments, backups, usage reporting, WAF and CSM remain available.
CSM uses its own Redis. Hosting features that run customer code are unavailable.
The agent skips PHP packages and repositories, nsjail, WordPress tools,
tenant cron, mail, DAV and database servers. It warns when it ignores an
explicit setting for a disabled service. It runs a DNS server only when you
ask for one, as described [below](#dns-on-a-static-node). Accounts with
another runtime, mail, databases or cron jobs are refused. An existing account can still be suspended
or removed.

Run `phpanel-agent --validate-bootstrap` to check the platform, nginx, quota
tools and log rotation. Read the skipped checks too. They identify services
still running from an earlier installation. The agent leaves these alone.

A blank or omitted `profile` keeps the usual provisioner settings. Unknown
profile values prevent startup, but the loader ignores unknown keys such as
`profil`. The agent refuses a switch to or from the static profile while
the node has stored accounts.

Add the node in the panel as a dedicated static node. Check its first
heartbeat for both `node_profile_static_v1` and `static_sites_v1` before
placing any accounts. A hosting node can also serve static sites but reports
only the latter of these two capabilities.

On a node with a profile, package pins, signed binary updates and automatic
rollback require agent 1.6.0 or later. An unknown profile, an unreadable
configuration or a stored static profile keeps that protection in place.
If the agent is configured through `PHPANEL_PROFILE`, also set it in the
environment of `phpanel-agent-rollback.service`. A systemd drop-in for one
service does not apply to the other.

#### DNS on a static node

A static node serves DNS only when `agent.yaml` names it:

```yaml
profile: "static"
provisioners:
  dns: "knot"
```

`PHPANEL_PROVISIONERS__DNS=knot` does the same. A file that does not mention
`provisioners.dns` leaves DNS off, unlike on other nodes, and so does `""`. Any
other value stops the start. Write the key in lower case: `DNS:` also stops a
static node from starting.

With DNS on, the agent installs Knot, checks its service, answers `DNSService`
and advertises `dns_cluster_v1`. Before you turn it on, set the CSM firewall
ports explicitly and leave TCP 853 out:
`firewall.tcp_in`, and `firewall.tcp6_in` if you use it, must list every TCP
port the node serves, such as your SSH port, 53, 80 and 443. Keep UDP 53 open.
Only the DNS cluster peers may reach 853; see
[DNS clustering](dns-clustering.md#firewall).

**Zones.** The node serves a zone only for a domain that has a zone in the
panel. Such a domain arrives with DNS records. A site without a zone never
depends on Knot: it is created, published and removed while Knot is down. If
Knot fails, sites with a zone still get their web and certificate stages and
the result reports the failed `dns` stage. The agent records in its state which
zones it was given, and a removal calls Knot only for those.

**Certificates.** The default `http-01` challenge does not change with DNS on.
With `ssl.acme.challenge: "dns-01"` in the file, sites with a zone get their
certificates through this node's Knot, and on a node in a DNS cluster issuance
waits while the cluster is degraded or otherwise not ready.

**Known gap.** Deleting an account that has a zone while Knot is down fails.
The account stays in removal, and its username stays taken, until the deletion
is sent again with Knot up. Hosting nodes behave the same.

**Limits.** A DNS flood must leave room for the sites, so the agent sets these
on a static node:

| Limit | Value | Where |
|-------|-------|-------|
| UDP answers | 200 a second for each client address; wider networks get multiples of that (Knot 3.4 and later) | `mod-rrl/static`, `rate-limit` |
| TCP, TLS and QUIC | no rate limit | `mod-rrl/static`, `time-rate-limit: 0` (Knot 3.4 and later) |
| Memory | 1 GB | `knot.service.d/50-phpanel-static.conf` |
| CPU | one CPU (`CPUQuota=100%`) | the same drop-in |
| After an OOM kill or a crash | Knot restarts after 5 seconds | the same drop-in |

The unit limits are sized for a node with 4 GB and 2 CPUs. Knot restarts once
when they are first set, or when a new agent version changes them.

In the [tested limits](dns-clustering.md#tested-limits) a primary used about
5 GB of memory during a change across about 2,100 zones. Raise the memory limit
before the node carries many zones.

To override them:

- Unit limits: add a drop-in that sorts after `50-phpanel-static.conf`, for
  example with `systemctl edit knot`, then restart Knot. The agent rewrites its
  own file when it differs.
- Rate limit: change the values in Knot's configuration database. The agent
  sets only the items that are missing, so `rate-limit: 0` turns the UDP limit
  off and stays.

```bash
knotc conf-begin
knotc conf-set 'mod-rrl[static].rate-limit' 500
knotc conf-commit
```

The limit applies through `template[default].global-module`. If you set another
value there, the agent keeps it and warns that answers are not rate limited.
Any value other than `mod-rrl/static` alone also keeps the node from the
[DNS cluster](dns-clustering.md) primary role.

**Turning DNS off.** Do not remove the setting while the node is a fleet
nameserver or holds zones. Delete the zones first (a zone goes with its site)
and turn DNS off for the node in the panel, then remove the setting, restart
the agent and run `systemctl disable --now knot`. Removing the setting alone leaves Knot running
and answering with old data, and accounts deleted while DNS is off leave their
zones behind.

**Sizing a static node.** The repository includes
`scripts/load-static-node.sh`. With Python 3, preview the desired state
without contacting the agent.

```sh
scripts/load-static-node.sh --dry-run 1000 2
```

For a measurement use an empty disposable host isolated from other panel
writes. The script replaces the entire desired state, publishes every
site, reloads nginx and restarts the agent. It leaves the accounts on the
node for inspection. Check installed packages and listeners with `dpkg -l`
and `ss -ltn` before the run. Use the default local listener on port 9090
and info-level logging to the systemd journal. Install `grpcurl`, and set
`LOAD_AUTHORITY` to the server certificate name. Set `LOAD_CA`, `LOAD_CERT`
and `LOAD_KEY` to absolute paths for the test CA and a short-lived test
client certificate and key. Use these credentials only in the isolated lab.

```sh
scripts/load-static-node.sh --disposable "$TEST_AGENT_ID" 1000 2
```

This reports the first deployment on the last unpublished site, nginx
configuration check and reload times, a full startup reconcile and idle
memory by service. A pass with any account failure or over five minutes
fails the run. No account capacity has been established yet.

**DNS-only node.** The panel installer renders this block for a node of type
`dns_only`. `web` and `mail` are blanked explicitly because an absent key
means the default (`nginx`, `postfix`, `dovecot`, `rspamd`):

```yaml
provisioners:
  system: "none"
  web: ""
  dns: "knot"
  mail: { smtp: "", imap: "", spam: "" }
```

An agent whose config has `system: "none"`, `dns` set, no `web`, no `db`,
and no `mail.smtp` or `mail.imap` runs the DNS-only profile: `SyncState`,
`ApplyChange` and the drift reconciler refuse any tenant with
`dns-only node does not host tenants` and run no provisioner for it. An empty
desired state still syncs when no tenants are stored locally; a snapshot that
would remove stored tenants is also refused without deleting their zones.
The `DNSService` zone RPCs work as on any node. A `db_cluster` member is never
DNS-only.

A DNS-only node runs the Knot host bootstrap and DNS provisioner, CSM when
`security.csm` is set, and the shared agent services: mTLS bootstrap, the
control channel (heartbeats and events), the state store, metrics and health
checks, and updates. It runs no web, mail, database, runtime, tenant cron or
ACME issuance. The installer leaves out the `tenants`, `runtimes`, `dav` and
`ssl` sections. The agent loads no runtime definitions, so host bootstrap
installs no runtime packages and no runtime provisioner or nsjail launcher
is built. It also turns `dav.enabled` and `dav.draft.enabled` off at startup,
even when the file sets them, and logs a warning. A leftover `mail.spam`
setting is ignored too, so it cannot install spam-filtering services. Bootstrap
validation uses the same effective DNS-only settings as startup.

rspamd runs on every node with `mail.smtp: "postfix"`: it signs outbound DKIM
(see [Security](security.md#outbound-mail-senders)). `mail.spam` only decides
whether it also filters spam. With `mail.spam: ""` the agent renders every
rspamd action disabled (`reject`, `add_header`, `rewrite_subject` and
`greylist` set to `null`), removes its Redis, ratelimit and tenant settings
files from `local.d`, and does not install Redis for rspamd. It also writes
`enabled = false;` to `local.d/<module>.conf` for every default module that
sends message data off the host or fetches remote maps: `arc`, `asn`,
`dmarc`, `fuzzy_check`, `hfilter`, `mid`, `mime_types`, `multimap`,
`once_received`, `phishing`, `rbl`, `spf` and `whitelist`. Those files replace
any operator copy while spam filtering is off. rspamd then makes no DNS list,
client reverse-DNS, rspamd.com or map requests; the `dkim` module stays for
signing and checks signatures on inbound mail with the same DNS lookups
OpenDKIM makes. Turning spam
filtering on removes the files that still hold the agent's text, so the
modules run again with their defaults.

When `mail.spam: "rspamd"` is enabled, the agent writes
`local.d/ratelimit.conf` with a selector-based cap for authenticated outbound
senders. The defaults allow a burst of 200 messages and replenish at 100
messages per hour; raise or lower `outbound_rate_limit_per_hour` and
`outbound_rate_limit_burst` for the host's delivery profile. Tenant desired
state can also carry `ResourceLimits.outbound_mail_per_hour`; when present, the
mail provisioner rewrites the same rspamd ratelimit file with a selector rule
for that tenant's mailboxes. A tenant value of `0` leaves only the node default
rule in effect. Each mailbox is written as a single-quoted selector argument
inside a UCL string, and a mailbox whose address cannot be written that way
fails mail provisioning instead of being rendered.

Tenant desired state can also carry `MailSpamPolicy`. The mail provisioner
renders non-default policies into `/etc/rspamd/local.d/settings.conf` with
recipient-matched settings rules. The supported modes are `standard`, `strict`,
and `relaxed`; `standard` matches the node defaults unless the tenant changes
the subject prefix. `allowlist` and `blocklist` accept sender addresses, bare
domains, or `@domain` selectors and are matched case-insensitively. Each list is
limited to 256 validated entries, every rule remains scoped to the tenant's
recipients, and blocklist wins if the lists overlap. A positive finite
`score_threshold` up to `1000` moves the flag-as-spam threshold and shifts the
other actions by the same delta so their ordering remains valid; `0` keeps the
selected mode's defaults. Invalid values fail mail provisioning before any
tenant mail fragment is changed. Sender entries containing `$` or control
characters are rejected because removing characters can change which senders
match. In the subject prefix, tabs and line breaks become spaces. The agent
drops other control characters and `$` to keep the shared UCL settings valid
and prevent variable expansion. An empty prefix falls back to `[SPAM]`.

`EmailAccount` desired state can carry autoresponder settings. When enabled,
the mail provisioner writes a managed Dovecot Sieve `vacation` script at the
mailbox home so replies are generated by LMTP delivery.

`EmailAccount` desired state can also carry mailbox filters. Enabled filters
are rendered into the mailbox's managed active Sieve script and can match common
headers or message body text before keeping, discarding, redirecting, or filing
the message into a folder.

`EmailAccount` desired state can suspend a mailbox's login, incoming mail and
outgoing mail independently (`login_suspended`, `incoming_suspended`,
`outgoing_suspended`). All three default to false, so a panel that does not
send them keeps every mailbox in full service. See
[Mailbox suspension](security.md#mailbox-suspension).

### Tenants

Default resource limits applied to tenants when not overridden by core:

```yaml
tenants:
  home_base: "/home"
  socket_dir: "/run/phpanel"
  migration_staging_root: "/var/lib/phpanel-agent/migrations"
  static_staging_root: "/var/lib/phpanel-agent/static-uploads"
  default_limits:
    cpu_cores: 1
    memory_mb: 512
    disk_gb: 10
    pids_max: 50
    io_read_mbps: 50
    io_write_mbps: 25
```

`migration_staging_root` and `static_staging_root` hold archives the agent
receives, in private `0700` slots outside every tenant home, until the
migration or deploy that asked for them is done or the slot expires. The two
must be different directories: each area's periodic sweep removes every slot
directory it did not open itself, so the agent refuses to start with one
directory for both.

`tenants.static_release_root` and `tenants.static_release_quotas` are deprecated.
They are still accepted, for dedicated static nodes that already keep releases
on a separate volume. Leave both unset on a new node: accounts with the setting for
[earlier versions](provisioners.md#earlier-versions) keep everything in their home.
Remove them only after the steps in
[Move off the release volume](provisioners.md#move-off-the-release-volume): every
account has answered `settled`, and the volume is mounted and holds no files.

`tenants.static_release_root` opts into
[managed releases](provisioners.md#managed-release-storage).

Set `tenants.static_release_quotas: true` to let the agent create the release
directory and enforce a per-UID quota for each account on that volume.
It defaults to false. Enabling this on an existing node replaces manual
release limits on the next reconcile. Review [the migration and sizing
rules](provisioners.md#managed-release-storage) first. Disabling automation
leaves existing limits and directories in place. The path must be
absolute and disjoint from the home base and both staging areas.

On static nodes the heartbeat reports filesystem usage for the system,
homes, optional managed releases and upload staging. A shared filesystem
gets one reading. The agent checks the nearest existing parent until the
first upload creates its staging directory. A missing managed directory
or a managed path on the system or home device reports unavailable.
Use a dedicated managed filesystem. Verify the expected mounts after
a reboot since usage alone cannot identify a replacement device.

Current PH Panel builds alert the Owner at 70%, 80%, 90% and 95% of usable
space or inodes. Expand manually at 80%. At 95% new Static orders pause
on the affected node until usage falls below the threshold.
These readings describe the whole filesystem. A tenant can still reach
a personal quota first. The agent never provisions storage in response.

An upload below `static_staging_root` defaults to 512 MiB. The panel can
authorize up to 1,100 MiB per archive. The upload is removed when its
deploy finishes or two hours after its last use. An upload that does not fit on
the disk, with the node's reserve kept free, is refused. Uploads are not kept
across an agent restart. Expired uploads are swept every 15 minutes below
`static_staging_root` and every hour below the migration staging root. A sweep
that fails is logged as `staging sweep failed` with the directory in `root`.
Earlier releases logged `migration staging sweep failed`; adjust any log alert
that matches the old text.

`socket_dir` is the root of the tenant runtime sockets. Host bootstrap keeps it
root-owned `0755`; each tenant's sockets live in an agent-owned `0710`
subdirectory named after the tenant, in the tenant's group. The agent binds
every socket there and passes it to the runtime, so no socket location is
mounted into a jail. See [Socket isolation](runtimes.md#socket-isolation).

Core normally pushes plan-derived `ResourceLimits` for every tenant, and that
block is authoritative. These node defaults are used only as a fallback when a
tenant is missing `ResourceLimits`. A present limits block with zero-valued
fields intentionally leaves those specific limits unset.

### DNS clustering

DNS clustering is configured in the panel (Settings > Nameservers), not in
this file. The agent refuses to start while the configuration still contains
a `dns_cluster` block, or a `PHPANEL_DNS_CLUSTER__*` environment variable, with
`dns_cluster is no longer read by the agent; configure DNS clustering in the
panel (Settings > Nameservers)`. Remove the block. See
[DNS Clustering](dns-clustering.md).

### Database HA cluster (Patroni)

Optional. Set `role: "member"` on a dedicated PostgreSQL cluster node with `provisioners.db` set to only `"postgresql"`. A member runs only the `db` provisioner (all other desired state pushed to the node is ignored), and the PostgreSQL engine applies a leader-guard: DDL is skipped on a streaming replica and carried by replication from the leader, so the same tenant database state can be pushed to every cluster member safely. Omit or use `"standalone"` for single-node PostgreSQL.

```yaml
db_cluster:
  role: "standalone"            # "standalone" (default) or "member"
```

### SSL / ACME

ACME stays idle while `ssl.acme.email` is empty and the panel has pushed no
fleet ACME email. A pushed email applies without a restart.

```yaml
ssl:
  cert_dir: "/etc/phpanel/certs/domains"
  acme:
    email: "admin@example.com"
    provider: "letsencrypt"
    challenge: "http-01"
    renewal_interval: "12h"
    renewal_window: "720h"
    dns_providers:
      cloudflare:
        api_token: "your-token"
```

**Providers:** `letsencrypt`, `letsencrypt-staging`, `zerossl`, `custom`

`custom` uses the ACME directory in `directory_url`, for example a test CA.
See [ACME providers](acme-ssl.md#acme-providers).

**Challenge:** `http-01` (default) or `dns-01`. Tenant domains use HTTP-01
unless the challenge is `dns-01` and the domain's zone is in this node's Knot,
or a Cloudflare token is configured. Use `dns-01` only when public DNS for the
tenant zones is delegated to the node; a local zone alone does not mean that.

### Reconciliation

```yaml
reconciliation:
  interval: "30m"       # How often to check for drift
  auto_fix: true        # Auto-correct divergence
```

### Updates

```yaml
updates:
  auto_update: false
  allow_hot_patch: true
  gpg_key: "/etc/phpanel/release.gpg"
```

### Control channel

Persistent outbound mTLS connection from the agent to the panel's
`ControlService`. Disabled by default. See [Control Channel](control-channel.md)
for architecture, failure semantics, and the rationale for which fields
the heartbeat does and does not carry today.

```yaml
control:
  enabled: false                  # off by default
  panel_endpoint: ""              # host:port of the panel's ControlService
  heartbeat_interval: "15s"       # how often liveness is reported
  heartbeat_timeout: "5s"         # per-RPC deadline (must be ≤ heartbeat_interval)
```

When `enabled` is true all other fields are validated at startup:
`panel_endpoint` is required, both durations must be positive and parse
with `time.ParseDuration`, and `heartbeat_timeout` must not exceed
`heartbeat_interval`. The agent must already be registered — starting
the control channel from bootstrap mode is rejected.

## Tracing

Set `observability.otlp_endpoint` to enable OTLP/gRPC tracing; an empty
endpoint disables it. `observability.service_name` sets the exported
`service.name` and defaults to `phpanel-agent` when blank. This override
preserves the SDK's default resource attributes and schema, including
after SDK upgrades. Pending spans are flushed during graceful shutdown.

## Runtime definitions

Runtime configurations for PHP, Python, Node.js, and static sites are defined in YAML files under `runtimes.definitions_dir` (default: `/etc/phpanel/runtimes/`). Each file specifies available versions, binary paths, required packages, config templates, and health check settings. Socket paths are not configurable per runtime: every socket lives in the tenant's private `<tenants.socket_dir>/<username>/` directory.
See [Runtime Templates](runtimes.md) for the full schema, template
placeholders, package keys, health checks, nsjail profile behavior, and
panel-pushed operator layer semantics.

Example (PHP):

```yaml
name: php
versions:
  - id: "8.4"
    binary: /usr/sbin/php-fpm8.4
    packages:
      debian: [php8.4-fpm, php8.4-cli, php8.4-common]
      rhel: [php84-php-fpm, php84-php-cli]
    config_template: "php-fpm-pool.conf.tmpl"
    nsjail_profile: "php.cfg"
    health_check:
      type: socket_connect
      timeout: 5s
```

## Environment variable overrides

Any configuration key can be overridden with an environment variable using the `PHPANEL_` prefix. **Double underscores** separate nesting levels (single underscores are preserved for snake_case keys):

| YAML path | Environment variable |
|-----------|---------------------|
| `server.listen` | `PHPANEL_SERVER__LISTEN` |
| `state.path` | `PHPANEL_STATE__PATH` |
| `state.key_path` | `PHPANEL_STATE__KEY_PATH` |
| `certs_dir` | `PHPANEL_CERTS_DIR` |
| `observability.log_level` | `PHPANEL_OBSERVABILITY__LOG_LEVEL` |
| `observability.health_check_interval` | `PHPANEL_OBSERVABILITY__HEALTH_CHECK_INTERVAL` |
| `observability.otlp_endpoint` | `PHPANEL_OBSERVABILITY__OTLP_ENDPOINT` |
| `observability.otlp_insecure` | `PHPANEL_OBSERVABILITY__OTLP_INSECURE` |
| `observability.service_name` | `PHPANEL_OBSERVABILITY__SERVICE_NAME` |
| `db_cluster.role` | `PHPANEL_DB_CLUSTER__ROLE` |
| `bootstrap.token` | `PHPANEL_BOOTSTRAP__TOKEN` |
| `tenants.default_limits.cpu_cores` | `PHPANEL_TENANTS__DEFAULT_LIMITS__CPU_CORES` |
| `state.idempotency_ttl` | `PHPANEL_STATE__IDEMPOTENCY_TTL` |
| `dav.enabled` | `PHPANEL_DAV__ENABLED` |
| `dav.listen` | `PHPANEL_DAV__LISTEN` |
| `dav.cert_file` | `PHPANEL_DAV__CERT_FILE` |
| `dav.key_file` | `PHPANEL_DAV__KEY_FILE` |
| `dav.acme_hostname` | `PHPANEL_DAV__ACME_HOSTNAME` |
| `dav.draft.enabled` | `PHPANEL_DAV__DRAFT__ENABLED` |
| `dav.draft.imap_host` | `PHPANEL_DAV__DRAFT__IMAP_HOST` |
| `dav.draft.imap_port` | `PHPANEL_DAV__DRAFT__IMAP_PORT` |
| `dav.draft.imap_tls_server_name` | `PHPANEL_DAV__DRAFT__IMAP_TLS_SERVER_NAME` |
| `dav.draft.imap_root_ca_file` | `PHPANEL_DAV__DRAFT__IMAP_ROOT_CA_FILE` |
| `dav.draft.imap_master_user` | `PHPANEL_DAV__DRAFT__IMAP_MASTER_USER` |
| `dav.draft.imap_timeout` | `PHPANEL_DAV__DRAFT__IMAP_TIMEOUT` |
| `dav.draft.max_body_bytes` | `PHPANEL_DAV__DRAFT__MAX_BODY_BYTES` |
| `control.enabled` | `PHPANEL_CONTROL__ENABLED` |
| `control.panel_endpoint` | `PHPANEL_CONTROL__PANEL_ENDPOINT` |
| `control.heartbeat_interval` | `PHPANEL_CONTROL__HEARTBEAT_INTERVAL` |
| `control.event_outbox_size` | `PHPANEL_CONTROL__EVENT_OUTBOX_SIZE` |
