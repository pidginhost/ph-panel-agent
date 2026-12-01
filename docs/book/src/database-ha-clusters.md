# Database HA Clusters

The agent can stand up a PostgreSQL high-availability cluster (Patroni on
top of an etcd quorum) on its member nodes, driven entirely by desired
state the panel pushes over mTLS. There is no Ansible and the panel never
touches a node directly: it mints the cluster secrets, seals them, and
hands each member agent exactly the material that member needs.

The work is sub-phased to keep the riskiest step small:

- **F1 — etcd quorum**: form a mutually-authenticated etcd ring across the
  members.
- **F2 — single-node Patroni primary**: bring up Patroni + PostgreSQL on the
  designated primary.
- **F3 — replicas join**: bring the remaining members up as Patroni
  replicas that stream from the leader.
- **F4 — write/read VIP** (this page): front the members with HAProxy and float
  a keepalived VIP so apps reach the cluster on a stable endpoint, and arm the
  Patroni watchdog (`watchdog.mode=required`) for the multi-node cluster.

Patroni self-coordinates the later phases (leader election, replica
`pg_basebackup`) once the etcd quorum and a correct `patroni.yml` are in
place, so the agent's job reduces to: install binaries, template configs,
and start services in order.

## F1 — etcd quorum

The panel calls
[`ClusterBootstrapService.BootstrapCluster`](grpc-services.md#clusterbootstrapservice)
on each member with an `EtcdBootstrapSpec`. For each member the agent:

1. **Installs etcd**, version-pinned (`etcd-server` + `etcd-client` on
   Debian-family, `etcd` on RHEL-family). Install runs only on a fresh
   member; a re-push skips it.
   Before any package or file operation, the agent validates the pushed
   spec: member and peer names must be path-safe, ports must be in range,
   peer URLs must be `https://host:port` entries, and this member's peer
   URL must match its advertised host and peer port.
2. **Writes the mutual-TLS material** the panel minted — a per-cluster CA,
   the member's serving/peer certificate and key, and a shared `CN=root`
   client certificate — root-owned `0600` under
   `/etc/phpanel/etcd/tls/<member>/`.
3. **Templates `/etc/phpanel/etcd/etcd.conf.yml`** from the static member
   list, with peer and client transport security set to
   `client-cert-auth: true`. etcd serves and peers over mutual TLS only;
   the certificate chain is the access control.
4. **Installs a dedicated `phpanel-etcd` systemd unit** that runs etcd
   against that config file, so behaviour is identical across distros
   regardless of the packaged unit and defaults.
5. **Enables and starts** the service.
6. **Probes local health** with `etcdctl endpoint health` over the client
   certificate.

The call returns the member's persisted bootstrap `phase`
(`pending → packages → configured → etcd-up → done`) and an `etcd_healthy`
flag. `etcdctl` reports healthy only once the ring has quorum, so a member
started ahead of its peers reports `etcd-up`/`healthy=false`; a re-push
after enough peers are up advances it to `done`.

### Idempotency and the never-re-initialise rule

The bootstrap phase is persisted in the agent state store keyed by cluster
id, so a restarted or re-pushed bootstrap resumes at the first incomplete
step instead of repeating work. etcd's `initial-cluster-state` is recorded
as `new` only for the first formation of an empty member and flips to
`existing` thereafter.

Critically, before a fresh `new` start the agent checks the member's data
directory: if it already holds a formed ring (etcd's `member/`
subdirectory), the member is treated as already bootstrapped — the config
is rendered with `initial-cluster-state: existing` and the data directory
is never wiped or re-initialised.

### Security

- All etcd traffic (peer and client) is mutual TLS; there is no plaintext
  etcd endpoint.
- The CA, certificates, and keys are minted and sealed by the panel
  (`db_clusters.credentials_enc`) and reach the member only inside the
  encrypted `BootstrapCluster` call. The agent writes them `0600` and never
  reports them back.
- etcd should run on the dedicated low-jitter database VLAN (see the
  cluster operations reference) to avoid fsync-contention false failovers.

> Note: etcd peer/client mutual TLS is in place in F1; per-cluster etcd
> RBAC users and automated dedicated-disk placement are tracked as
> follow-ups.

## F2 — single-node Patroni primary

Once the etcd quorum is up, the panel pushes a `PatroniBootstrapSpec` (the
`patroni` field of the same `BootstrapCluster` call) to the single member the
operator designated as the bootstrap primary — the one member registered with
`role: leader`. For that member the agent:

1. **Installs** Patroni (version-pinned) and the PostgreSQL server package for
   the cluster's major version (`postgres_version`, default `16` when omitted).
   Install runs only on a fresh member and fails before changing package state
   if the required PostgreSQL server package is neither installed nor available
   in the OS package metadata.
2. **Writes the etcd client TLS material** (CA + the `CN=root` client cert and
   key from the F1 PKI) after validating the PEM certificate chain and key
   match. The files are `postgres`-owned `0600` so Patroni can reach the
   mutually-authenticated etcd ring while keeping the material private.
3. **Templates `/etc/phpanel/patroni/patroni.yml`** — REST API with
   basic-auth, the etcd3 endpoint list, the PostgreSQL + replication
   credentials, and a `bootstrap` section carrying the section-7 RTO tuning
   (`ttl: 10`, `loop_wait: 3`, `retry_timeout: 3`), `synchronous_mode` per the
   cluster's `sync_mode`, `initdb`, and IPv4/IPv6 `pg_hba`. The config is also
   `postgres`-owned `0600`, because the systemd unit runs Patroni as `postgres`.
4. **Installs a dedicated `phpanel-patroni` systemd unit** (ordered
   `After=phpanel-etcd.service`, run as the `postgres` user).
5. **Enables and starts** Patroni, which acquires the leader lock in etcd,
   runs `initdb`, and brings PostgreSQL up as the primary.
6. **Probes** the local Patroni REST API for the node's role and state.

The call returns the persisted Patroni `phase`
(`pending → packages → configured → running → done`) plus `patroni_running`
and `patroni_role`. The primary reaches `done` once its REST API reports the
`leader` role; the panel's Phase E health reconciler then observes a live
leader. Patroni refuses to re-initialise a populated data directory, so a
re-push reconciles config and ensures the service is up rather than wiping
data.

All PostgreSQL + Patroni REST credentials are minted and sealed by the panel
alongside the etcd PKI in `db_clusters.credentials_enc` and reach the member
only inside the encrypted `BootstrapCluster` call.

> Note: F2 brings up the primary only; replicas join in F3. Patroni's
> `watchdog.mode` is `automatic` for the single-node primary (no failover to
> fence); the section-7 `required` mode lands with the multi-node phases.

## F3 — replicas join

The panel now drives a complete Patroni bootstrap by calling `BootstrapCluster`
on **every** member, not just the primary. The primary is pushed first (so the
leader lock exists before the replicas race for it), then each remaining member
receives a member-specific spec with `bootstrap_primary: false`. Every member
reuses the identical sealed material: the PostgreSQL/replication/REST
credentials and the etcd client TLS bundle; fields such as `member_name` and
`advertise_host` stay node-specific.

A replica runs the same provisioner steps as the primary — install, etcd TLS,
config, systemd unit, enable + start — with one deliberate difference: when
`bootstrap_primary` is false the agent **omits the `bootstrap` section** from
`patroni.yml`. There is no `initdb` and no DCS tuning block on a replica; it has
nothing to initialise. Patroni instead joins the existing cluster through its
own `create_replica` machinery (`pg_basebackup` from the current leader) and
begins streaming.

Because a replica only needs to be streaming to have done its job, it reaches
`done` once its local REST API reports a running `replica` role — it does not
need to hold the leader lock the way the primary does. A running node with no
role yet, an unexpected leader role, or an unknown role remains in `running` so
a re-push and the panel's health reconciler can observe the real topology. The
per-member result distinguishes the two: the primary reports `patroni_role:
leader`, replicas report `patroni_role: replica`, and all report
`patroni_running`. The panel's Phase E health reconciler then confirms the
target topology (one leader plus streaming replicas).

The never-re-initialise rule still holds for every member: a re-pushed
bootstrap reconciles config and ensures the service is up; Patroni refuses to
wipe a populated data directory. `watchdog.mode` stays `automatic` in F3; the
section-7 `required` mode lands with F4's full multi-node stack.

## F4 — write/read VIP

F4 puts a stable endpoint in front of the cluster. Every member runs an HAProxy
router and takes part in a keepalived VRRP group; the panel attaches an
`HAProxyBootstrapSpec` + `KeepalivedBootstrapSpec` to each member's bootstrap
push (alongside its etcd + Patroni specs) once the cluster is configured with a
VIP interface.

**HAProxy** (`internal/dbcluster/haproxy`) renders a TCP router with two
frontends:

- the **write** frontend (default `:5000`) health-checks Patroni REST
  `GET /leader` — only the current leader answers `200`, so writes always land
  on the primary;
- the **read** frontend (default `:5001`) checks `GET /replica` and balances
  across the streaming replicas.

Both use the section-7 `default-server inter 1000 fall 2 rise 2
on-marked-down shutdown-sessions` tuning for the sub-10s RTO budget. The render
is validated with `haproxy -c` before it can reach systemd. HAProxy carries no
secret: it proxies raw PostgreSQL (which does its own SCRAM auth) and probes the
unauthenticated Patroni REST endpoints.

**keepalived** (`internal/dbcluster/keepalived`) floats the cluster's VIP (the
cluster `endpoint_host`) across the members. Each node runs in `state BACKUP`
with `nopreempt`, so the first live node holds the VIP and recovery does not
flap it. A track script watches the local HAProxy write frontend; if HAProxy is
not the process serving that port, keepalived puts the VRRP instance down and
the VIP moves to a live router. The panel mints + seals the VRRP `auth_pass` and
pushes it over mTLS like every other cluster secret; the agent rejects values
longer than keepalived's 8-byte PASS limit so the configured secret cannot be
silently truncated.

**Watchdog.** For the multi-node cluster the panel sets Patroni
`watchdog.mode=required`. Because Patroni refuses to promote a leader without an
armable watchdog device, the Patroni provisioner loads the `softdog` kernel
module (persisted via `/etc/modules-load.d`), points Patroni at `/dev/watchdog`,
and hands the device to the `postgres` user before starting Patroni; the systemd
unit repeats that ownership step on service start so reboot-created devices stay
openable by Patroni. A single-node cluster keeps `automatic`.

> Note: PgBouncer (app-node connection pooling) is deferred to a later phase; it
> deploys to app nodes, a different target than the cluster members, and is
> tracked with Phase D (tenant connection host -> VIP).

## Migrated database imports

`ImportMigratedDatabase` restores a node-to-node migration's dump on the
leader. The dump comes from pg_dump running as the tenant on its source node,
so its object names are the tenant's, and psql acts on meta-commands in its
input. Members have no tenant accounts, so host bootstrap creates
`phpanel-dbimport` on every member: an account above the tenant id floor with
its own group, no home and no login shell. psql runs as that account, never as root or
`postgres`, and reads the dump in restricted mode, which refuses every
meta-command. Members need psql 13.22, 14.19, 15.14, 16.10, 17.6, 18 or later
for that mode; an older psql, or a member missing the account, fails the
import with `FailedPrecondition` before the dump is read. See
[Security](security.md#database-clients).
