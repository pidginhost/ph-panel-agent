# DNS Clustering

The agent supports Knot DNS zone replication between servers, enabling primary/secondary DNS setups for redundancy and geographic distribution.

## Setup

DNS clustering is configured in the panel (Settings > Nameservers). The panel
sends each node its full cluster snapshot with `ApplyDNSCluster`; the agent
has no clustering settings of its own. The old `dns_cluster` block in
`agent.yaml` is no longer read, and the agent refuses to start while it is
present (see [Configuration](configuration.md#dns-clustering)).

A node without an accepted snapshot is standalone: it manages its zones
locally with no replication and never opens port 853.

## Roles

The panel decides each node's role. A primary hosts tenant zones and lets
its publishers transfer them; a publisher serves every tenant zone it is
given as a secondary. A node with no role stays standalone.

A node needs no agent configuration to take a role. It needs Knot 3.4 or
newer with TLS, CSM with `firewall.tcp_in_allow.v1`, an active CSM firewall
(IPv6 filtering too when the node has an IPv6 address), `nft`, and its
persistent transfer key. The panel shows missing items in the node's DNS cluster status.

## Upgrading to 1.2.0

- Remove any `server.listen-tls` value set by hand in Knot before upgrading.
  On an enrolled node the agent manages that setting, and a value it did not
  set blocks the node with that value named in the reason.
- The CSM package ships `/etc/csm/csm.yaml` with an explicit
  `firewall.tcp_in` list that contains 853, and with the firewall off. Before
  staging a node, remove 853 from `firewall.tcp_in` and `firewall.tcp6_in` in
  that file and enable the firewall, or the node is blocked (see
  [Firewall](#firewall)).
- A `dns_cluster:` block left in `agent.yaml` stops the agent from starting,
  and the rollback unit then puts the previous version back. Remove the block
  before upgrading.
- Never downgrade an enrolled node by hand with apt or dnf (see
  [Downgrades](#downgrades)). Release candidates of 1.2.0 (`1.2.0~rc.N`)
  count as 1.2.0.

## Prerequisites and heartbeat identity

Every agent running the Knot DNS provisioner advertises the heartbeat
capability `dns_cluster_v1`, meaning it supports `ApplyDNSCluster`. Readiness
is reported separately in the heartbeat's `dns_cluster` message. A node
qualifies as a publisher or primary only with:

- Knot 3.4 or newer (`knotd --version`) built with TLS support (a `GnuTLS:`
  line in `knotd -VV`). Ubuntu 24.04 ships Knot 3.3 and is blocked.
- CSM advertising `firewall.tcp_in_allow.v1` in `csm capabilities`, with
  `firewall.enabled` set in its configuration. `firewall.ipv6` is reported too;
  the panel requires it when the node has an IPv6 address.
- `nft` from the nftables package, which the 853 enforcement check uses to
  read the live rules. Host bootstrap installs nftables on every node with
  the Knot provisioner, DNS-only nodes included. Without it the node reports
  `nftables not installed: nft is needed to verify the 853 firewall rules`.
- A transfer identity (below) owned by `knot`. A key restored as root counts
  as missing until host bootstrap hands it back to `knot`.

Unmet requirements are listed in the message's `reason` with state
`PREREQUISITES_MISSING`; they never affect heartbeat liveness. The agent
re-probes them at most once a minute. If probes keep running out of time, the
last completed result is reported for up to 10 minutes, then only
`prerequisite check timed out`. While the first probe after an agent start is
still running, the reason is `prerequisite check pending` and an enrolled node
reports `CONFIGURING`, not `BLOCKED`.
A node with all prerequisites and no cluster role reports `STANDALONE`.
An enrolled node reports `CONFIGURING` while a generation is being applied or
re-verified after a restart, `READY` once every step of the last apply and
check passed, `DEGRADED` when an apply failed or drift was found, and
`BLOCKED` when something only the operator can fix stops it (a missing
prerequisite, an object the agent does not own, an operator transfer
listener, transfer sockets that stay wrong after Knot's restart, settings on
`template[default]` a primary cannot keep). If the agent cannot read its state
key the node reports `BLOCKED`.

## Transfer identity

Zone transfers between cluster servers use TLS on port 853, and each server
authenticates its peers by public-key pin. On hosts with the Knot DNS
provisioner, host bootstrap creates the server's transfer identity once:

- `/var/lib/knot/phpanel-tls.key`: Ed25519 private key, PKCS#8 PEM, owner
  `knot`, mode `0600`. It is never regenerated. Back it up with the agent
  state; a lost key changes the pin and peers must approve the new one.
- `/var/lib/knot/phpanel-tls.crt`: self-signed certificate derived from the
  key. It carries no expiry and is rewritten from the key if it goes missing.
  Knot requires `server.cert-file` whenever `server.key-file` is set.

Bootstrap points `server.key-file` and `server.cert-file` at these files in
one confdb transaction, and only when they differ. It refuses an existing key
that is a symlink, not a regular file, unreadable by its owner, accessible
by group or other, owned by anyone but root or `knot`, or not an Ed25519
PKCS#8 key, and never replaces it. An accepted key or certificate owned by
root, as after a restore, is handed back to `knot` without rewriting it.
Bootstrap prepares these files before starting Knot, including when a
configured certificate is missing, and restarts Knot when it created,
replaced or handed over either file. An agent start that changes nothing Knot
reads at startup leaves a running Knot alone, so transfers are not cut.
If bootstrap stops after changing the identity or DNS listener, the next
agent start retries the pending Knot restart even when the files and
configuration already match.
Certificates owned by an untrusted user, writable by group or other, or
unreadable by their owner are replaced with a fresh derived certificate.
If identity preparation fails, bootstrap leaves a running Knot service alone
and logs the failure. Configuration failures are also logged; interrupted
transactions are aborted before later updates proceed, and commit diagnostics
are withheld because they may contain TSIG secrets. The confdb directory
`/var/lib/knot/confdb` is owned by `knot` with mode `0700` because it holds
TSIG secrets. Bootstrap refuses a linked confdb directory and does not follow
links during its ownership update. The agent passes each TSIG secret to
`knotc` on standard input and sets `HOME` to `/dev/null` to prevent command
history writes. It aborts the transaction if the client fails to acknowledge
the secret update.

The pin is the base64 SHA-256 digest of the key's DER SubjectPublicKeyInfo,
the same value `knotc status cert-key` prints once a TLS listener is
configured. `scripts/knot-lab/run.sh 3.4` and `scripts/knot-lab/run.sh 3.5`
check this against pinned Knot 3.4 and 3.5 packages in a Linux container.
With `KNOT_LAB_KEEP=1`, the lab reuses a container only for the same Knot
version and Go image. After an image update, the lab starts a new container
and leaves the old one running until you remove it.

## How it works

### Zone transfers

- The primary agent configures Knot to allow outbound transfers (AXFR/IXFR) to the publishers in the panel's snapshot.
- When a zone changes, the primary sends DNS NOTIFY (RFC 1996) to those publishers.
- Secondaries request a transfer and apply the zone update.
- TSIG (RFC 2845) authenticates all transfers, which use TLS on port 853 (RFC 9103).

### Knot configuration

The agent applies a snapshot to Knot in one configuration transaction and
skips the transaction when nothing changed. It manages only objects whose ids
start with `phc-` and that it recorded creating:

| Object | Purpose |
|--------|---------|
| `key[phc-<primary>-g<n>]` | TSIG key of a primary, `hmac-sha256` |
| `remote[phc-notify-<publisher>]` | NOTIFY target on the primary |
| `acl[phc-xfr-<publisher>]` | Transfer permission on the primary |
| `template[phc-primary]` | Bound to every tenant primary; NOTIFY, transfer ACLs and `serial-policy: unixtime` |
| `remote[phc-master-<primary>]` | Transfer source on a publisher |
| `acl[phc-notify-<primary>]` | NOTIFY permission on a publisher |
| `template[phc-sec-<primary>]` | Bound to each secondary zone of that primary; `zone-max-size` and `journal-max-usage` of 64 MiB |

Every remote uses TLS to port 853, the peer's pin (`cert-key`) and a `via`
source address per family taken from the node's entered addresses. Every ACL
matches the peer's exact addresses, key, pin and `protocol: tls` together,
so transfers, NOTIFY and dynamic updates on port 53 are refused while normal
queries keep working. The agent sets `server.automatic-acl: off`. It never
changes `server.key-file` or `server.cert-file`.

On an enrolled node the agent manages `server.listen-tls`: it holds exactly
the node's entered addresses at port 853 while the node has a role, and
nothing otherwise. Knot restarts once for each value the agent commits, also
when an earlier apply committed it and stopped before the restart, and the
agent then checks the socket, `knotc status cert-key` against the pin, and a
pinned TLS handshake to each address. Sockets that still do not match after
that restart (another daemon on port 853, a `server.listen` address at 853, an
entered address Knot cannot bind) block the node with the mismatch named.
The first failed socket check reports `BLOCKED`; temporary inspection failures
report `DEGRADED`. Knot is not restarted again for socket mismatches.
A value the agent did not set blocks enabling the listener; withdrawal removes
only the agent's values. Do not set
`server.listen-tls` by hand on a cluster node. The agent keeps ownership of a
removed listener address until the running sockets confirm its removal, so an
interrupted restart stays retryable.

Tenant zone bindings wait from the moment a new generation is accepted while
its cluster policy is applied. They resume only after the resulting primary
template is verified, including when the node leaves its primary role.

Knot templates do not inherit, so each agent template copies `storage`,
`file`, `journal-content` and `semantic-checks` from `template[default]`.
Host bootstrap sets those items on `template[default]` when they are missing
and keeps values an operator set. The agent never changes `template[default]`
or operator objects, and a zone that leaves cluster management gets the
default template back only if the agent bound it. A primary role is blocked,
naming the items, while `template[default]` carries anything else (for
example `dnssec-signing`, `dnssec-policy`, `module`, `zonefile-sync`,
`zonefile-load` or `journal-max-usage`): tenant zones moved to `phc-primary`
would lose it. The one exception is `global-module` set to `mod-rrl/static`
alone, the rate limit the agent sets on a static node: it applies to every
zone whatever its template. Set other such items on the zones instead.
Nothing is rebound while the role is blocked, and signing settings are never
copied into the secondary templates.

Each agent-managed secondary template sets a 64 MiB zone limit and a
64 MiB journal budget per zone. [Knot measures zone size](https://www.knot-dns.cz/docs/3.4/html/reference.html#zone-max-size)
using uncompressed records in wire format. An incremental transfer can
carry twice the zone limit, but the resulting zone must fit the limit.
Total memory use and the space occupied by the
[shared journal database](https://www.knot-dns.cz/docs/3.4/html/reference.html#journal-max-usage)
can be higher. The agent keeps these settings on retired templates while
any zone still uses them.

A new secondary gets no local SOA and returns no zone data until its first
transfer. Signing stays on the primary; publishers serve its signatures.

Ownership is recorded in agent state before each change, so an interrupted
apply is recognized on the next one. An object with the `phc-` prefix that
the agent did not create stops the apply. Zones are reported as conflicts and
left unchanged when:

- `local tenant primary`: a secondary was requested for a zone this node
  hosts for a tenant; it stays a primary with the keys and ACLs it uses.
- `unmanaged zone exists`: the zone is configured but not by the agent.
- `zone uses operator template`: the zone has another template or its own
  `acl`, `notify` or `master` settings.
- `zone overrides secondary size limits`: a local `zone-max-size` or
  `journal-max-usage` setting takes precedence over the secondary template
  and exceeds the limit or cannot be verified. Remove the override or set
  it to a positive value at or below 64 MiB. Until then, Knot continues
  to use the local setting.

A removed peer loses transfer and NOTIFY access in the same apply. Its key,
remote and ACL objects are deleted only after the firewall no longer admits
it, and objects still referenced by a zone stay. A removed secondary keeps
serving until it is purged: the agent then freezes the zone, deletes its
data, zone file, journal and timers, and removes it from the configuration
before it can refresh again.

### Applying a snapshot

The panel sends each node a full snapshot. The agent applies it in a fixed
order: Knot transfer policy, CSM peer rules (verified as loaded), the transfer
listener, pinned TLS checks to every peer, then cleanup of removed
secondaries and unused keys. Each step is recorded, so an interrupted apply
resumes after a restart. A failed Knot apply narrows the firewall at once to
the peers both the new generation and the last applied CSM rules admit: it
only removes access, never adds a peer. Every five minutes the agent
re-checks Knot, the listener, CSM and the peers; any difference marks the node
degraded until it is repaired and verified again, and something only the
operator can fix marks it blocked. Each heartbeat also checks
`systemctl is-active csm.service` on a `READY` node whose firewall admits
peers: a stopped CSM marks the node `DEGRADED` with `csm service not active`
at once. It stays `DEGRADED`, also if CSM is started by hand, until the next
re-check restarts CSM and verifies its 853 rules; a restart that fails keeps
it `DEGRADED`. A heartbeat check that overlaps a newer verification cannot
replace that verification's result. A re-check probes each peer address once,
up to eight at a time, so an unreachable peer fails it quickly; a newer
generation from the panel cancels a running re-check instead of waiting for
it. While the node is configuring, degraded (including an apply with zone
conflicts) or blocked, DNS-01 issuance through the node's own Knot is refused
until that is resolved (see [ACME](acme-ssl.md#dns-01)).

Peer relationships are symmetric from the first snapshot that stages a
publisher. The primary lists the new publisher, and the publisher gets every
other primary as an upstream (its key, peer, remote, ACL, template and CSM
853 rule) whether or not that primary has a confirmed zone yet. An upstream
with no secondary zones is valid. Both nodes therefore open their listeners
and pass the pinned probes in both directions before the first transfer, and
zones become secondaries as the panel confirms them. A peer that stays
unreachable for the whole probe retry window fails the apply with the peer
and address named in the reason; the panel keeps the previous revision active
and retries.

An empty snapshot withdraws the node: it removes the listener, the CSM peer
rules, the agent's Knot objects and the secondary copies, and tenant
primaries return to the default template. The node then reports
`STANDALONE`.

### Firewall

Transfers reach Knot on TCP 853 only through CSM rules for the peers. The
agent writes them to `/etc/csm/conf.d/20-phpanel-dns-cluster.yaml` (mode
`0640`): one `firewall.tcp_in_allow` entry for port 853 listing every peer
address, and one `firewall.tcp_out_allow` entry per peer for port 853. CSM
appends these to the lists in other fragments, so the database cluster rules
in `10-phpanel-runtime.yaml` stay in force. The agent never adds 853 to
`tcp_in` or `tcp_out` and never lists DNS peers in `infra_ips`. Without peers
the fragment is removed.

A change is validated, re-hashed with `csm rehash --fragment` and loaded with
a CSM restart, and `csm firewall status` must then list every peer in both
directions; the status is read up to five times a second apart, since CSM's
control socket can answer late after the restart. If the fragment is unchanged
and the daemon lists every peer and only configured 853 sources, the agent
proceeds directly to enforcement checks. This also verifies removal of old
peers. 853 rules in other fragments are the operator's: they do
not make the agent restart CSM, and the enforcement check below reports them.
Unreadable status never confirms removal. If any step fails, the
previous fragment is put back and loaded again; both errors are reported when
that fails too. The previous content is kept in `20-phpanel-dns-cluster.yaml.rollback` until the
change completes, so host bootstrap restores it after a crash. Recovery is
recorded before signing starts and cleared durably after success. If the caller
cancels an update, restoration uses a separate bounded cleanup deadline.

Before a node may publish, the agent checks enforcement against the merged
configuration (`csm config show --json`), the daemon (`csm firewall status`)
and the live nftables rules (`nft -j list ruleset`, table `inet csm`). These
block the node, each with its reason:

- `csm firewall.tcp_in_allow.v1 not installed`, `csm firewall disabled`.
- `csm IPv6 filtering off`: the node has an IPv6 transfer address and
  `firewall.ipv6` is off.
- `port 853 open to everyone: set firewall.tcp_in (and tcp6_in if used)
  explicitly without 853`: 853 in `tcp_in` or `tcp6_in`, a passive FTP range
  or any other accept rule covering it without a source. The `tcp_in` list
  in the packaged `/etc/csm/csm.yaml` contains 853 (DNS over TLS), so the
  operator removes 853 from `tcp_in` and `tcp6_in` there before staging the
  node and enables the firewall.
- `csm input accepts any TCP`: an input policy or rule that accepts TCP
  without a port.
- `infra_ips <range> admits 853 from non-peers` (or `allowed_ips`): a CIDR or
  range wider than one host in a set CSM accepts on every port.
- `tcp_in_allow <source> admits 853 from non-peers` and
  `firewall rule <source> admits 853 from non-peers`: a 853 rule from another
  fragment or a port-specific allow for a non-peer.
- `853 peer rule missing` (configuration) and `853 peer rule not active`
  (daemon or live rules) for any peer and direction. A matching drop or reject
  before an allow blocks readiness, even when the output policy accepts traffic.
  An allow with an unmodeled restriction cannot prove peer reachability.
- `csm config unreadable`, `csm firewall status unreadable`,
  `csm firewall rules unreadable`, `csm firewall rules not loaded`,
  `unsupported csm input rule`: anything the check cannot read or model.

If an apply leaves the fragment unchanged, the agent checks whether the
active daemon lists every reachable peer in both directions. If the only
failure is a missing live table or peer rule, the agent validates the
unchanged configuration and attempts one CSM restart. It then checks the
live rules again. A configuration error, unreadable state or a rule that
blocks an installed peer rule requires operator attention. The node stays
`DEGRADED` until verification passes. Only a passing firewall check allows
another drift restart.

A single host in `infra_ips` or the allowed set (a bare address, `/32` or
`/128`) is trusted. It is reported as a warning such as
`infra_ips 203.0.113.7 admits 853` and does not block. Other named sets do not
receive this exception. Unrecognized verdicts and protocol or connection-state
sets cannot prove isolation. IPv6 extension headers may still carry TCP.
Connections already established stay open when a peer is removed; the check proves revocation for
new connections only. A family without a transfer address on the node is not
checked, and peers in that family need no rules: an IPv4-only node with
`firewall.ipv6` off passes even when a peer also has an IPv6 address. Port-list
checks use the same family scope, including CSM's fallback from an empty
`tcp6_in` to `tcp_in`. Verification requires valid local transfer addresses.

If policy setup, ownership reads or checkpoint writes fail, the applier still
attempts to revoke removed peers from the firewall without admitting new ones.
Revocation has its own bounded deadline, even if the policy request timed out.
Failures remain visible and are retried by reconciliation.

### Health monitoring

The agent tracks secondary zone health whenever it owns secondary zones; a
node enrolled after startup is monitored without a restart:

- **Zone serial** — compared against expected serial.
- **Transfer freshness** — time since last successful transfer.
- **Expiry alerts** — if a zone's SOA expire timer approaches (less than 1 hour remaining) or a secondary has no contents, the agent sends a `dns_zone_expiring` event to the panel over the control channel, and `dns_zone_ok` once the zone is refreshed or removed. The panel's `dns_zone_expiring` alert rule fires on it. Unknown health never clears an alert, and failed event enqueues remain retryable.

Health data is available via the `DNSService.ZoneHealth` RPC.

### Failover and manual zone changes

A zone the cluster manages cannot be promoted by hand. `PromoteZone` answers
FailedPrecondition with "zone is managed by the DNS cluster; move the account
instead" for a tenant primary this node publishes and for every secondary copy
a publisher serves. Account moves between nodes are not available until the
move feature ships, so during a primary outage the publishers keep answering
from their copies until the SOA expire (14 days); restore the primary within
that window. Secondaries an operator configured by hand still promote as
before.

A secondary copy on a publisher refuses record sync, zone creation, manual
deletion, DNSSEC changes and ACME DNS-01 challenges with FailedPrecondition
"zone is a secondary copy and cannot be written here". Tenant deletion,
domain removal and orphan cleanup keep the copy; only a cluster apply
removes it.

On the primary, records and DNSSEC of a managed zone stay editable. Manual
deletion of a managed zone is refused; deleting the tenant removes it.

If the node cannot read its cluster ownership state, every zone write on it
fails until the state is readable again.

### Downgrades

Agents older than 1.2.0 cannot read cluster state. While a node is enrolled,
the update reconciler refuses such a pin and reports `agent_update_failed`
with "downgrade below 1.2.0 is refused while this node is in the DNS cluster;
withdraw it in the panel and wait until it reports STANDALONE", the update
RPC refuses it, and the rollback unit leaves a pre-1.2.0 previous binary in
place and fails visibly. A version the agent cannot parse counts as older.
1.2.0 release candidates (`1.2.0~rc.N`) count as 1.2.0. Package managers
cannot stop a manual `apt-get install phpanel-agent=<older>`: never run one on
an enrolled node.

To drain a node, withdraw it from the cluster in the panel. The panel sends
an empty snapshot; the agent removes its Knot objects, secondary copies and
transfer listener and its CSM peer rules. Once that withdrawal is applied
and verified with nothing left (no agent-owned Knot object or zone, no
agent-owned `listen-tls` value, an empty CSM peer set and no CSM fragment),
the node is no longer enrolled: it reports `STANDALONE`, periodic cluster
verification stops, and a downgrade is allowed. While anything is left, for
example a secondary that could not be purged or an object an operator
setting still references, the node stays enrolled, reports `DEGRADED`, and
the withdrawal reports `FAILED`. Failure to save the completed drain has the
same result. The next pass retries; only a completed drain reports `STANDALONE`.

## Tested limits

The 1.2.0 lab acceptance ran one hosting primary (Knot 3.5) and one DNS-only
publisher (Knot 3.4), dual stack, with CSM 4.13.0:

- Up to 2,120 zones: a new zone served by both nodes in about 4 s, an edit
  in under 1 s. A repeated snapshot with no change caused no Knot reload and
  no CSM restart.
- A shared change across about 2,100 zones took about 30 minutes on the
  primary, which peaked at about 5 GB of memory; queries to both nodes kept
  answering throughout.
- The agent takes about 20 s from start until it accepts panel calls, so a
  zone added during a primary restart takes about 30 s to reach every node.

## gRPC operations

| RPC | Description |
|-----|-------------|
| `ApplyDNSCluster` | Apply the panel's full cluster snapshot for this node |
| `DNSClusterResult` | Read the result and conflict pages of an applied generation |
| `ZoneHealth` | Get health status of every zone, whole or in pages ordered by zone name |
| `PromoteZone` | Promote a secondary zone to primary |

The earlier `ConfigureCluster` and `ConfigureZoneRole` calls were removed and
return `Unimplemented`.

Snapshot validation rejects TSIG names that exceed a DNS label and duplicate
pins, publishers or addresses. Large snapshots use indexed duplicate checks
within the existing request size limit. Generation zero cannot create cluster
results or apply progress; a nonzero snapshot must be accepted first.

Once the node accepts a snapshot, it continues applying it even if the
caller stops waiting. As the deadline approaches, `ApplyDNSCluster` returns
the finished result if available or `IN_PROGRESS` while work continues.
Canceling a pending wait returns `Canceled`. If the RPC times out before a
reply arrives, check `DNSClusterResult` for the same generation. The first
result may take a moment to appear.

## Monitoring

The agent reports DNS cluster status through:

- **Prometheus metrics** at `:9100/metrics` — zone counts, transfer lag.
- **Control channel events** — `dns_zone_expiring` / `dns_zone_ok` when transfers fail and SOA expire is approaching.
- **Structured logs** — transfer events, NOTIFY sends/receives, promotion actions.
