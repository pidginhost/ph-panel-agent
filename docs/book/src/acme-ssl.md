# ACME & SSL Certificates

The agent automates TLS certificate management using the ACME protocol (Let's Encrypt, ZeroSSL) and supports user-provided custom certificates.

> **Tenant TLS vs the agent's own mTLS cert.** This page is about TLS for tenant vhosts. The agent's *own* mTLS cert (the one it uses to authenticate to the panel's `ControlService`) follows a different lifecycle, documented in [Agent mTLS cert renewal](#agent-mtls-cert-renewal) at the end of this page.

## How it works

### Certificate issuance

When a tenant's domain needs a TLS certificate:

1. The SSL provisioner checks if a valid certificate already exists.
2. If not, it delegates to `ACMEHelper` which coordinates with the ACME client.
3. Domains are grouped by challenge type — HTTP-01 and DNS-01 use separate SAN bundles. Tenant domains use HTTP-01 unless `ssl.acme.challenge` is `dns-01` (Knot, for zones this node hosts) or a Cloudflare token is configured. A zone in the node's own Knot is not proof that public DNS is delegated to it.
4. The ACME client validates IDNA names before account or challenge work.
   Punycode ACE labels that decode to ASCII-only labels (for example
   `xn--example-`) are rejected.
5. The ACME client (`go-acme/lego` v5) performs the challenge, obtains the certificate, and writes it to disk.
   Keys are ECDSA P-256 in PKCS#8 PEM (`BEGIN PRIVATE KEY`). Keys issued
   before the lego v5 upgrade stay in SEC1 PEM (`BEGIN EC PRIVATE KEY`) until
   their next renewal; nginx, Postfix and Dovecot read both. The stored ACME
   account carries over without registering again.
6. Nginx is reloaded to pick up the new certificate.

A change pushed by the panel (`ApplyChange`, `SyncState`) does no CA work.
Its SSL stage installs what already exists, reports domains that still need a
certificate as pending, and queues the tenant; the drift reconciler then
re-applies that tenant at once and issues the certificate. The panel's SSL stage
does not contact the CA or fail because the CA refused a domain;
the domain shows as pending until the `cert_renewed` event arrives. Periodic
reconciler passes and the background renewer contact the CA as before.
HTTP-01 background issuance holds the tenant lock, so another apply for that
tenant can wait for it to finish. A DNS-01 order does not: its wait for the
challenge record can take up to 120 seconds per name. The reconciler pass
requests the order and releases the tenant lock, runs it, and then applies the
tenant again under the lock as it is stored by then, installing the result. A
refused SAN order and its single-name fallback each take one such round; after
three passes any order still open is queued for another pass. During the wait
only the Knot zone transaction that writes or removes the challenge value is
held, so the tenant's DNS changes and record syncs go ahead. Record syncs never
touch `_acme-challenge` TXT records, so they keep the published value.
Queued issuance runs the same host checks as a periodic reconciliation pass;
a failed check blocks the tenant apply until a later pass succeeds.

Changing the challenge method replaces existing certificates on the next
reconcile. While a replacement is pending, cooling down or failing, the previous
certificate's renewal record stays until replacements are installed and
recorded for every remaining ACME-managed domain. A failed replacement still
reports a provisioning error. Removing a domain or subdomain
also removes its certificate files unless a vhost remains or another
account still holds the name.
When an account disables TLS, cleanup also checks that the web server no
longer uses the certificate before removing it.

An expired record from an earlier replacement attempt does not retire the
serving certificate's renewal record. The replacement must pass the current
certificate checks or finish installation and metadata persistence first.

A domain the CA refuses, typically one whose DNS does not point at the node
yet, is retried on its own after a backoff of 15 minutes, doubling to at most
one hour, rather than on every push and reconcile pass. A one-domain request
that fails is not asked again individually in the same pass, so each attempt
costs one of the five failed authorizations per hostname per hour the CA
allows. Until the retry a reconciler pass still reports the failure with the
CA's last error; a panel-pushed change does not. Each refused attempt
emits a `cert_renewal_failed` event (metadata `phase=issue`). Retries retain
the first failure's timestamp and alert identity, so they do not restart the
panel's one-hour alert timer. The alert clears after successful installation
and metadata persistence, including after a challenge provider change or when
a re-added domain joins a SAN certificate. Local installation failures retain
the individual retry state until reconciliation completes.

Removing the domain, disabling its SSL, supplying a custom certificate, or
deleting the tenant drops the retry state. Cleanup still runs for the last
SSL domain, during suspension, and without a configured ACME account.
After input and WAF validation, obsolete retry state is cleaned up even if
certificate installation, vhost updates, or nginx reloads fail. Retry-state
errors do not prevent an attempt to install custom certificates. Cleanup errors
are reported alongside any provisioning error.

### Background renewal

A background renewer runs on a configurable interval (default: 12 hours):

1. Scans certificate bundle metadata in the bbolt store.
2. Identifies certificates expiring within the renewal window (default: 30 days).
3. Re-issues certificates using the same challenge method as the original.
4. Reloads nginx after successful renewal.
5. Emits alerts via the observability stream if renewal fails.

The renewer operates independently of core — it talks directly to the ACME provider, so certificates renew even if core is unreachable.

Pending nginx activation is saved before certificate publication. Partial
installation errors still activate the pairs that reached disk if nginx
validation passes. Validation or reload failures retain that work for the next
renewal check, including after an agent restart or removal of the last bundle.
Retrying activation of an installed bundle does not request another certificate
from the CA. A partially installed bundle still needs its renewal retried.

## Challenge types

### HTTP-01 (default)

The standard ACME challenge. The agent places a token file at `/.well-known/acme-challenge/<token>` via nginx, and the ACME provider verifies it over HTTP.

The token is written under the domain's document root, resolved with the same rules as the nginx `root` directive: relative roots sit under the tenant home and absolute roots must already be inside it. Issuance and background renewal both refuse a domain whose root falls outside the home before contacting the CA, and a refused renewal is reported like any other renewal failure.

For a tenant domain the token lives in the domain's document root, which the tenant controls, and the agent writes it as root. The solver opens the tenant home and walks from there to `.well-known/acme-challenge` without following a symbolic link at any component, the document root included, creating missing directories as it goes. The token is written to a temporary file and renamed into place, so a link left at the token name is replaced rather than written through. Cleanup removes the token through the same walk; if the tenant swapped a directory on that path for a link in the meantime, cleanup fails instead of deleting anything the link points at. If the token or any directory leading to it, including the tenant home, is already gone, cleanup succeeds without recreating it; other filesystem errors are still reported. The host certificate uses the same solver against its agent-owned webroot.

For a [static site](provisioners.md#static-sites) the document root is a link that changes with every release, and the solver does not follow links. Its tokens go to `/var/lib/phpanel/static-acme/<domain>` instead, a directory owned by the agent outside every home, and the site's vhost serves challenges from there. Nothing in a release can answer or redirect a challenge, and password protection and address rules do not apply to it. Issuance and renewal use the same directory.

DNS-01 renewal does not use or validate a webroot. Existing DNS-validated certificates can therefore renew while an operator repairs a legacy site's document root; provisioning its vhost still requires a safe root.

**Requirements:** The domain must resolve to the server's public IP and port 80 must be reachable.

### DNS-01

Used for wildcard certificates and domains where HTTP-01 is not feasible. The agent creates a `_acme-challenge` TXT record in the DNS zone.

**Supported DNS providers:**

| Provider | Configuration | Use case |
|----------|--------------|----------|
| **Knot** | `ssl.acme.challenge: dns-01`; uses system `knotc` | Zones on this node whose public delegation points at it |
| **Cloudflare** | Requires `api_token` in config | Domains with DNS on Cloudflare |

Each Cloudflare API call has a hard 30-second deadline, and response bodies are
capped at 1 MiB. The solver runs under the agent's process context, so without
those bounds a stalled API response would block renewal until the agent
restarted.

**Propagation pre-check.** The agent supplies its own check rather than using
lego's. A resolver told not to recurse answers only from cache, so a challenge
record written seconds earlier returns SERVFAIL; lego v4 queried that way.
lego v5 asks for recursion but requires every resolver to return the record.
The agent instead asks the configured resolvers concurrently with recursion
enabled. The pre-check succeeds when any one returns the exact
challenge value, so a stale or unavailable secondary resolver cannot block
issuance. Resolver failures and lagging caches remain retryable; if none sees
the record before lego's propagation timeout, the issuance error includes the
last resolver diagnostics instead of reporting only a generic timeout.

**Propagation pre-check resolvers.** Before asking the CA to validate, lego's
default pre-check discovers the zone's authoritative nameservers and dials
their hostnames through the system resolver. That path reads `/etc/hosts`,
where `hostnamectl` maps the machine's own FQDN to `127.0.1.1`. A Knot-hosted
zone whose apex NS RRset names the agent host itself would therefore send the
check to `127.0.1.1:53`, which nothing listens on (Knot binds the routable
address), and every attempt would fail with "connection refused". Five such
failures in an hour trip Let's Encrypt's failed-authorization rate limit for
that name.

The agent instead requires the expected challenge TXT record to be visible
through at least one explicitly configured recursive resolver and disables
lego's hostname-based authoritative-server check. Resolvers come from
systemd-resolved's upstream file, falling back to `/etc/resolv.conf`, so this
still verifies propagation before CA validation without consulting
`/etc/hosts`.

DNS-01 propagation checks run for up to 120 seconds at 5-second intervals.
Each resolver query also has a 5-second context deadline, and resolver queries
within one probe run concurrently. lego runs probes synchronously and waits
between them, so a slow resolver cannot create overlapping or accumulating
queries. Multi-string TXT records are compared after concatenating their DNS
character-strings, matching lego and DNS TXT presentation semantics.

**DNS cluster nodes.** On a node in the DNS cluster, a Knot DNS-01 challenge
also has to be served by every active publisher before the CA is asked to
validate. In the same 5-second probe as the resolver check, the agent asks
each publisher address on port 53 without recursion and requires an
authoritative NOERROR answer that contains the exact challenge value; an SOA
or another value does not count. Replies must match the Internet-class TXT
question and be complete, including after a TCP retry. Malformed replies do
not confirm propagation. Up to 8 addresses are probed at a time, and
one that does not answer keeps the check retryable. Without configured
resolvers lego's own check runs and the publisher check is required as well.
The publisher set is read before each probe and again after a passing one; if
the cluster changed in between, the check repeats against the new set inside
the same 120-second window, which is never extended. Once that window has
passed the check never succeeds, so the CA receives no validation request.
Cancellation and deadlines are checked again after the final publisher-state
read, before the round can pass.

Issuance through local Knot waits while the node is configuring, degraded or
blocked, or cannot read its cluster state, including after a state key reset
until the panel sends the cluster snapshot again. A standalone node checks as
before. Cloudflare challenges are not affected.

The local solver writes the original `_acme-challenge` name. A name that is a
CNAME, or that an NS or DNAME below the zone apex delegates or redirects, is
refused before any record is written with `unsupported local challenge`, as is
a name outside every local zone. Cleanup removes only the challenge's own
value, so an apex and a wildcard certificate can validate at the same time,
and it runs with its own 5-second limit even after a timeout or cancellation.

Stopping the agent ends a DNS-01 wait: the probe in flight is cancelled, the
wait for the remaining names of the order ends at once, and the challenge
values are removed before the agent exits. After the stop, all removals of
one order share a single 5-second limit. Issuance and renewal attempts cut
short this way are not counted as CA failures and raise no alert. The local
solver records each value in the agent state before writing it and forgets it
once removed; at start the agent removes recorded values an earlier process
left, for example one killed during a wait. It removes only those recorded
values, never other `_acme-challenge` records, and keeps them recorded while
Knot is not running or a zone lookup fails. On clustered nodes, the startup
sweep waits for cluster ownership to load and completes before renewal starts.
Cleanup that cannot finish stays recorded for the next start.

The local solver writes challenge records with a 5-second TTL, no longer than
the pre-check's poll interval. A recursive resolver that cached the value of an
earlier order for the same name (a SAN bundle re-order, the fallback to
single-name certificates, a retry) drops it before the next poll.

Agent-seeded Knot zones use a 60-second negative-cache TTL, so even a recursive
resolver that cached the challenge name's prior absence can retry inside the
same issuance attempt without excessive authoritative query load.

The `127.0.0.53` and `127.0.0.54` systemd-resolved stub addresses are never
accepted as upstream servers. If neither resolver file contains another valid
server, DNS-01 issuance fails locally before an ACME order is created; HTTP-01
issuance remains available. Empty resolver hosts and malformed ports also fail
locally instead of waiting through the propagation timeout; resolver hosts must
be numeric IP addresses, as required by `resolv.conf`.

## Configuration

```yaml
ssl:
  cert_dir: "/etc/phpanel/certs"
  acme:
    email: "admin@example.com"
    provider: "letsencrypt"         # or "letsencrypt-staging", "zerossl"
    challenge: "http-01"            # dns-01 enables Knot DNS-01 for zones on this node
    renewal_interval: "12h"
    renewal_window: "30d"
    dns_providers:
      cloudflare:
        api_token: "your-cloudflare-api-token"
```

Set `challenge: dns-01` only on nodes whose tenant zones are delegated to the
node's Knot in public DNS. Other domains on such a node, those without a local
zone, still use HTTP-01. Every provider under `dns_providers` needs an
`api_token`; Knot needs none and is not listed there.

### Fleet-wide ACME email override

The panel can push `ssl.acme.email` to every active agent via the
`agent.v1.ProvisioningService/SetFleetConfig` RPC. The pushed value
takes precedence over the local `ssl.acme.email`; an empty fleet
value falls back to local config.

The agent persists the fleet-pushed setting in bbolt (bucket
`fleet_config`, key `current`) and rehydrates it on startup before
the renewer boots, so a restart never loses the operator's choice.

A pushed email applies without a restart. The ACME client reads the
effective email on every issuance, so a node that started without one
issues tenant certificates on the next reconcile and retries its host
certificate as soon as the email arrives. When the email changes, the
next issuance registers a new ACME account for it; the stored account is
kept only while its email matches. ACME stays idle while neither email
is set.

### ACME providers

| Provider | Directory URL | Notes |
|----------|--------------|-------|
| `letsencrypt` | Production Let's Encrypt | Rate limited (50 certs/domain/week) |
| `letsencrypt-staging` | Staging Let's Encrypt | For testing — issues untrusted certs |
| `zerossl` | ZeroSSL | Alternative CA |
| `custom` | `directory_url` | Any ACME CA, for example a test CA such as Pebble |

The `custom` provider needs `directory_url`, an `https` URL with a host and
no user info, query or fragment. `ca_bundle` is optional: a regular PEM file
holding the CA's root certificate. The agent reads it once at start and then
trusts only those roots for the CA; without it the system roots apply. A
bundle that holds no certificate stops the agent at start. The opened bundle
must still be a regular file when read; a FIFO or directory is rejected.
Custom providers ignore `LEGO_CA_CERTIFICATES`, `LEGO_CA_SYSTEM_CERT_POOL`
and `LEGO_CA_SERVER_NAME`; use `ca_bundle` to select roots, and the server
certificate must match the directory hostname. Built-in providers keep their
existing trust settings. Both keys are
refused with any other provider. The check runs even while no ACME email is
set locally, because the panel can push one later.

```yaml
ssl:
  acme:
    provider: "custom"
    directory_url: "https://192.0.2.10:14000/dir"
    ca_bundle: "/etc/phpanel/acme-test-ca.pem"
```

The stored ACME account is kept while its email matches, whatever the
provider. When switching an existing node to another CA, change the account
email too, so the next issuance registers with the new CA.

## Custom certificates

For domains that don't use ACME (e.g., EV certificates), the SSL provisioner accepts user-provided certificate and key files. These are installed directly and excluded from the ACME renewal cycle. The panel sends them on every reconcile; files that already hold the same bytes are not rewritten, and nginx reloads only when the certificate or the domain's vhost changed.

If certificate files change before bundle cleanup or a vhost rewrite fails, the provision fails and retains a pending reload. The next successful reconcile activates those files even when their bytes already match the desired state.

If nginx rejects a custom certificate change, restoration includes its previous
renewal records. A rejected replacement cannot retire renewal of the restored
certificate. The certificate lock stays held through validation and restoration,
so another installer cannot overwrite or prune a pair during that check.
If nginx also rejects the restored configuration, the replacement stays installed
and its obsolete renewal records stay removed for the next reconcile.

## TLS vhosts

After a certificate is installed (custom or ACME), the SSL provisioner rewrites the domain's vhost with the HTTPS server block. It renders through the web provisioner's renderer with the same config, socket, certificate, WAF and domlogs trees, so the HTTPS block carries the same protected directories, custom error pages, WAF rules and symlink guard as the web pass. A converged vhost renders to identical bytes and is left untouched, so a reconcile without changes neither rewrites it nor reloads nginx.

Certificate paths in the rendered vhost use the configured certificate directory. Protected paths retain PHP execution, PHP dotfile denial and hotlink filtering alongside HTTP basic authentication, including after either TLS rewrite path.

Certificate reader repairs trigger nginx validation and reload even when the
vhost text is unchanged. This also applies to subdomains and suspended sites.
Failed reloads stay pending for the next pass. A later vhost write error cannot
discard a published reader change. Only a completed nginx validation rejection
can restore the previous pair.

## Storage

- **ACME account keys**: encrypted with AES-256-GCM in the bbolt state store. One account is stored; it is replaced when the effective email changes.
- **Certificate bundles** — metadata (serial, issuance date, renewal deadline, challenge method) stored in bbolt. The actual cert/key files are on disk in `ssl.cert_dir`.
- **Certificate pairs**: each domain directory exposes `cert.pem` and `key.pem` through a shared `live` link to a `pair-<random>` directory. Custom installs, ACME issuance and renewal sync the new pair and directory entries before switching `live`. Older regular files and readable links are adopted before publishing a TLS vhost or installing a replacement. Unreadable or non-regular entries fail adoption before either public name changes. Directory sync errors fail the operation and remain retryable.
- **Reader coordination**: tenant vhosts, including suspended sites, include `live/ssl_certificate.conf`. Each generation's include names its own immutable certificate and key paths. An asynchronous nginx reload can finish both opens across later publications and reversals. Every generation with an include remains until domain cleanup; disk use grows with certificate rotations. The public PEM links remain available, but external readers must pin a generation or coordinate with writers. The nginx config lock still serializes agent validation, publication and cleanup.
- **Shared mutex**: publication takes the nginx config lock before the certificate mutex. Renewal releases the tenant and certificate locks before contacting the CA. It takes the tenant lock again before processing the answer and takes the nginx lock before the certificate mutex for publication. It discards the result if account removal has started or if the account's names, the bundle or any installed pair changed. Accounts awaiting removal receive no new renewal orders.

## SAN bundling

Domains are grouped into Subject Alternative Name (SAN) bundles by challenge class:

- HTTP-01 domains share bundles within a tenant.
- DNS-01 domains (including wildcards) use separate bundles per provider.

This minimizes the number of certificates while respecting challenge constraints.
Each order allows up to 100 names, counting aliases. The agent fills bundles in input order and keeps each site with its aliases. For example, 1,000 sites with one alias each need 20 successful orders. A single site with more than 100 names fails locally before registration. Changes in site order or membership can require new certificates.

When renewal fails for a named subset of sites with a DNS, connection or authorization error, the renewer isolates each affected site with all its aliases. It retains the old certificate files for those sites and retries the remaining names together in the same pass. The renewal records change in one transaction. Reconciliation keeps each isolated site separate after recovery. The affected site can still expire if validation is never restored. An unnamed failure, a provider quota or a failure of every site leaves the original bundle together.

An HTTP 429 pauses issuance and renewal for this node's ACME directory and account email, including other tenants that share them. The agent stores the Retry-After deadline in local state across restarts. It accepts seconds and HTTP dates, with a 15-minute fallback for missing, invalid or expired values. Issuance resumes on a subsequent pass after the deadline. The agent does not split a rate-limited order or charge the refusal to each site. A renewal pass reports the first refusal and still activates earlier successful renewals.

If SAN validation fails, the agent falls back to per-domain certificates. Those
individual bundle records remain desired and are reused until renewal is due,
preventing repeated CA requests on otherwise converged reconciles.

The separate managed host certificate at `/etc/phpanel/certs/host.crt` covers
the agent hostname. If `dav.acme_hostname` is configured and resolves to this
host, that DAV FQDN is added to the same host certificate and the DAV listener
hot-reloads the cert/key after renewal. Malformed or non-local DAV hostnames are
skipped rather than failing renewal for the shared host certificate.

## Mail domain certificates

Each local mail domain gets its own certificate for `mail.<domain>`, plus
`mta-sts.<domain>` when MTA-STS is on, at
`/etc/phpanel/certs/mail/<domain>.{crt,key}`. The host certificate pass issues
them through the same `:80` host vhost and webroot, and renews each one 14 days
before it expires. A pass places at most 20 per-domain orders; the rest wait for
the next pass, every 6 hours. Domains whose last order failed go to the back of
the queue, then renewals come before new domains. When `mta-sts.<domain>` alone
does not resolve here, the certificate is issued for `mail.<domain>` only.
Domains with an enabled policy are included even before their first mailbox
or forwarder. A read error in either domain list stops certificate cleanup.

Every service picks the certificate by SNI and keeps the host certificate as
the default for clients that send none:

- Postfix reads `tls_server_sni_maps = hash:/etc/phpanel/mail/sni_map`. The map
  lists the key before the chain and is built with `postmap -F`, which copies
  the files into the database (mode `0600`), so it is rebuilt after every
  renewal even when its text is unchanged. Bootstrap creates it before main.cf
  names it.
- Dovecot reads `local_name mail.<domain>` blocks from
  `/etc/dovecot/conf.d/99-phpanel_sni.conf`, in the 2.3 or 2.4 syntax picked by
  the installed version. The name sorts after `99-phpanel.conf`, which Dovecot
  2.3 otherwise warns about. The file is checked with `doveconf -n` before the
  reload and restored if the check or reload fails. Only pairs that load are
  listed. A missing file passes `doveconf -n` but stops Dovecot at its next
  start.
- The MTA-STS policy hosts reload when the certificate chain changes, even
  when the file names stay the same.
- The DAV listener presents `<dir>/mail/<domain>.{crt,key}` for a
  `mail.<domain>` server name, where `<dir>` holds its configured certificate.
  An incomplete, expired or incorrectly named pair falls back to the default.
  The `_caldavs` and `_carddavs` SRV records point clients at `mail.<domain>`.

Postfix and Dovecot reload once per pass, after the configuration changed or a
pair was replaced. A marker records pending certificate and
configuration changes. After an interruption or failed reload, the next pass
rebuilds the Postfix map and checks Dovecot again before reloading it.
When a domain leaves the node, its files remain until Postfix, Dovecot and
nginx have dropped their references and completed their reload commands.

Hosts upgraded from a release that put every mail name on the host certificate
keep that certificate until its own renewal. Domains without their own
certificate yet are served from it in the meantime.

During renewal the agent keeps the issued public chain until the matching key
and certificate are on disk. If installation stops after the key changes,
bootstrap or the next certificate pass finishes with the same certificate
before contacting the CA.

Every name gets the same check. Let's Encrypt fails an order as a whole, so a
name whose delegation has not landed yet would otherwise fail its order. Each
`mail.<domain>` and `mta-sts.<domain>` name that needs an order, and the DAV
name, is checked first and dropped, with a warning naming it, when it does not
resolve to this host. The agent hostname itself is never dropped: if it does not
resolve, issuance fails outright. Excluded names are picked up automatically on
a later renewal once their DNS points here. The checks run through a bounded
worker pool under one 10-second deadline, so the pre-flight duration does not
grow linearly with the number of tenant names.

The pre-flight queries configured DNS servers directly, preferring
systemd-resolved's upstream server list when present. This bypasses
`/etc/hosts`, where `hostnamectl set-hostname` commonly maps the FQDN to
`127.0.1.1`, so that local-only mapping cannot conceal a conflicting DNS
record. Every A and AAAA answer must belong to a local interface;
loopback-only, mixed local and non-local, empty, and malformed answers are
rejected before an ACME order can consume authorization or rate-limit budget.

Issuance is gated on the ACME client's effective email (the fleet value,
else `ssl.acme.email`), not on the local `ssl.acme.email` value. A node whose
ACME address arrives over `SetFleetConfig` leaves that config field empty on
disk, and gating on it skipped the host certificate on every fleet-configured
node.

## Agent mTLS cert renewal

Separate from the tenant TLS lifecycle above, the agent self-renews its *own* mTLS cert against the panel's `RenewCert` RPC. This cert is the one presented when the agent dials the panel's `ControlService` for `Heartbeat`, `ReportEvents`, and `RenewCert` itself.

`internal/control.Renewer` runs in the background:

1. Every 6 hours, read the on-disk cert (`agent.cert.pem`) and check `NotAfter`.
2. If the cert is more than 30 days from expiry, sleep until the next tick.
3. Otherwise, generate a fresh ECDSA P-256 key, build a CSR with the node id as the CN, and call `RenewCert` over the existing mTLS connection.
4. Write the new cert + key atomically (`tmp` file → rename) and `tls.LoadX509KeyPair` the result.
5. Hot-swap `internal/server.CertStore` so subsequent inbound + outbound TLS handshakes use the new credentials. No restart, no operator action. The outbound control connection reads its client certificate from the store at every handshake, so its next reconnect presents the renewed leaf; an established connection keeps its leaf until it reconnects. Certificate selection still honors the peer's requested issuers and signature algorithms: if the renewed identity is incompatible, the agent sends no client certificate and a panel requiring mTLS rejects the handshake. The panel only accepts the leaf it last issued (plus a short overlap), so an agent must never keep dialing with a startup copy.

Renewal replaces only `agent-key.pem` and `agent-cert.pem`. The state key that protects the secrets in the state database, including the ACME account key, is a separate file (`state.key_path`) and is not affected.

If `loadKeyPair` fails after the write (e.g. a panel-side bug returns a cert that does not match the agent's key), the renewer rolls back to the previous on-disk pair so the next 6h tick re-attempts cleanly. Failures emit `cert_renewal_failed` events on the agent → panel control channel.

The panel rate-limits renewals to one per node per 24h (anchored on `agent_cert_issued_at`). A renewal attempt against a revoked node fails fast at the panel — the `RenewCert` handler re-checks `revoked_at` as defense-in-depth.

## MTA-STS policy host

When the panel sets a domain's MTA-STS mode to `testing` or `enforce` (RFC 8461), the agent serves the policy file at `https://mta-sts.<domain>/.well-known/mta-sts.txt`. The panel publishes the matching `mta-sts.<domain>` A record and the `_mta-sts.<domain>` TXT (with a policy `id` that changes whenever the policy changes).

How it fits together on the agent:

1. The mail provisioner records each locally-routed mail domain and its mode in `/etc/phpanel/mail/mta-sts` (one `domain<TAB>mode` line; disabled and remote-routed domains are omitted).
2. `EnsureHostCert` reads that manifest and adds each `mta-sts.<domain>` to that domain's own certificate, alongside `mail.<domain>`. The `:80` host vhost serves the HTTP-01 challenge for every name.
3. `EnsureMTASTSServing` writes the policy file under `/var/lib/phpanel/mta-sts/<domain>/.well-known/mta-sts.txt` and renders a dedicated `:443` server block per policy host (`/etc/nginx/sites-enabled/zz-phpanel-mta-sts.conf`) that serves only the policy path. Each block presents the domain's own certificate, or the host certificate while an older one still covers that name. A policy host neither covers is left out until its certificate is issued, and the conf is removed when no policy host can be served. A pending reload survives an interrupted update. The next pass retries it even when the configuration on disk already matches.

The policy advertises `mx: mail.<domain>` and `max_age: 604800` (7 days). Both steps run on the host-cert goroutine — the initial issuance plus the 6-hour renewal tick — so a mode change is picked up on the next tick or an agent restart. `mode: testing` lets senders report TLS failures (via TLS-RPT) without affecting delivery; `mode: enforce` makes senders refuse delivery when the MX TLS does not validate, so only raise a domain to `enforce` after confirming the policy host serves a valid cert.
