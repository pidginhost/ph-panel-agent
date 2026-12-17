# Architecture

## Overview

The PH Panel Server Agent is a single Go binary (`phpanel-agent`) that runs on each hosting server managed by PH Panel. It acts as the bridge between the central PH Panel Core and the services running on the host.

```text
                        ┌─────────────────────┐
                        │    PH Panel Core     │
                        │                      │
                        │  Defines desired     │
                        │  state for tenants   │
                        └──────────┬───────────┘
                                   │
                        gRPC + mTLS (port 9090)
                                   │
              ┌────────────────────┼────────────────────┐
              │                    │                     │
              ▼                    ▼                     ▼
     ┌────────────────┐  ┌────────────────┐   ┌────────────────┐
     │  Server Agent  │  │  Server Agent  │   │  Server Agent  │
     │  (Host 1)      │  │  (Host 2)      │   │  (Host N)      │
     └───────┬────────┘  └───────┬────────┘   └───────┬────────┘
             │                   │                     │
        ┌────┴────┐         ┌────┴────┐           ┌────┴────┐
        ▼         ▼         ▼         ▼           ▼         ▼
     Nginx    Knot DNS   Nginx    Knot DNS     Nginx    Knot DNS
     PHP-FPM  MariaDB    PHP-FPM  MariaDB      PHP-FPM  MariaDB
     Python   PostgreSQL Python   PostgreSQL   Python   PostgreSQL
     Node.js  Postfix    Node.js  Postfix      Node.js  Postfix
     Static   Dovecot    Static   Dovecot      Static   Dovecot
```

## Desired-state model

The core sends a complete **desired state** — the full set of tenants, domains, databases, email accounts, and runtime configuration that should exist on the server. The agent:

1. Receives the desired state via `SyncState` or `SyncStateStream` RPC.
2. Loads the current persisted state from its local bbolt store.
3. Computes a **diff** — which tenants are new, changed, or removed.
4. Runs **provisioners** in dependency order for each change.
5. Persists the new state locally.

For single-resource changes (e.g., adding one database), the `ApplyChange` RPC mutates the stored desired state, diffs, provisions, and persists — all in one operation.

### Per-tenant serialization

Every path that reads a tenant's desired state, provisions it and persists the result holds that tenant's lock for the whole sequence. The lock set belongs to the state store, so every component handed the agent's store shares it. There is no node-wide provisioning lock: different tenants can run concurrently. Provisioners still serialize mutations of shared service state, such as nginx configuration and Knot configuration transactions.

- `ApplyChange` locks the tenant it changes (the request's `tenant_id`, or the payload id for a tenant change sent without one).
- `SyncState` locks every tenant that is stored or in the pushed state, in sorted order, before it reads current state. A tenant created by `ApplyChange` after the sync took its snapshot is left out of the diff and keeps its stored entry.
- The drift reconciler takes one tenant's lock at a time and re-reads that tenant before it provisions it (see [Drift reconciliation](#drift-reconciliation)).
- `BackupTenant`, `RestoreTenant`, shared app database creation and cluster migration create and import hold the tenant's lock around their work.

A caller persists only the tenants it holds. The stored value is re-read, those tenants are replaced and the result is written in one bbolt transaction, so no caller writes back a stale copy of a tenant that changed meanwhile.

Database admissions stay unique across tenants that run in parallel. Admission checks a new name against every tenant's desired state and recorded admissions, probes the database server, and then repeats the check and records the admission in one transaction: of two tenants racing for a name, the first to record keeps it and the other is refused. A successful save releases the admissions a tenant dropped in the same transaction.

`SyncState` replaces node metadata as well, including protobuf fields sent by a newer panel that this agent does not yet recognize. Single-tenant changes preserve the stored node metadata.

A queued `ApplyChange` keeps waiting when the panel cancels the call, so a resync burst still applies, and stops waiting when the agent shuts down. `SyncState` and the other RPCs run on the caller's context and stop waiting when it ends. `SyncState` refuses a stored state it cannot read instead of treating it as a first sync.
Lock acquisition rechecks cancellation before handing ownership to the caller, including when a lock becomes available at the same time as cancellation. An already-canceled call is rejected even when the lock set is empty.

## Provisioner ordering

Provisioners execute in a fixed dependency order:

```text
system → cron → runtime → web → dns → ssl → db → mail
```

This ensures that:

- The Linux user exists before cron entries and runtime sandboxes are created. If the system stage fails for a tenant during provision or resume, cron, runtime, web, ssl, and mail are skipped for that tenant and reported as failed; dns and db still run. Identity failures in later stages also skip subsequent account stages, including when a web-only host resolves the account without a system stage.
- The runtime is running before nginx is configured to proxy to it.
- Web and DNS are configured before SSL certificates are requested (HTTP-01 needs the vhost; DNS-01 needs the zone).
- Everything is in place before database and email accounts are created.

## State persistence

The agent stores its state in an embedded [bbolt](https://github.com/etcd-io/bbolt) database at the path configured in `state.path` (default: `/var/lib/phpanel/agent.state`).

**What is stored:**

- Agent identity (agent ID, signed certificate)
- Desired state for all tenants (cached from core), as one value that writers update per tenant in a single transaction
- ACME account keys (encrypted with AES-256-GCM)
- Certificate bundle metadata (serial, issuance date, renewal window)
- Runtime event queue (process lifecycle events)

**Encryption:** Sensitive values are encrypted with AES-256-GCM under a data key that is stored wrapped by a key derived from the state key file (`state.key_path`, default `/etc/phpanel/state.key`). The state key is created once and never rotates, so certificate renewal does not affect it. The state file and its snapshots need the matching state key, or the original identity key and machine ID for a retained legacy wrapping; see [Backups and restore](backups-restore.md#state-key).

## Static sites

A static site goes live outside the provisioner order above. `SiteService`
receives the archive into an agent-owned staging directory, the file worker
unpacks it into a release in the tenant's home as the tenant, and the web
provisioner checks the release's rules with `nginx -t`, has the worker switch the
`current` link, and reloads nginx only if the rules changed. Deploys of one site
run one after the other, and sites that change rules at the same time share a
reload.

Whether a domain is served as a static site is desired state, like everything
else about a domain. Which release is live is not: the links in the tenant's home
record it. The agent reads the live release from there after a start, and again
after a warning, after a switch whose outcome is unknown, or when the panel names
another release than the one the agent last got from it. Every web pass writes the
rules of the release it knows, so drift in the rules file is repaired like drift
in a vhost.

See [SiteService](grpc-services.md#siteservice),
[Static sites](provisioners.md#static-sites) and
[Static site releases](security.md#static-site-releases).

## DAV storage

Agent-local CalDAV and CardDAV data is stored under each tenant home in
`.dav/`. The backend is a `go-webdav` CalDAV/CardDAV backend over the file
store, with calendar collections under `.dav/calendars/` and address books
under `.dav/addressbooks/`. It seeds default collections on first access so DAV
clients see a non-empty home set.

The DAV listener runs on the dedicated tenant-facing HTTPS port and gates
`/dav/calendar/<mailbox>/...`, `/dav/contacts/<mailbox>/...`, and the
CalDAV/CardDAV well-known redirects with HTTP Basic. The Basic username is the
mailbox address. The listener resolves that address through the active
desired-state email list, loads the owning tenant identity from local state,
and verifies the password through Dovecot before stamping request context for
the file backend.

DAV writes honor `If-Match` and `If-None-Match` before replacing resources, and
REPORT queries apply CalDAV `VEVENT` time ranges plus CardDAV `FN`/`EMAIL`
text matches. When the control channel is enabled, DAV writes emit
`webmail.*` index events through the existing ReportEvents outbox. If bounded
outbox eviction occurs, the emitter also enqueues
`webmail.dav.resync_required` so the panel can rebuild from
`AgentDAVService.Snapshot`.

Sent-recipient learning rides on the same channel. After a successful SMTP
submission the agent's recipient store (`internal/dav/recipient/`) advances the
per-mailbox recipient sequence under an exclusive flock on `<history>.lock`,
appends the merged To+Cc envelope (Bcc is never recorded) to
`.dav/recipient-history.ndjson`, and emits one `webmail.recipient.changed`
event per unique address so the panel index consumer can refresh composer
auto-complete without scraping the DAV bodies.

Draft attachment bytes ride on a dedicated content-addressed blob handler.
The DAV listener mounts `/api/drafts/blob/{sha256}` under the same Basic
auth chain; PUT streams the request body to a per-tenant temp file under
`/home/<tenant>/.draft-blobs/`, computes the SHA-256 mid-write, verifies
it against the URL segment, fsyncs, and atomically renames into place
with mode 0600 owned by the tenant. Existing blobs still validate the
incoming PUT body before returning the idempotent 200, and corrupt
on-disk blobs are replaced only by a body that hashes to the URL
segment. Mismatches return 400 with no partial file on disk. HEAD and
GET serve the blob bytes. A background
janitor sweeps each tenant's `.draft-blobs/` every 24h and removes
blobs older than 24h that no current draft references. A tenant whose
draft ref index cannot be read keeps all of its blobs. The per-blob
mtime is not bumped on idempotent re-uploads so an abandoned blob cannot
be kept alive by a misbehaving client.

Draft saves are served by the DAV listener at `/api/drafts/{uuid}` through the
same Basic-auth chain as CalDAV/CardDAV and draft blobs. `PUT` accepts
`message/rfc822` bodies, returns `201` for a new draft and `200` for an
`If-Match` guarded update, `GET` returns the stored MIME body, and `DELETE`
returns `204`. When the draft backend cannot be configured, the prefix remains
mounted and returns `503` so the panel can reserve `404` for unknown drafts.

The handler commits changes through the IMAP `Drafts` wrapper. The wrapper
requires the caller's `draft_id` and attachment hash list to match the
`X-PHPanel-Draft-ID` and `X-PHPanel-Attachment-SHA256` headers in the RFC 5322
body before APPEND; existing drafts also require an `If-Match` revision. A save
whose attachment blob is not on disk is rejected, and the blobs it references
are held from the janitor until the ref index records them. The wrapper
serializes updates to `.dav/.meta/draft-blob-refs.json`, which is the reference
source the blob janitor reads, and emits `webmail.draft.changed` or
`webmail.draft.deleted` only after the ref index is durably updated.
An absent index means no saved drafts; an existing empty or unreadable index
stops the tenant's sweep and leaves every attachment intact.
`AgentDAVService.Snapshot` can stream the same ref index as
`SNAPSHOT_KIND_DRAFT` so the panel can rebuild its draft summary mirror without
fetching IMAP body bytes. Draft HTTP requests expose
`webmail_agent_draft_request_seconds{op}` and
`webmail_agent_draft_errors_total{reason}` on the agent metrics endpoint.

## Drift reconciliation

A background task runs on start and then at a configurable interval (default: 30 minutes) to detect and correct drift:

1. Re-asserts host-level invariants that no tenant owns: every distro php-fpm unit stays stopped and masked, so a package installed by hand cannot keep a shared pool running. A failure is reported as `reconcile_failed` with `phase=host` and blocks tenant changes for that pass; the next pass retries the host checks.
2. Loads the stored desired state to list the tenants to visit.
3. For each tenant, takes the tenant's lock and re-reads the stored state. A tenant deleted since the pass started is skipped; a changed tenant is applied as it is stored now. The database ownership check still compares the tenant with every other stored tenant.
4. Re-runs all provisioners for an active tenant (idempotent, a no-op if nothing changed) or re-suspends a suspended one, then releases the lock before moving on.
5. Logs corrections at INFO level and reports them as a `drift_fixed` event. A failure is reported as `reconcile_failed`.

A pass holds one tenant's lock at a time, so a slow step for one tenant never blocks changes to another. A failed or missing provisioner emits `reconcile_failed` for its tenant; the pass continues to other tenants and reports any completed corrections, including those from partially successful tenants. On shutdown a pass stops without reporting a failure and still reports corrections already completed.

## Control channel (agent → panel)

In addition to the panel-initiated gRPC traffic described above, the
agent maintains a single persistent outbound mTLS connection to the
panel's `ControlService`. On this channel the agent reports runtime
truth — starting with a periodic heartbeat that gives the panel a
fleet-wide liveness view and will later extend to runtime event
reporting (certificate expiry, service health, reconciler drift).

The channel is disabled by default and opt-in per deployment. See
[Control Channel](control-channel.md) for the full design.

## Offline resilience

If the agent loses connectivity to core:

- Tenants continue running — all service configuration is local.
- Desired state is cached in bbolt — the agent can reconcile drift without core.
- When connectivity returns, core re-syncs state and the agent picks up any changes.

## Internal components

| Component | Package | Role |
|-----------|---------|------|
| Orchestrator | `internal/orchestrator/` | Computes state diffs, coordinates provisioners |
| Provisioner registry | `internal/provisioner/` | Registers and looks up provisioners by name |
| Platform | `internal/platform/` | OS detection (Debian/RHEL), command execution abstraction |
| Static sites | `internal/sites/` | Uploads, releases and activation of static sites, `pidgin.toml` parsing |
| State store | `internal/state/` | bbolt persistence, AES-256-GCM encryption, event queue |
| DAV store/backend | `internal/dav/` | Tenant-local CalDAV/CardDAV file layout and go-webdav backend |
| Identity | `internal/identity/` | Keypair generation, CSR, bootstrap registration |
| gRPC server | `internal/server/` | mTLS, interceptors, all service handlers |
| Metrics | `internal/metrics/` | Prometheus collector at `:9100/metrics` |
| Reconciler | `internal/reconciler/` | Periodic drift reconciliation |
| ACME | `internal/acme/` | Let's Encrypt client, renewal, challenge solvers |
