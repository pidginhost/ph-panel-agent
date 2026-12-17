# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Dedicated static hosting nodes can use `profile: static` to install only the services they need and refuse incompatible accounts.
- `SiteService.GetAccountState` reports account presence, the applied disk limit, and the domains and suspension state loaded by nginx.
- Each GitHub release now includes its release notes, packages, binaries and signed checksums, and release candidates are marked as prereleases.
- A domain can be served as a static site: archives are published as versions, with an optional `pidgin.toml` for redirects, headers and client-side routing, and an earlier version can be made live again.
- A cPanel migration now sends the account's .htaccess files to the panel, so the migration review can list the rules each site used.
- Any site can now have folder-wide redirects, custom headers, blocked paths, browser caching for static files, subfolder PHP apps and a preferred www or bare name.

### Changed

- Retrying an incomplete account deletion resumes teardown. The reconciler leaves the account alone until deletion succeeds.
- Every node with nginx reloads it once after the upgrade, also without static sites: the first time an account is applied, the agent installs a shared nginx file for static sites. Websites stay up during the reload.
- A failed cleanup of staged uploads is now logged as `staging sweep failed` with its directory, instead of `migration staging sweep failed`.
- Host certificate and MTA-STS changes check the nginx config with `nginx -t` before they reload nginx.

### Fixed

- Blocked requests show the site's error page even when all other requests redirect.
- Redirects and blocked requests keep the custom headers for the requested address.
- Certificate checks stay clear of site redirects and custom headers.
- Automatic browser caching excludes application responses, redirects and restricted files.
- Missing images reach the correct PHP app in a subfolder after the referring site is checked.
- Excessively long header names are rejected before they can interrupt a site update.
- Migration previews omit oversized site settings even in account configuration folders.
- Migration previews stay within their size limit even when many files are omitted.
- An invalid alias no longer leaves an account partially suspended on the web server.
- A compromised hosting node can no longer crash the DNS servers of other nodes by sending them an oversized zone.
- Tenants can no longer read other tenants' scheduled task commands, including any passwords or tokens they contain.
- Mail forwarding files can no longer run commands or write files, which let tenants escape their resource limits and suspension.
- One tenant's spam subject prefix can no longer stop spam filtering and outgoing mail signing for the whole node.
- Other tenants can no longer read the password hashes of a tenant's protected directories.
- A spam allow or block entry containing a dollar sign is now refused instead of matching a different address or a whole domain.
- Database passwords are no longer visible to other local users while the agent creates or updates database logins.
- Tenants can no longer reach another tenant's MariaDB database through a similarly named database of their own.
- Changing the login that owns a MariaDB database now completes instead of failing on every attempt.
- MariaDB tenant logins can no longer see the statements other tenants are running.
- PostgreSQL tenant databases now accept connections only from their own logins, not from every role on the server.

## [1.5.0] - 2026-12-09

First public release, under the PH Panel name. Paired with PH Panel 1.5.0.

### Added

- The agent source code is published on GitHub under the AGPL-3.0 license.

### Changed

- The agent package, bootstrap validation report and documentation now use the PH Panel name.

## [1.4.0] - 2026-11-26

No change to how the agent behaves. Released to pair with PHPanel 1.4.0.

## [1.3.1] - 2026-11-24

Packages stay downloadable when a build upload is interrupted. Paired with PHPanel 1.3.1.

### Fixed

- Packages listed in the latest build's checksums remain downloadable after an interrupted upload.

## [1.3.0] - 2026-11-21

Mailboxes can be partly suspended, and nameservers recover on their own from lost firewall rules and interrupted writes. Paired with PHPanel 1.3.0.

### Added

- A mailbox's login, incoming mail and outgoing mail can each be suspended on its own.

### Fixed

- A zone with a CAA record now syncs: the record is published, and edits to the zone's other records no longer fail.
- Zone transfer keys stay out of the process list and command history when a nameserver applies its configuration.
- Interrupted mail certificate and MTA-STS updates now finish on retry.
- A power cut while the agent updates host configuration no longer leaves an empty file that blocks later firewall changes.
- A nameserver whose live firewall rules were flushed or overwritten now restores them on its own instead of staying degraded.

## [1.2.0] - 2026-11-16

Every nameserver node now serves every zone, copied over pinned, encrypted transfers that the panel configures. Paired with PHPanel 1.2.0.

### Added

- DNS servers now keep a persistent transfer identity that survives restarts.
- DNS cluster diagnostics remain available for large zone inventories.
- Resetting a lost state key keeps DNS cluster enrollment and pauses certificates validated through the node's own DNS until the panel resends its cluster snapshot.
- Operators can inspect DNS readiness in the panel.
- DNS cluster nodes now replicate zones over TLS between pinned peers and report zones they cannot take over as conflicts.
- DNS transfer readiness reports broad firewall access and trusted-host exceptions.
- Operators can point certificate issuance at a custom ACME directory, for example a test CA.

### Changed

- Certificates for panel-hosted domains are requested only after every nameserver serves the validation record.
- The agent refuses to start while agent.yaml has a dns_cluster block; configure DNS clustering in the panel instead.
- Manual promotion of a managed zone is refused.
- Agents in the DNS cluster refuse updates and rollbacks to versions older than 1.2.0.

### Removed

- The old per-zone DNS cluster setup calls are gone; the panel now sends each node its whole cluster configuration.

### Fixed

- Restarting the agent no longer restarts the DNS server when its configuration is unchanged.
- DNS changes no longer stall after many interrupted updates.
- A new certificate order for a name validated minutes earlier no longer waits for resolvers to forget the previous validation record.
- Stopping the agent during a DNS validation now removes the validation records, and records a killed agent left are removed at its next start.
- DNS changes for an account no longer wait while one of its certificates waits for DNS validation.

## [1.1.0] - 2026-11-14

DNS zones name the panel's published nameserver as SOA primary and stay served for 14 days, and an agent can run as a DNS-only node. Paired with PHPanel 1.1.0.

### Added

- Agents installed for a DNS-only node run only the DNS service and refuse hosting accounts.

### Changed

- Zones now name the panel's published nameserver as SOA primary and stay served for 14 days if their primary is unreachable.

## [1.0.0] - 2026-11-12

First stable release of the server agent, published as signed Debian packages on the stable channel.

## [1.0.0-rc.3] - 2026-11-12

Third release candidate. DNS also answers on the host's IPv6 addresses, and first boot retries package installs when a mirror drops connections.

## [1.0.0-rc.2] - 2026-11-12

Second release candidate. An agent stopped while it is still starting no longer rolls back to its previous version.

## [1.0.0-rc.1] - 2026-11-11

First release candidate of the server agent, published as signed Debian packages that nodes update from.
