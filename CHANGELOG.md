# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.12.0] - 2027-01-02

Paired with PH Panel 1.12.0. Upgrade this agent before the panel.

### Added

- A static hosting node can also serve DNS: `provisioners.dns: "knot"` in `agent.yaml`. It serves only the domains that have a zone in the panel, and sites without one do not depend on Knot. Knot gets a rate limit of 200 UDP answers a second for each client address, 1 GB of memory and one CPU, and restarts once when these are first set. Before turning it on, set the CSM TCP ports explicitly, without 853; the configuration guide has the steps.

### Changed

- A static node now refuses to start with a `provisioners.dns` value other than `knot` or empty, or with that key written with capitals. Check `agent.yaml` before upgrading.
- The DNS cluster primary role accepts the agent's own `mod-rrl/static` global module on `template[default]`.
- A static node whose `agent.yaml` or environment already has `provisioners.dns: knot`, ignored until now, starts serving DNS after this upgrade. Remove it first if you do not want that.

## [1.11.0] - 2026-12-27

Paired with PH Panel 1.11.0. Upgrade this agent before the panel, and do not downgrade it once an account has the setting for earlier versions.

### Added

- Static sites can keep up to 5 earlier versions in the customer's space, storing only files that changed: the per-account setting `Tenant.static_revisions`, the `static_revisions_v1` capability, the `GetRevisions` and `ApplyRevisions` calls and `accept_incomplete` on `Activate`. Sites with a version on the separate release volume move into the home as they are used. When the quota is full, earlier versions are removed to make room, the oldest first. Accounts without the setting work as before. Do not downgrade the agent once an account has the setting.

### Fixed

- On a release volume, undoing a switch puts the live version back before the previous one. An agent stopped in between no longer leaves the refused version live with the good one unprotected.

### Deprecated

- `tenants.static_release_root` and `tenants.static_release_quotas` are still accepted. Remove them only after every account on the node answered `settled` to `ApplyRevisions` and the mounted volume holds no files; the provisioners guide has the steps.

## [1.10.0] - 2026-12-26

Paired with PH Panel 1.10.0.

### Changed

- Sites with the web application firewall in blocking mode can now accept larger uploads within the site's own limit.

## [1.9.0] - 2026-12-25

Paired with PH Panel 1.9.0. If Redis uses a shared server password, change it after the upgrade and end open sessions. A dedicated Redis admin login needs more permissions than before. The Redis guide covers both.

### Added

- Opt in to automatic per-account release directories and user quotas on existing dedicated Static ext4 volumes.

### Changed

- Size temporary space for one incoming Static site when checking managed release capacity for large accounts. Keep the existing rollback and node reserve.
- Allow short asset bursts on dedicated Static nodes, return HTTP 429 on throttling and document optional Cloudflare real IP handling.
- Isolate sites with failed ACME validation during SAN renewal and renew the remaining sites immediately.
- Respect HTTP 429 Retry-After across restarts and stop individual fallback on ACME rate limits.
- Split large ACME orders at 100 names, keeping aliases with their site.
- The panel can read routing settings for up to 1,000 static sites at once without starting a file worker for each site.

### Fixed

- Contacts saved by any phone or address book app now appear in the panel's contact search after a rebuild.
- Opening a file through a linked folder no longer fails at random on a busy server.
- Calendar and contact sync now rejects incomplete uploads and uploads longer than declared.
- Calendar and contact sign-in limits stay in effect when many mailboxes are busy.
- Certificate renewals stop when account removal starts.
- Removing a subdomain now clears its unused certificate.
- A delayed certificate renewal no longer replaces a newer certificate or restores one that was removed.
- Restarting an app leaves scheduled jobs running even when they use the same command.
- App output no longer goes to other files linked to the account's log.
- Upload limits now respect the exact disk quota.
- One scheduled job with an invalid time or an overlong command no longer stops the account's other scheduled jobs.
- PHP sites now accept larger uploads within the account's PHP settings, disk quota and server limits.
- Blocking a PHP script now also blocks addresses that add a path after its name.
- Password protection now works for domains with very long names.
- Node and Python app output now goes to a log in the account's own logs folder instead of the server's system log.
- Node and Python apps no longer run twice after the agent restarts, and starting an app never stops another service on the server.
- A domain moved to another account on the same server keeps its new certificate.
- Website changes on a server no longer wait while another account's certificate renewal waits for the certificate authority.
- Every PHP domain of an account runs its own scripts, also when it shares a PHP version with another domain of the account.
- Hosted apps can no longer read Redis server settings.
- If Redis uses a shared server password, change it as described in the Redis guide.
- Account removal can finish during a Redis outage, and a reused username starts with a fresh login and cache.
- Clearing one account's Redis cache no longer delays other app installs or account removals.
- After a state key reset, the next Redis app install replaces the account's Redis password and the reset report explains how to update other apps.
- Visitors can no longer finish a failed WordPress install and take over the site.
- WordPress installs in the same folder wait for each other and preserve existing setup pages.
- File Manager lists files whose names start with a dot unless you hide them.
- Listing a folder too large to show at once now returns an error instead of using up the node's memory.
- File Manager extracts archives made by git, archives of a whole folder and archives with read-only folders.
- File Manager reports damaged compressed archives and accepts stray padding after a complete archive.
- File Manager refuses a zip archive with an extreme number of files instead of using up the node's memory.
- Archiving a folder no longer fails because a log file in it grows meanwhile.
- Static sites with links between their own files can go live on nodes that keep releases on a separate volume.
- Logs, git repositories and failed commands with text in an older encoding now open instead of returning an error.
- A cancelled cPanel migration stops working on the node right away, so its files can be removed.
- New app installs now use Redis on nodes that set only a dedicated Redis admin password.
- Long backups and restores now stay connected to the panel.
- One queued email with thousands of recipients no longer stops a node's usage, alerts and mail queue from reaching the panel.
- A webmail draft with control characters in its subject or recipients no longer delays the node's other events.
- PostgreSQL passwords that end in a dollar sign are now accepted.
- A MariaDB login created without a usable password can no longer be used by other accounts on the server.
- Removing a database now succeeds when connections are open, its owner has other databases, or its owner blocked access to it.
- One database that cannot be removed no longer stops the account's other databases and users from being updated.
- Deleting a database that another database user has access to now removes it from the server.
- A database, database user, domain, subdomain or cron job whose deletion fails is now removed later instead of staying on the server.
- Repeating a change that failed now applies it again instead of reporting success.
- Retrying a failed removal now protects sites, databases and logins that are back in use.
- Removing a site from one account, or deleting that account, no longer takes the site offline when it now belongs to another account.
- Sites listed under two accounts stay available after an interrupted sync and go offline when both accounts give them up.
- Sites and scheduled jobs on suspended accounts stay offline throughout setup and retries.
- Queued events that fit the panel's receive limit now reach it after an upgrade.
- PostgreSQL exports keep literal quotes inside transactions, and queries after imports keep tabs inside a single value.
- Calendar searches include properties at the start of the requested period and respect searches with only an end date.
- Calendar and contact sync can report a busy account while listing large directories or checking a saved version before a change.
- A sign-in refused after a mailbox change no longer counts as a successful webmail login.
- Calendar searches include tasks, extra event dates and recurring events that started earlier and still overlap the requested dates.
- Contact sync accepts long quoted labels with escaped line breaks.
- Conditional updates and deletions now protect contacts, events and entire address books when clients send several versions.
- The database manager keeps leading empty lines in PostgreSQL text output and accepts MariaDB client commands with Windows line endings.
- Webmail remembers successful calendar and contact sign-ins even when a user first signed in from another device.
- Calendar and contact sync now includes items saved without a file extension and events that start at the requested time.
- Database queries preserve line endings in PostgreSQL text and report incomplete results as errors.
- The Knot lab runs tests with the selected Go version even when you keep an older container running.
- Saving calendar events and contacts no longer waits for another account that blocks its own storage.
- Calendar and contact sign-in now also blocks an address that keeps failing on many different mailboxes.
- Calendar and contact sign-in limits now also count interrupted and simultaneous attempts.
- Calendar and contact requests with extreme content now get an error and no longer disturb other accounts.
- One calendar event or contact that is too large no longer hides the rest of the collection.
- Asking for more calendar or contact data than the server can load at once now returns a clear error.
- Calendar searches by date now include repeating events with unusual rules, open-ended searches and birthdays saved without a year.
- MariaDB table filters now match values that contain a backslash exactly as typed.
- PostgreSQL query results now tell NULL from empty text and keep quotes, tabs and line breaks in values.
- MariaDB and PostgreSQL query results no longer leave out rows whose only value is empty.
- Statements run in the database manager are no longer visible to other users on the server, and long ones now work.
- Deleting a calendar event or contact is now refused when it changed after your app last read it.

## [1.8.0] - 2026-12-21

Paired with PH Panel 1.8.0. Back up any older releases you need before upgrading. Each static site now keeps one previous release for rollback.

### Added

- Report disk space and inode use for static sites, uploads and managed releases. Count shared filesystems once and flag unavailable storage.
- Serve a white-label traffic pause page in English or Romanian. Visitors see the domain without billing details or account limits.
- Track exact monthly origin traffic across nginx log rotation and restarts. Include per-site bytes and late previous-month totals.
- Dedicated static nodes can use an independent volume for rollback and incoming releases. The editable site stays in the account's home with its original hard quota.
- Verify incremental static deployments against the live release, clone unchanged files where supported and accept explicitly authorized uploads up to 1,100 MiB.

### Changed

- The next cleanup can remove older release history. Direct edits and restores remain available on the live site.

## [1.7.0] - 2026-12-18

Paired with PH Panel 1.7.0. Static hosting now includes localized error pages and a private, branded page while a site is unavailable. Certificate checks continue during an account hold.

### Added

- Static sites inherit the hosting brand before publishing and on errors. Built-in pages follow the browser’s language preference for Romanian or English. Publish 403.html, 404.html, 500.html or 503.html to replace individual defaults.
- Forwarded mail can now pass SPF checks at other providers, and bounces still reach the original sender.
- A cPanel migration now sends the account's .htaccess files to the panel, so the migration review can list the rules each site used.
- Any site can now have folder-wide redirects, custom headers, blocked paths, browser caching for static files, subfolder PHP apps and a preferred www or bare name.
- Accounts with a dedicated IP have their sites served on it, with the main domain answering requests for the bare address.
- Accounts with a dedicated IP send their mail from it when the address has a reverse DNS name.
- Every PHP version now has the imagick, redis, igbinary, soap, gmp and sqlite3 extensions, and each node reports which ones are enabled.
- PHP domains can turn on a page cache that serves visitors who are not logged in without running PHP, and cached pages can be cleared.

### Changed

- Dedicated static nodes no longer create a PHP folder. File Manager hides an older public_html directory only while it is empty.
- Unavailable sites show a lightweight English or Romanian page with the domain and optional provider branding. Visitors see no account details. Static sites still answer certificate challenges while suspended.

- Custom runtime definitions must serve the socket the agent hands them; a definition that binds the socket path itself is refused. See the runtimes guide.
- Mail clients and servers connecting to a hosted domain now see a certificate for that domain only, and nodes with many mail domains keep renewing their certificates.
- Upgraded nodes now install new built-in PHP packages, and runtime definitions an operator edited or replaced stay as they are.

### Fixed

- Static accounts now receive updated disk limits while suspended.
- Static sites keep their preferred hostname when the agent upgrades before the panel.
- Agent settings given through environment variables are no longer readable by tenant processes while the agent works in tenant files.
- Tenants can no longer copy root-only files or other tenants' files into their own backups by swapping folders for links mid-backup.
- Tenants can no longer send their site's requests to another tenant's PHP, Python or Node.js application.
- Requests now wait while a crashed site application restarts, and recovery is reported only once it answers.
- Node.js applications now start with the built-in runtime definition instead of failing at launch.
- PHP, Python and Node.js sites can now write large files and keep many files open at once.
- Tenant sites can no longer read other tenants' account names, website settings, mail routing or other host configuration.
- PHP sites on RHEL servers now start with the PHP version selected for them, with its extensions.
- Tenant tools the agent runs, such as wp-cli and database clients, can no longer list other users' processes.
- DNS cluster changes on a busy node are no longer reported as failed while the node is still applying them.
- A tenant can no longer receive, redirect, send or sign mail on the node for a domain whose ownership the panel has not verified.
- Mail policy hosts now serve a renewed certificate right away.

## [1.6.0] - 2026-12-17

Paired with PH Panel 1.6.0. Use the static profile on a new node to host multiple static sites. Existing hosting nodes keep their current profile.

### Added

- Dedicated static hosting nodes can use `profile: static` to install only the services they need and refuse incompatible accounts.
- `SiteService.GetAccountState` reports account presence, the applied disk limit, and the domains and suspension state loaded by nginx.
- Each GitHub release now includes its release notes, packages, binaries and signed checksums, and release candidates are marked as prereleases.
- Static sites support versioned uploads and rollback. An optional `pidgin.toml` configures redirects, headers and client-side routing.

### Changed

- Retrying an incomplete account deletion resumes teardown. The reconciler leaves the account alone until deletion succeeds.
- On the first account update after the upgrade, the agent installs a shared configuration file and reloads nginx once, even on nodes without static sites. Websites stay up during the reload.
- A failed cleanup of staged uploads is now logged as `staging sweep failed` with its directory, instead of `migration staging sweep failed`.
- Host certificate and MTA-STS changes check the nginx config with `nginx -t` before they reload nginx.

### Fixed

- Development packages now build for commits made outside UTC and sort by commit time.
- TXT records entered without quotes, such as SPF or DMARC, are now served as typed instead of split into words or cut at a semicolon.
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
