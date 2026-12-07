# Agent updates

The agent self-updates from a centralized package mirror, gated
by a panel-pushed version pin. Operators promote a version in
the panel SPA; every agent's update reconciler converges to the
pin within an hour via `apt-get install` (Debian/Ubuntu) or
`dnf install` (AlmaLinux).

## Pipeline → mirror → agent

```
   Build pipeline ──► mirrors.pidginhost.com/phpanel/{apt,rpm}/<channel>/
                       │
                       ├── package files (.deb / .rpm)
                       └── versions.json
                              │
   Panel polls versions.json ─┘
   Admin promotes a version
   Panel pushes pin via SetFleetConfig
   Agent reconciles → apt-get install / dnf install
```

The mirror's GPG signing is the security boundary; apt and dnf
verify packages against the agent-side keyring at
`/etc/phpanel/keyring.gpg`. The panel never touches binaries —
it only writes `agent.update.target_version` to its
`system_settings` table.

## Source list / yum repo

Host bootstrap writes:

**Debian / Ubuntu** (`/etc/apt/sources.list.d/phpanel.list`):

```
deb [signed-by=/etc/phpanel/keyring.gpg] https://mirrors.pidginhost.com/phpanel/apt/<distro-suite> stable main
```

Where `<distro-suite>` is one of `debian-13`, `ubuntu-24.04`,
`ubuntu-26.04`.

**AlmaLinux 10** (`/etc/yum.repos.d/phpanel.repo`):

```ini
[phpanel]
name=PHPanel stable
baseurl=https://mirrors.pidginhost.com/phpanel/rpm/almalinux-10/stable
enabled=1
gpgcheck=1
gpgkey=file:///etc/phpanel/keyring.gpg
```

A rejected source can break host-wide package operations. Bootstrap probes
temporary configuration before publishing the source and key, with a
30-second deadline. It requires both:

- the agent binary ships a real OpenPGP public key. The bundled
  `package-keyring/phpanel.gpg` is the PH Panel release key, fingerprint
  `78E8 FD62 D85C 3A8D E0D5  BFF2 A371 3ECE 9EDB 31F5`, in the binary form
  [APT](https://manpages.debian.org/trixie/apt/apt-secure.8.en.html)
  requires. An armored key is decoded with GnuPG before it is written;
- the mirror serves the source. Bootstrap runs `apt-get update` on the
  phpanel list alone and drops it when apt reports no Release file or an
  unsigned suite. On AlmaLinux it refreshes only the PH Panel metadata, with
  [unavailable-repository skipping disabled](https://dnf.readthedocs.io/en/latest/conf_ref.html#skip-if-unavailable),
  and drops the repo only on a confirmed missing metadata URL (404 or 410).
  Locks, network errors, cancellation, timeouts and unknown failures preserve
  existing source and key files on both platforms; a new source stays absent.

A missing bundled key or confirmed repository rejection also cleans up a
source an earlier agent wrote. If source removal fails, the key is retained
and the error is reported. Publishing uses atomic file replacements; a failed
write is reported and retried on the next bootstrap.

## Channels

Every release tag publishes the apt repository again from authenticated releases
in the GitLab package registry, so the mirror keeps every version an
operator might pin or roll back to. A prerelease tag (`v1.1.0-rc.1`, package
version `1.1.0~rc.1`) is published to `beta` only; a release tag to `stable`
and `beta`. Every suite carries the same packages. To withdraw a release,
delete its version from the package registry and run the publish job of the
newest tag again. The RPM repository is not published yet.

The protected tag job signs its checksum manifest before uploading it. The
repository publisher verifies that signature and each package checksum, name,
version and architecture before signing apt metadata. Registry write access
alone cannot authorize a release. An upload without its final signature is
excluded; a missing signature for the current tag stops publication.

Packages and content-addressed indexes reach the mirror before new signed
metadata. The panel catalog is published last. Older package bytes and indexes
remain available for clients using an earlier snapshot, including after a tag is
rebuilt. Withdrawing a release removes it from the catalog and current indexes;
it does not erase files referenced by older snapshots.

The agent's source list references `stable`. To test a prerelease on a
validation node, add a separate list for `beta` with the same `signed-by`
keyring. The panel-pushed channel field is a label only; it doesn't rewrite
the agent's apt source.

## Reconciler behaviour

`internal/update.Reconciler` runs every hour:

1. Read `fleetcfg.Settings.AgentTargetVersion` (the panel-pushed
   pin).
2. If empty → no-op (operator hasn't promoted anything yet).
3. If equal to the build-time running version → no-op (already
   converged). A release build reports its package version (`1.0.0~rc.1`
   for tag `v1.0.0-rc.1`), the same string the pin names. CI uses the pipeline's
   tag even when several tags point to the same commit.
4. If the managed source is missing, empty, disabled or lacks its binary
   signing key, emit
   `agent_update_failed` with "no PHPanel package source configured on
   this node" and skip apt/dnf.
5. Otherwise → call `Platform.InstallPackageVersion(pkg, pin)`.
   apt/dnf does the actual fetch + signature verification; the
   .deb/.rpm post-install hook restarts the systemd unit, so
   the new binary takes over without a separate restart step.

Failure (apt cache doesn't know the version yet, dpkg locked,
GPG mismatch) emits `agent_update_failed` on the event outbox
and the agent retries on the next tick.

## Versions.json format

The mirror exposes one file per (repo, channel) pair:

```json
{
  "channel": "stable",
  "package": "phpanel-agent",
  "versions": [
    {
      "version": "0.8.2",
      "released_at": "2026-04-30T10:00:00Z",
      "sha256": "abc...",
      "changelog_url": "https://example.com/changelog/0.8.2",
      "severity": "regular"
    }
  ]
}
```

`severity = "security"` highlights the entry in the SPA so
operators don't miss a release that fixes a CVE.

## Rollback

Same flow in reverse: operator promotes an older version. apt/dnf
treats the install as a downgrade (`--allow-downgrades` /
`--allowerasing` are passed by default). The systemd-managed
rollback unit kicks in only on a dpkg/dnf process failure, not
on a healthy downgrade.

Package hooks preserve the previous runtime binary at
`/var/lib/phpanel/bin/phpanel-agent.prev` before installing a
different packaged binary. The rollback unit restores that file if
the freshly installed service fails to start. A stop requested while
the agent is still starting is a clean exit, so a quick restart after
an install does not trigger it. Startup failures without a stop request
still exit with an error and can trigger rollback.

On a node enrolled in the DNS cluster, a pin below 1.2.0 is refused until
the panel has withdrawn the node and it reports `STANDALONE` (see
[DNS Clustering](dns-clustering.md#downgrades)). The rollback unit runs
`phpanel-agent-tool check-rollback` first and does not restore a previous
binary older than 1.2.0 on an enrolled node; the unit then fails and the
previous binary stays at `phpanel-agent.prev`. `check-rollback --binary <path>
[--config <path>]` exits 0 when the previous binary may be restored. It reads
the enrollment from `state.path`; if you set `PHPANEL_STATE__PATH`, set it in
both `phpanel-agent.service` and `phpanel-agent-rollback.service`, or the check
reads the wrong database.

Release validation uses:

```bash
scripts/smoke-test-update-rollback.sh --target-version <candidate-package-version>
```

The smoke records the installed version, verifies the rollback unit is
enabled, installs the candidate package, checks that
`phpanel-agent.service` is active and the installed runtime binary matches
the packaged copy, then installs the original version again and repeats both
checks. Job inspection errors or jobs still queued after the wait limit
fail the smoke. A package that reports the new version while the rollback
unit put the previous binary back also fails the smoke.

## Self-update for the panel

The panel does not orchestrate its own update. Operators run
`apt-get upgrade phpanel-panel` (or the config-management
equivalent) on the panel host directly. Asymmetry is by
design: the operator already has shell on the panel; only the
agents need remote orchestration.
