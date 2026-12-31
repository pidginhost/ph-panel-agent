# Deployment

## Installation

### From .deb package (Debian/Ubuntu)

Download the latest `.deb` from the GitLab package registry or release page:

```bash
dpkg -i phpanel-agent_<version>_amd64.deb
```

The package installs:

| Path | Contents |
|------|----------|
| `/usr/share/phpanel-agent/phpanel-agent` | Agent binary |
| `/usr/share/phpanel-agent/phpanel-agent-tool` | Operator maintenance tool |
| `/usr/share/phpanel-agent/phpanel-cgexec` | Privilege-dropping cgroup executor |
| `/usr/share/phpanel-agent/agent.example.yaml` | Example configuration |
| `/usr/share/phpanel-agent/install-agent-runtime.sh` | Idempotent runtime installer |
| `/usr/lib/systemd/system/phpanel-agent.service` | Systemd unit |
| `/usr/lib/systemd/system/phpanel-agent-rollback.service` | Rollback unit (on update failure) |

The postinst script enables the systemd unit automatically.

### From .rpm package (AlmaLinux/RHEL)

Download the RPM for the host architecture from the GitLab package registry or
release page, then install it with `dnf`:

```bash
dnf install ./phpanel-agent_<version>_x86_64.rpm
```

The RPM contains the same three binaries, runtime installer, configuration, and
systemd units as the Debian package. `aarch64` packages are also published.

Package upgrades replace running executables through atomic renames. Each
replacement uses its own temporary file, separate from hot-patch downloads;
a failed copy or rename leaves the installed executable intact and removes
that temporary file. A later package attempt can retry the replacement.

The installer keeps `/etc/phpanel` traversable at `0711` for mail and tenant
runtimes. Before allowing traversal, it sets `agent.yaml` to `0600` and
`/etc/phpanel/certs` to `0700`, including on upgrades. Existing configuration
contents are preserved.

### From binary

Download the static binary for your architecture:

```bash
curl -LO <registry-url>/<tag>/phpanel-agent-linux-amd64
curl -LO <registry-url>/<tag>/phpanel-agent-tool-linux-amd64
curl -LO <registry-url>/<tag>/phpanel-cgexec-linux-amd64
curl -LO <registry-url>/<tag>/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
chmod +x phpanel-agent-linux-amd64 phpanel-agent-tool-linux-amd64 phpanel-cgexec-linux-amd64
mv phpanel-agent-linux-amd64 /usr/local/bin/phpanel-agent
mv phpanel-agent-tool-linux-amd64 /usr/local/bin/phpanel-agent-tool
mv phpanel-cgexec-linux-amd64 /usr/local/bin/phpanel-cgexec
```

Both `amd64` and `arm64` are published for each release. `<tag>` is the
release tag, for example `v1.0.0`; `latest` holds the newest `main` build, not
a release.

## Bootstrap (first boot)

For a dedicated static node, start with a clean Ubuntu or Debian host.
In PH Panel 1.6.0 or later, select **Static** in **Nodes** and use the panel installer.
It writes `profile: "static"` and the bootstrap settings. Keep the generated
configuration. After enrollment, run `phpanel-agent --validate-bootstrap`
and check that the heartbeat reports both `static_sites_v1` and
`node_profile_static_v1` before assigning accounts.

A dedicated static node serves published versions from `sites/<domain>/current`.
It skips the PHP `public_html` directory. File Manager omits an empty legacy
directory at the top of the home. Even a hidden file keeps it visible.
No existing files or directories are removed. General hosting keeps its PHP layout.

### Upgrade a static node to 1.8.0

Back up existing releases before the first cleanup. Each site keeps its live
release and one rollback. Leave `tenants.static_release_root` unset to keep
using home storage. The separate volume for rollback data is now
[deprecated](provisioners.md#managed-release-storage).

After upgrading both components, check the node heartbeat and compare its
storage readings with the mounted filesystems. On a disposable site, publish
a directory, change one file and publish again. Repeat the same publish
and confirm that the release ID stays the same. Roll back and verify the
original file at the origin. Check monthly traffic after a fresh request
to the origin, since a CDN cache hit does not reach the node.

### Verify a static node after upgrading to 1.7.0

Check the heartbeat and `nginx -t` before publishing. On a disposable account,
verify that a hold returns HTTP 503 at the root, at `/index.html` and on a deep
link. Request both English and Romanian. The provider name in the footer is
the only permitted link. Confirm that legitimate HTTP-01 challenges still
work, and that lifting the hold restores the previous release on every site.

Check the origin and the public hostname separately. A customer CDN may keep
serving cached files after the origin stops serving them. Coordinate a purge
with the CDN owner when immediate withdrawal is required.

### Manual configuration

On first boot, the agent registers with PH Panel Core to obtain mTLS certificates:

1. Create the configuration file:

   ```bash
   cp /usr/share/phpanel-agent/agent.example.yaml /etc/phpanel/agent.yaml
   ```

2. Set the bootstrap token and core CA fingerprint (provided by core):

   ```yaml
   bootstrap:
     token: "your-bootstrap-token"
     core_ca_fingerprint: "sha256:abcdef..."
   ```

3. Start the agent:

   ```bash
   phpanel-agent --config /etc/phpanel/agent.yaml
   ```

4. The bootstrap process:
   - Agent generates an ECDSA keypair and a self-signed certificate.
   - Starts gRPC server (without mTLS initially).
   - Core connects, calls `BootstrapService.Initiate()` with the token.
   - Agent sends a CSR (certificate signing request).
   - Core signs the CSR, calls `BootstrapService.Finalize()` with the signed cert and CA.
   - Agent stores certs and restarts gRPC with full mTLS.
   - Bootstrap fields are removed from the config automatically.

5. On subsequent boots, the agent loads its certificates from disk and starts with mTLS immediately.

## Systemd

The agent ships with two systemd units:

**`phpanel-agent.service`** — main service:

```bash
systemctl enable phpanel-agent
systemctl start phpanel-agent
systemctl status phpanel-agent

# View logs
journalctl -u phpanel-agent -f
```

**`phpanel-agent-rollback.service`**: activated automatically if a self-update fails, rolling back to the previous binary. It moves `phpanel-agent.prev` into place, so the previous binary is restored once, and starts the agent without blocking. It first runs `phpanel-agent-tool check-rollback`, which refuses a previous binary older than 1.2.0 on a DNS cluster node.

The main unit sets no `ProtectSystem` or `ProtectHome`. The agent provisions the
host as root: it and the apt, dnf, useradd, quota and service tools it runs
write `/etc`, `/usr`, `/var`, `/opt`, `/root`, tenant homes and quota files at
filesystem roots, so a read-only view of any of them makes bootstrap and
provisioning fail. Tenant code is confined by nsjail instead. Do not add
filesystem protection in an override.

## Self-update

PH Panel Core can trigger a hot-patch update via the `UpdateService.TriggerUpdate` RPC:

1. Agent downloads the new binary from the URL provided by core.
2. Verifies GPG signature and SHA-256 checksum.
3. On a node in the DNS cluster, reads the version built into the downloaded
   binary and refuses it below 1.2.0, whatever version the request named.
   Quoted version assignments are supported. If the build set the version
   more than once, the final assignment determines the version checked.
4. Runs `--self-test` on the new binary to ensure it starts correctly.
5. Replaces itself and restarts via systemd.
6. If the new binary fails to start, the rollback unit restores the previous version.

## Ports

| Port | Protocol | Purpose |
|------|----------|---------|
| 9090 | gRPC (mTLS) | Core ↔ Agent communication |
| 9100 | HTTPS (mTLS) | Prometheus metrics (`/metrics`); scrapers need a client certificate signed by the panel CA |
| 8843 | HTTPS | Optional CalDAV/CardDAV listener (`dav.enabled`) |

## Prerequisites

The [static profile](configuration.md) requires nginx 1.21.1 or later.
Dedicated static nodes skip databases, mail and nsjail. They skip Knot DNS
too unless `agent.yaml` asks for it; see
[DNS on a static node](configuration.md#dns-on-a-static-node). Publish the DNS
records of a site without a zone with an external DNS provider. A node using
this profile cannot roll back to an agent older than 1.6.0.

For regular hosting, the prerequisites depend on the enabled services.

- **Nginx** — web server (the agent generates and reloads vhost configs)
- **Knot DNS** — authoritative DNS (the agent manages zones via `knotc`)
- **MariaDB** and/or **PostgreSQL** — database engines
- **Postfix** — SMTP (the agent manages virtual maps)
- **Dovecot** — IMAP (the agent manages passwd-file)
- **nsjail** — sandbox runtime (Linux only; macOS uses direct launcher for development)

## CI/CD

The project uses GitLab CI with the following pipeline:

```text
lint/test → build → package:deb + package:rpm → publish → cleanup → release
```

| Stage | What happens |
|-------|-------------|
| **check** | `golangci-lint`, `go vet`, `gofmt` check, `go test -race`; on a tag, also the tag's `CHANGELOG.md` section |
| **build** | Static binaries for linux/amd64 and linux/arm64 with SHA-256 checksums |
| **package** | `.deb` and `.rpm` packages for both architectures |
| **publish** | Upload all binaries, packages and `SHA256SUMS` to the GitLab Generic Package Registry: a tag under its own version, `main` under its commit SHA plus `latest` |
| **cleanup** | Keep the two newest agent commit builds and every tagged release. In `latest`, keep the last completed upload of each artifact and any files uploaded since. |
| **repo** | On version tags: rebuild the signed apt repository from every release and push it to `mirrors.pidginhost.com/phpanel` |
| **release** | On version tags (`v*`): create the GitLab Release with the CHANGELOG section and download links |

Protected tag publishing requires `PHPANEL_GPG_SIGNING_KEY` in both `publish`
and `repo:publish`. The former signs `SHA256SUMS` from its local build artifacts
and uploads `SHA256SUMS.sig` last. The latter verifies those signatures before
publishing the signed apt repository. The GitLab release waits for that step.
