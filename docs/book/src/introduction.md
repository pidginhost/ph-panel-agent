# PH Panel Server Agent

A single-binary Go agent that runs on each hosting server, managing web, mail, DNS, and database services for [PH Panel](https://github.com/pidginhost/ph-panel) tenants.

The agent receives **desired state** from PH Panel Core via gRPC with mutual TLS, diffs it against the current state on the server, and provisions resources in dependency order.

```text
PH Panel Core  <── gRPC/mTLS ──>  Server Agent  ──>  Nginx, Knot DNS, MariaDB/PostgreSQL,
                                                     Postfix/Dovecot, nsjail sandboxes
```

## Key properties

- **One agent per server** — manages all tenants on that host.
- **Desired-state model** — core declares what should exist; the agent makes it so.
- **Tenant isolation** — nsjail sandboxes (PID/mount/UTS/IPC namespaces + seccomp + cgroups v2).
- **File confinement**: file reads and chmod use `openat2` (Linux) with `RESOLVE_BENEATH`, the other path operations a descriptor walk that refuses links out of the home, plus subprocess privilege dropping.
- **Offline resilience** — desired state is cached locally in an encrypted bbolt store; tenants keep running when core is unreachable.
- **Idempotent provisioning** — every provisioner can be re-run safely with the same inputs.
- **Drift reconciliation** — periodic re-application of desired state catches and corrects configuration drift.
- **Automatic certificate management** — ACME (Let's Encrypt) with HTTP-01 and DNS-01 challenges, background renewal.

## Quick start

```bash
# Build
make build

# First boot — core will connect and provision mTLS certs
phpanel-agent --config /etc/phpanel/agent.yaml --token <bootstrap-token>

# Subsequent boots (systemd)
systemctl start phpanel-agent
```

## Project structure

```text
cmd/agent/            Entry point, CLI flags
api/proto/            Protobuf service definitions
gen/proto/            Generated Go code (do not edit)
internal/
  acme/               ACME client, account store, renewal, challenge solvers
  config/             YAML + env config loading, validation
  domlogs/            Root-owned per-tenant nginx log directories
  files/              FileService, openat2 confinement, subprocess worker
  identity/           Keypair, CSR, bootstrap registration
  logs/               LogService, confined log tailing and access statistics
  metrics/            Prometheus metric collector + HTTP server
  observability/      Alert stream (ACME, DNS health)
  orchestrator/       State diff, provisioner coordination, ApplyChange
  platform/           OS abstraction (Debian/RHEL), command executor
  provisioner/
    db/               MariaDB + PostgreSQL (multi-engine, safe SQL escaping)
    dns/knot/         Knot DNS zones, records, clustering
    mail/             Postfix virtual maps + Dovecot passwd-file
    runtime/          nsjail sandboxing, cgroups v2, process supervision
    ssl/              Custom certs, ACME coordination
    system/           Linux users, nftables, disk quotas
    web/nginx/        Nginx vhosts, rate limiting, TLS activation
  reconciler/         Periodic drift reconciliation
  server/             gRPC server, mTLS, interceptors, service handlers
  state/              bbolt persistence, AES-256-GCM encryption, event queue
  update/             Self-update with GPG + SHA-256 verification
configs/              Example config, runtime definitions (PHP, Python, Node, static)
deployments/          Systemd units, deb/rpm packaging
```
