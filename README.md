# PH Panel Server Agent

Go agent that runs on each hosting server, managing web, mail, DNS, and database services for [PH Panel](https://github.com/pidginhost/ph-panel) tenants. Communicates with PH Panel Core via gRPC + mTLS.

```text
PH Panel Core  <── gRPC/mTLS ──>  Server Agent  ──>  Nginx, Knot DNS, MariaDB/PostgreSQL,
                                                     Postfix/Dovecot, nsjail sandboxes
```

**[Read the full documentation](https://pidginhost.pages.[redacted]/phpanel/phpanel-server-agent/)**

## Highlights

- **Desired-state model** — core declares what should exist; the agent makes it so
- **Tenant isolation** — nsjail sandboxes (PID/mount/UTS/IPC + seccomp + cgroups v2)
- **File confinement** — `openat2` with `RESOLVE_BENEATH` + subprocess privilege dropping
- **Offline resilience** — tenants keep running when core is unreachable
- **Automatic TLS** — ACME (Let's Encrypt) with HTTP-01 + DNS-01, background renewal
- **DNS clustering** — primary/secondary replication with TSIG + XFR-over-TLS
- **Drift reconciliation** — periodic re-application of desired state
- **Self-update** — core-triggered hot-patch with GPG + SHA-256 verification

## Quick start

```bash
make build
phpanel-agent --config /etc/phpanel/agent.yaml --token <bootstrap-token>
```

## Development

```bash
make tools          # Install dev tools (goimports, golangci-lint, buf)
make ci             # Run full CI locally: fmt-check → vet → lint → sec → vuln → test → build
make test           # Tests with race detector
make lint           # golangci-lint
make proto          # Regenerate protobuf
```

## Documentation

Implementation status and gaps: [docs/STATUS.md](docs/STATUS.md). Roadmap:
[ROADMAP.md](ROADMAP.md). The full guide is built with
[mdBook](https://rust-lang.github.io/mdBook/) from `docs/book/src/`. To build
locally:

```bash
# Install mdBook (or download from https://github.com/rust-lang/mdBook/releases)
cargo install mdbook

# Build and serve
mdbook serve docs/book --open
```

Documentation is auto-deployed to GitLab Pages on every push to `main`.

## License

AGPL-3.0-or-later. Copyright PidginHost. See [LICENSE](LICENSE).

Running unmodified `phpanel-server-agent` — including commercially on
your own hosting infrastructure — has no source-disclosure obligation.
Redistributing the agent (binary or source) or running a *modified*
version that users interact with over a network triggers AGPL §13's
source-availability requirement.
