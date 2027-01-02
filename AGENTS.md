# AGENTS.md

Engineering rules and project context for the PH Panel server agent. **Read this at the start of every task.**

These rules are non-negotiable. If a task seems to require breaking one of them, stop and discuss with the user before proceeding.

---

## 1. Test-driven development

- Write tests **before** implementation. Every feature, every bug fix, every refactor.
- A change is not done until tests exist that would fail without the change.
- Use table-driven tests with `testify/assert` and `testify/require`.
- Always run with `-race`. Keep `make test` green at every commit.
- When a test fails, **fix the underlying bug**. Never adjust a test to pass around broken behaviour. Never delete a failing test without understanding why it was written.
- Tests must exercise real logic. Tests that only verify mocks returning mock values are worthless — delete them.

## 2. Production-grade code

- Quality and security are not optional. No hacks, no shortcuts, no "we'll fix it later".
- Before starting a feature, plan the full surface: happy path, error paths, edge cases, concurrency, failure modes, and recovery. Partial implementations are not acceptable.
- Recovery model: this agent is a desired-state reconciler, so the recovery story is convergence by idempotent re-provision, not transactional rollback. On partial failure, surface the error (never report a partial provision as success) and make every provisioning step safe to repeat so the next reconcile converges. Do not add a bespoke compensation/undo engine.
- Do not leave critical gaps — error paths, security checks, state transitions, resource cleanup, timeouts, cancellation — all fully handled.
- If a feature has scope that cannot be finished now, ship only what is complete and defer the rest as an explicit, named follow-up. Never leave half-wired code on `main`.
- Idiomatic Go: follow Effective Go, standard library conventions, and the patterns already present in this codebase.
- Error wrapping with `%w` and context: `fmt.Errorf("acquiring lock for %s: %w", id, err)`.
- Structured logging via `log/slog`. No `fmt.Println`, no `log.Print`, no `log.Fatal` in runtime code.
- Never panic outside of genuine impossible-state assertions. Return errors.

## 3. Security

- Treat all input as untrusted. Validate at every boundary.
- Secrets never appear in logs, error messages, metrics, or stack traces.
- Follow the existing patterns: AES-256-GCM for secrets at rest, mTLS for RPCs, certs rooted in the Panel CA.
- Any new endpoint, RPC, or code path that touches secrets or authentication requires tests that cover rejection of malformed, oversized, expired, and unauthenticated inputs.
- Dependencies on cryptographic primitives come from the Go standard library or well-vetted libraries. No hand-rolled crypto.
- A gosec suppression is a claim, so write the claim down: `// #nosec GNNN -- <reason>`. The `-- <reason>` is required and `internal/docs` fails the build without it.

## 4. Review before committing

- Before every `git commit`: read the full diff. Ask yourself "would I approve this in review?"
- Run `make ci` (fmt-check → vet → lint → sec → vuln → test → build) before every commit. Green is the only acceptable state.
- Verify no secrets, tokens, keys, or private data leaked into the diff.
- Verify no generated files (`gen/proto/`) were hand-edited.
- Commits must be focused. One logical change per commit. Unrelated fixes go in separate commits.

## 5. Dependencies

- Use the latest stable versions of all libraries unless there is a documented reason not to.
- **Pin exact versions** in `go.mod`. No `latest` tags, no wildcards, no floating minor versions upstream can shift under us.
- Before adding a dependency: check the repo's last commit date, open issues, and maintainer activity. Prefer dormant-and-stable to abandoned-but-popular; prefer standard library over external when practical.
- Audit new dependencies for obvious security red flags (unmaintained, typosquat names, excessive transitive deps).
- When updating dependencies, run the full test suite on each bump. Note the version change in the commit message.

## 6. Documentation

- `docs/book/src/` is part of the feature. A feature is not complete until its docs are updated.
- Update docs whenever user-facing behaviour, configuration, gRPC services, provisioners, or security characteristics change.
- Update this file when commands, architecture, or development workflow change.
- Example configs (`configs/agent.example.yaml`) must reflect every supported option.
- Keep the generated proto reference (`gen/proto/`) regenerated via `make proto` — never hand-edit.

## 7. Refusal conditions

Do **not** ship a change if any of the following is true:

- Tests were added that pass but do not actually verify the behaviour they claim to.
- A known error or edge case is handled by `// TODO`, silent drop, or `_ = err`.
- Linter or formatter is disabled for a block without a documented justification in a comment.
- A dependency was added or updated without an exact version pin.
- Documentation affected by the change was not updated.
- `make ci` does not pass cleanly.
- A critical gap (auth, input validation, error handling, resource cleanup, state consistency) is left "for later".

If you hit one of these, stop and resolve it before moving on. Do not commit around it.

---


## Working order for any feature

1. Understand the requirement end-to-end. Write it down if it's non-trivial.
2. Plan the full implementation: code paths, tests, docs, migration impact.
3. Write tests that describe the desired behaviour. They should fail.
4. Implement until tests pass.
5. Run `make ci`. Fix anything it surfaces.
6. Update docs.
7. Review the diff as if you were the reviewer.
8. Commit with a focused message explaining *why*, not *what*.

---

# Project context

## Commands

```bash
make build          # Native binaries → bin/phpanel-agent and bin/phpanel-agent-tool
make build-linux    # Static Linux amd64 → dist/
make build-all      # Linux amd64 + arm64
make test           # go test -v -race -count=1 ./...
make lint           # golangci-lint config verify + run (errcheck, govet, staticcheck, gocritic, misspell, bodyclose, nilerr, unused, ineffassign)
make sec            # gosec
make vuln           # govulncheck
make vet            # go vet ./...
make fmt            # gofmt -w -s + goimports
make fmt-check      # Fails if not formatted
make ci             # fmt-check → vet → lint → sec → vuln → test → build
make proto          # cd api/proto && buf generate
make tools          # Install goimports, golangci-lint, gosec, govulncheck, buf
make package-deb    # Build .deb (requires dpkg-deb, Linux only)
make clean          # rm bin/ dist/
```

The panel checkout owns the isolated CLI publishing test. From the panel
root, run `bash scripts/static-site-test/run.sh ../phctl ../phpanel-server-agent`.
Set `PHCTL_TEST_STATIC_NODE=1` for dedicated nodes. The Linux worker in
`internal/sites` uses the `phctl_integration` build tag and runs only in the
test container with the panel fixture.

Run a single test: `go test -v -race -run TestFoo ./internal/somepkg/`

## Architecture

Single-binary Go agent (`cmd/agent/main.go`) that runs on hosting servers. Receives desired state from the PH Panel core via gRPC/mTLS, diffs against current state, provisions in dependency order.

### Key abstractions

- **Provisioner interface** (`internal/provisioner/provisioner.go`): All provisioners implement `Name()`, `Provision()`, `Deprovision()`, `Suspend()`, `Resume()`, `Validate()`. The four tenant lifecycle methods receive `*TenantInfo`. `Validate` checks the provisioner itself.
- **Registry** (`internal/provisioner/registry.go`): Holds registered provisioners, looked up by name.
- **Orchestrator** (`internal/orchestrator/`): Coordinates provisioners in dependency order (system → cron → runtime → web → dns → ssl → db → mail).
- **State store** (`internal/state/`): bbolt-backed with AES-256-GCM encryption for secrets. Event queue for offline resilience.
- **Agent shutdown** (`cmd/agent/shutdown.go`): register agent background loops with `agentWorkers.Go`; a worker must join its own children. `Stop` cancels and joins workers on every return path, then stops the snapshotter before `store.Close`. The snapshotter's context is independent of signal cancellation so worker cleanup writes precede its final snapshot. gRPC and DAV serving must join request handlers, not just close their listeners.
- **Platform abstraction** (`internal/platform/`): OS detection (Debian/RHEL), command executor interface. Provisioners use `platform.Executor` rather than calling commands directly.

### Static node zones

A static node runs the `dns` stage only for domains that came with records
(`internal/orchestrator/static_zones.go`). The `static_zones` bucket names the
zones it was given: a name is recorded before its zone is made and dropped
after a successful deletion. A removal reaches Knot only for recorded names, so
accounts without a zone never depend on it. Keep that true of any new path
that calls the DNS provisioner there.

### Database admission

Desired-state mutations, periodic reconciliation, shared-app database creation
and cluster migration create and import hold the affected tenant's lock
(`state.Store.TenantLocks`) from loading ownership state through DDL and
persistence; different tenants run in parallel. New object admissions live in
the bbolt `database_ownership` bucket and precede DDL, so partial creation and
failed desired-state persistence remain retryable. `AdmitDatabaseObjects` probes
the server outside any transaction, then repeats the ownership check and records
the admission in one `Store.Transact`, so two tenants cannot both admit a name;
releases commit in the same transaction as the desired-state save. Imports
require recorded ownership; legacy desired-state and encrypted shared-app records
count. Take the tenant lock first when adding another database mutation entry
point.

PostgreSQL standalone-user removal preflights every dependent database before
cleanup. Each cleanup transaction locks the shared dependency, role, membership
and database catalogs while checking recipients and transferring objects, so
concurrent creation cannot race into `DROP OWNED`. These cluster-wide DDL locks
have a five-second wait and a thirty-second statement limit. Pending or prepared
role dependencies fail preflight; conflicts return errors for reconciliation
to retry.

The optional real PostgreSQL catalog test uses `PHPANEL_TEST_POSTGRES_PORT` and
`PHPANEL_TEST_POSTGRES_PASSWORD` with local `psql` against a disposable server:
`GOWORK=off go test -race ./internal/provisioner/db -run TestPostgresOwnershipWithLiveCatalog`. CI runs every such test in the `test:pg` job against a PostgreSQL 18 service and fails it if any test skips.

The optional Redis login test runs against a disposable server with `requirepass`:
`GOWORK=off PHPANEL_TEST_REDIS_PORT=<port> PHPANEL_TEST_REDIS_PASSWORD=<password> go test -race ./internal/apps ./cmd/agent -run WithLiveRedis -count=1`.
Run it after any change to the tenant Redis rule.

### Dedicated addresses

After profile checks, call `AdmitAddresses` under the affected tenant locks.
It checks stored and pending addresses in one transaction. `SyncAdmitted`
withdraws listeners and mail routes before another tenant takes the IP.
Recheck admission before restoring stored addresses during reconciliation.
Keep pending claims until a successful save or a successful reconcile of
the stored tenant. A removing tenant must finish teardown first.

### Mail cleanup

Mail retains pending mailbox removals in the agent-managed tenant fragment
directory before publishing new maps. The orchestrator checks `HasMailState`
so cleanup remains scheduled after the last mail resource leaves desired state.
A recreation finishes pending withdrawal and storage cleanup before publishing
the new mailbox. Mailbox RPCs and migration imports check current desired
ownership and the tenant fragment against the aggregate before opening storage.

### Mail suspension

`nologin` in a passwd-file row is enforced only by Dovecot's login
processes. The auth service answers OK with the field (bare on 2.3,
`nologin=` on 2.4), so Postfix SASL ignores it and every client of the auth
socket, such as the DAV verifier, must refuse it itself. Postfix refuses a
suspended login through the `suspended_logins` map instead.

### Provisioners

SSL requires a successful web stage in the same pass, including deletion.
A failed web pass can restore vhosts that still reference existing certificates.
Custom certificate installation and its validation/revert hold the nginx config
lock, then CertMu. Never acquire the nginx config lock while holding CertMu.
ACME publication, metadata persistence and certificate cleanup use that order
too. Renewal holds neither lock during CA work: an installer waits for CertMu
with the config lock held, which would stop web changes on the whole node. It
takes the tenant lock before reading current state and again after CA
work. Recheck the bundle, account names and installed pair identities
before publishing or recording a failure. Never wait for the CA while
holding the tenant lock during renewal.
Pair directories and their ancestry are synced before live publication. Sync
errors after publication retain pending activation work for reconciliation.
The live link does not make two independent file opens atomic. Tenant vhosts,
including suspended sites, include `live/ssl_certificate.conf`. Its two paths
name one immutable pair directory. Keep every generation with a reader config
until domain cleanup; a delayed nginx master may still need it. Rendering stays
read-only. Web and ACME provisioning adopt legacy pairs with unchanged bytes
under the config lock after preflight and before publishing a TLS vhost.
Reader preparation returns its pair swap for validation and pending activation,
even when the vhost text is unchanged or a later write fails.
External readers of the public PEM links still need their own coordination.
Renewal records pending activation in bbolt before publication and clears it
only after nginx validation and the reload command succeed. Partial writes and
restarts must not lose that work, even after all bundle records are removed.

| Name | Package | Service |
|------|---------|---------|
| system | `internal/provisioner/system/` | Linux users, nftables, cgroups v2 |
| runtime | `internal/provisioner/runtime/` | nsjail sandboxes, PHP-FPM/gunicorn/node |
| web | `internal/provisioner/web/nginx/` | Nginx vhosts, rate limiting, TLS |
| ssl | `internal/provisioner/ssl/` | Custom certs, ACME (Let's Encrypt) |
| dns | `internal/provisioner/dns/knot/` | Knot DNS zones + records via knotc |
| db | `internal/provisioner/db/` | MariaDB + PostgreSQL (multi-engine) |
| mail | `internal/provisioner/mail/` | Postfix + Dovecot config |
| cron | `internal/provisioner/cron/` | Tenant cron scheduling + cleanup |

### gRPC / Protobuf

- Proto definitions: `api/proto/agent/v1/*.proto`
- Generated code: `gen/proto/agent/v1/` (do NOT edit, run `make proto`)
- Uses buf v2 (`api/proto/buf.yaml`, `api/proto/buf.gen.yaml`)
- Agent-hosted services: `AlertService`, `AppInstallerService`,
  `AgentDAVService`, `AgentWebmailImportService`, `BootstrapService`,
  `CacheService`, `ClusterBootstrapService`, `CSMService`, `DatabaseService`, `DNSService`,
  `EventService`, `FileService`, `GitService`, `HealthService`, `LogService`,
  `MailService`, `MigrationService`, `ProvisioningService`, `SiteService`,
  `UpdateService`.
  Full reference in `docs/book/src/grpc-services.md`.
- `CSMService` (`internal/csmapi`) calls CSM's web API on loopback with the
  agent-local admin token (`host.CSMWebUIAdminTokenPath`) and pins the
  certificate file CSM serves; never use `InsecureSkipVerify` or a proxy there.

### ACME subsystem

- `internal/acme/` — Client, account store (encrypted in bbolt), bundle store, background renewer
- `internal/acme/solver/` — HTTP-01 and DNS-01 (Knot, Cloudflare) challenge solvers
- DNS-01 takes exactly one lego `WrapPreCheck` (a second replaces the first): `dns01OptionsFor` composes the recursive or default check with the DNS cluster publisher check, which only local Knot challenges get (`Client.WithPublisherAddrs`, `solver.DNS01.Local`). The applier reaches ACME through `clusterApplierRef` in `cmd/agent` because ACME is built first.
- DNS-01 waits stop with the issuing context: `Client.Issue` detaches lego's context, so `stopWithAgent` ends the pre-check when the caller's context ends, and `DNS01` drops its poll interval and shares one cleanup bound after stop. Callers never count such an attempt as a CA failure. The Knot solver records each value in `solver.PendingChallenges` before writing it; `Knot.RemoveLeftChallenges` runs after cluster roles load and before renewal or tenant issuance starts, and removes only recorded values Knot still serves. Failed zone lookups retain pending cleanup state.
- SSL provisioner delegates to ACMEHelper (`internal/provisioner/ssl/acme.go`)
- Panel-driven applies defer CA work: `ApplyChange` and `SyncState` mark their sync context with `provisioner.DeferCertificateIssuance`, ACMEHelper then reports domains that need a certificate as `Pending` instead of contacting the CA (a cooling-down domain is not an error there), and the SSL provisioner queues the tenant on the shared `provisioner.IssueQueue`. The reconciler drains that queue and re-applies the tenant under its lock with CA work allowed. DNS-01 orders are the exception: under a reconcile pass (`provisioner.IssueBatch`) ACMEHelper requests them and reports the names pending, and `reconcileTenant` runs them with the lock released, then re-applies the tenant (at most 3 passes) so the result is installed against the tenant as stored then. Never hold the tenant lock across a DNS-01 wait. Pending domains keep every existing bundle that covers them, so the old certificate keeps serving and renewing. Never contact the CA on a context the panel waits on.
- Issuance retry records retain the first failure time and alert bundle ID until installation and metadata persistence finish. The orchestrator checks `HasACMEIssueFailures` so cleanup still runs after the last SSL domain leaves. Cleanup does not require a ready ACME account and also runs during suspension. The background renewer keeps its separate retry behavior.
- Queued issuance runs the reconciler's host checks before applying a tenant. Bundle cleanup retains every record covering an unresolved domain through deferral, retry cooldown and failed replacement, until certificate installation and metadata persistence finish.

## Code Style

- **Go 1.27.0+**, module path: `github.com/pidginhost/ph-panel-agent`
- **Import ordering** (enforced by goimports): stdlib, external, then local (`github.com/pidginhost/ph-panel-agent/...`)
- **Logging**: `log/slog` with JSON handler, no `log.Fatal` or `fmt.Println` for runtime logging
- **Error wrapping**: Use `fmt.Errorf("context: %w", err)` — always wrap with context
- **Gosec suppressions**: Use `// #nosec GNNN -- <reason>` with explicit rule IDs and a reviewable justification. `internal/docs` rejects blanket, malformed, or unexplained directives.
- **Linter config**: `.golangci.yml` — golangci-lint v2 format, validated by `golangci-lint config verify` in `make lint` and CI. Errcheck excludes `Close()`, `fmt.Fprint*`, `os.Remove*`, `os.Setenv`. Govet disables `fieldalignment` and `shadow`. Goimports groups repo-local imports last.
- **Formatters**: gofmt + goimports (with local prefix) are enforced by lint

## Testing

- Framework: `github.com/stretchr/testify` (`assert` + `require`)
- Pattern: Table-driven tests, inline mock structs implementing interfaces
- Race detector always on: `go test -race`
- Tests use `t.TempDir()` for filesystem operations
- Platform executor is mockable via `platform.Executor` interface (used extensively in provisioner tests)
- No external service dependencies in tests — provisioners mock command execution

Shell regressions run independently of Go:
`bash scripts/test-package-hooks.sh`,
`bash scripts/test-update-rollback-smoke.sh`, and
`bash scripts/test-mail-smoke.sh`. The package test uses temporary directories
and a service stub. Its running-executable cases require Linux; they wait for
the copied Bash process to start and reap it on every exit path.

The optional Linux nginx serving test starts its own unprivileged worker on
loopback and uses temporary files with distinct tenant owners. Run as root with
an installed nginx binary:
`GOWORK=off PHPANEL_TEST_NGINX=/usr/sbin/nginx go test -race ./internal/provisioner/web/nginx -run TestSymlinkGuardWithLiveNginx -count=1`.
It checks same-owner links, foreign file/directory links, ACME token serving,
and document roots swapped after nginx starts.

The static site tests use the same opt-in nginx binary, 1.21.1 or newer:
`GOWORK=off PHPANEL_TEST_NGINX=/usr/sbin/nginx go test -race ./internal/provisioner/web/nginx -run 'Static.*WithLiveNginx' -count=1` and
`GOWORK=off PHPANEL_TEST_NGINX=/usr/sbin/nginx go test -race ./internal/sites -run 'TestDeployUnderLoadWithLiveNginx|TestNeighbourUndisturbedByRuleChanges' -count=1`.
Run them as root on a disposable Debian or Ubuntu system with port 80 free; CI
does not run them. The second creates the users `alice` and `bob`, removes them
again, and runs the real file worker as each of them and a real nginx master:
pages and scripts are loaded during a hundred deploys, and a neighbour site is
requested while fifty sites change rules. Run it after any change to the links,
the rules files or the reload grouping.

The HTTPS serving regression uses the same opt-in nginx binary:
`GOWORK=off PHPANEL_TEST_NGINX=/usr/sbin/nginx go test -race ./internal/provisioner/ssl -run TestTLSProtectedDirectoriesWithLiveNginx -count=1`.
Run it as Linux root with nginx 1.25.1 or newer. It exercises custom and ACME
rewrites, basic authentication, PHP dispatch, dotfile denial and hotlink rules.
Its FastCGI socket is deliberately absent: PHP requests must produce a gateway
error rather than return the source file.

The certificate reader regression pauses nginx between its certificate and key
reads while newer pairs are published:
`GOWORK=off PHPANEL_TEST_NGINX=/usr/sbin/nginx go test -race ./internal/provisioner/web/nginx -run TestCertificateReaderWithLiveNginx -count=1`.

The Sieve sender regression shares the mail VM opt-in:
`PHPANEL_MAIL_E2E=1 go test -race ./internal/host -run TestSieveEnvelopeSendersLiveE2E -count=1`.
It needs Dovecot 2.3 or 2.4 and `sieve-test`. It captures real Sieve actions with
temporary config and sends no mail. Run it on a disposable Linux VM only.

The Knot lab runs `knotlive` tests against pinned Knot packages in a Linux
container (Apple `container`, else podman): `scripts/knot-lab/run.sh 3.4` or
`3.5`. With `KNOT_LAB_KEEP=1`, reuse is scoped to the Knot version and Go
image digest. Run `bash scripts/test-knot-lab.sh` to check reuse without a
container runtime. The tests start their own knotd instances on loopback and skip when
knotd is absent. The lab container gets `CAP_NET_ADMIN` and iproute2 so
`TestLiveApplierTopologyA` can put `192.0.2.1` and `192.0.2.2` on `lo`:
snapshot validation refuses loopback addresses. Host bootstrap gives Knot the persistent transfer key
`host.KnotTLSKeyPath` plus a derived certificate; never regenerate the key.
Prepare both files before the confdb setup restarts Knot. Host configuration
transactions use the same `knotctl.Transactions` gate as the provisioner and
abort with an independent cleanup deadline, including an interrupted begin.
A negative executor exit code means the control process died without a daemon
answer. Check cancellation before sending begin, including recovery retries.
Never log commit output.

The cPanel import regression uses `PHPANEL_DB_E2E=1` on a disposable Linux
MariaDB host as root. See `docs/book/src/development.md` for the account and
database environment variables. It checks the uid drop independently of
sandbox refusal, using `--skip-sandbox` only for the privilege-drop control.

The rspamd module regression uses the same mail VM opt-in:
`PHPANEL_MAIL_E2E=1 go test -race ./internal/host -run TestRspamdNetworkModulesLiveE2E -count=1`.
It loads the packaged rspamd modules with temporary config and an empty signing
key map. It checks spam-off, spam-on and spam-off again without changing services.

The WAF rule pack regression loads the tree host bootstrap writes into the
distro nginx ModSecurity connector (needs `libnginx-mod-http-modsecurity` and
`modsecurity-crs`):
`GOWORK=off PHPANEL_TEST_NGINX=/usr/sbin/nginx go test -race ./internal/host -run TestCSMRulePackWithLiveNginx -count=1`.
It runs CSM's request fixtures against the ported virtual patches and checks
which matches reach the audit log CSM reads in blocking and detection modes.
It also covers WordPress form routes, PHP field-name parsing, and unrelated
routes that must remain available to crawlers.

## Gotchas

- **Kernel link protection**: host bootstrap runs before provisioners and certificate renewal start. `host.ErrLinkProtection` is fatal even though other bootstrap failures remain warnings. Both live sysctls and effective sysctl.d plus `/etc/sysctl.conf` settings must enable `fs.protected_hardlinks` and `fs.protected_symlinks`; operator overrides are reported, never rewritten. Disabled system provisioning and unsupported development platforms skip this prerequisite.
- **Tenant listener protection**: `host.ErrTenantListenerProtection` is fatal when system provisioning is enabled. Bootstrap creates the cgroup base before loading the listener rule and verifies the full managed input chain after loading. The validator uses the same check. Keep replacement atomic and preserve the output chain's per-uid metadata rules.
- **Database client cgroups**: database and backup services receive the same `commandCgroupBase` as tenant commands. Their credentials carry the resolved tenant cgroup into `tenantcmd.Run`, which keeps the UID drop and uses the existing command-child placement and cleanup. cPanel imports carry the destination system username separately from the database login. Dedicated cluster imports keep their restricted client and separate account without tenant cgroups.
- **Generated code**: Never edit files in `gen/proto/` — regenerate with `make proto`
- **CGO for tests**: Race detector requires CGO. On Alpine: `apk add gcc musl-dev` then `CGO_ENABLED=1`
- **Platform nil**: `platform.Detect()` can return nil on macOS/unsupported OS. Always nil-check `plat` before using.
- **Runtime on macOS**: Uses `DirectLauncher` (no nsjail). On Linux, `selectRuntimeLauncher` uses nsjail when available. Without nsjail, startup fails if `runtimes.require_nsjail` is set and falls back to direct launch otherwise. A root agent's `DirectLauncher` runs the runtime as `LaunchRequest.Tenant` (checked by `tenantcmd.ProcessCredential`, tenant id floor) with only `LaunchRequest.Env`, or refuses; it never runs tenant code as root. Before a root agent launches direct PHP, `archiveRootPHPLog` moves a legacy root-owned error log to `.php-fpm.log.root-*` through tenantfs directory descriptors; its inode and access rights stay intact and PHP creates the new log as the tenant.
- **Runtime env**: definition + tenant env reaches the jailed child only as `envar` entries in the `0600` jail config (nsjail clears the child env). `LaunchRequest.Env` is for `DirectLauncher` only; `NsjailLauncher.Start` refuses it so nothing lands in the root nsjail process env. Tenant env is validated in `validateTenantEnv` (no `LD_*`/`GCONV_PATH`, no NUL/CR/LF, bounded) and refused outright for an unsandboxed launcher.
- **Runtime cgroups on Linux**: launchers use `clone3(CLONE_INTO_CGROUP)` to create the process directly in `/sys/fs/cgroup/phpanel/tenant-<username>`; nsjail's separate cgroup manager stays disabled so jailed children inherit the same enforcement and accounting leaf. A leaf is outside the agent unit's cgroup, so runtimes outlive the agent: `Supervisor.killOrphans` stops the pool's previous copy before the first launch. It pins processes from the leaf's `cgroup.procs` with pidfds and checks membership again before signaling. Match socket runtimes by the inherited listening socket and jail monitors by the launch and owner. Never drain the leaf, which also holds sibling pools and cron jobs. The system provisioner creates that leaf and writes its limits for every tenant (static runtime included) through `provisioner.EnsureTenantCgroup`, and removes it before the firewall rule, quota container, or account. `RemoveCgroup` kills what is left in the leaf first (a running cron job, a runtime worker still exiting; `provisioner.DrainCgroup`, which never writes `cgroup.kill` to an empty cgroup) and preserves them if a process does not exit. `phpanel-cgexec` verifies the opened control file is on cgroup v2 and fails closed (exit 4) when the cron job cannot attach. The base path is `tenantCgroupBase` in `cmd/agent`. wp-cli, git and app setup scripts (`tenantcmd.RunAsTenant`) start in their own `agent-cmd-*` child of the leaf, also through `clone3`, so the leaf's limits cover them; launch first checks that the child has `cgroup.kill` by opening it, never writing it (on kernel 7.0 a written `cgroup.kill` kills every process later cloned into that cgroup, even one written while empty); a timeout kills that child with `cgroup.kill` and its process group, anything left when the command ends is killed (the same `provisioner.DrainCgroup`), and the child is removed. `RemoveCgroup` preflights both the leaf and command children before killing; unrelated descendants stop removal. Before draining it creates a sibling `.removing-tenant-<username>` cgroup as a persistent guard. Runtime, tenant commands and cgexec refuse guarded leaves. `WriteCgroupLimits` finishes a pending removal before recreating the leaf, so an interrupted kill cannot poison the next runtime. Remove the guard only after the leaf is gone. Missing population data on an existing cgroup fails cleanup. Startup (`tenantcmd.SweepCommandCgroups`) kills and removes children an earlier agent process left; inspection or cleanup failure stops startup. The soft I/O meter charges ancestor counters in the kernel, so commands removed between samples still count and userspace must not sum child counters. The server gets the base through `server.WithTenantCgroupBase`, set under the same condition as cron's cgexec.
- **MultiPHP pools**: a PHP tenant runs one php-fpm pool per distinct effective version (`Domain.php_version` override, else tenant default). Pool and socket names resolve through `provisioner.EffectivePHPVersion`/`PHPSocketName` — the runtime and nginx provisioners must both use those helpers, never derive names locally. Default pool keeps `<username>.sock`/`<username>.conf`; override pools use the dot-separated `<username>.php-<version>` forms.
- **Tenant socket isolation**: the agent binds every runtime socket itself in `<socket_dir>/<username>/` (agent-owned 0710, tenant group; socket agent-owned 0660) with raw syscalls in blocking mode (`openPoolListener`; never `net.FileListener`, which makes the shared descriptor non-blocking and breaks php-fpm's accept) and passes it to the runtime as fd 3 (`LaunchRequest.ExtraFiles`, nsjail `pass_fd`). No socket dir is mounted into a jail. php-fpm adopts it through `FPM_SOCKETS`, gunicorn through `--bind fd://{{.ListenFD}}`, node through the packaged `/usr/lib/phpanel/node-socket-wrapper.js`; `{{.SocketPath}}`/`{{.SocketDir}}` in args or env are rejected at render and in `SetRuntimes` (`CheckListenContract`). The listener survives supervisor restarts and is closed with the pool (`stopPoolEntry`). Resolve every socket path through `provisioner.TenantSocketPath` (runtime listen and nginx backend must agree); runtime `socket_path` can no longer move a socket and is rejected unless it names that path or the pre-isolation `<socket_dir>/<username>.sock`. The runtime provisioner refuses to launch while `socket_dir` is writable by others, replaces any entry at the dir name that is not its own dir, and its `socket_connect` health check needs a protocol answer (FastCGI `FCGI_GET_VALUES` for php-fpm, an HTTP status line otherwise) and the same inode as its listener, including when reconciling an unchanged supervisor. Unmodified stock python/node definitions from earlier agents on disk yield to the builtin ones (`staleStockDefinitions`). Socket cleanup uses `tenantfs` descriptors for both layouts, refuses an unsafe shared directory, and removes non-socket entries without following links. Migration: bootstrap tightens the old 1777 dir and sweeps entries the named tenant does not own (keeping the agent-owned 0710 tenant dirs); every running pool gets a root-owned compatibility symlink at its old name even if no old inode remains. Bootstrap verifies the exact tenant-local link target and account existence as well as ownership. Links survive nginx reloads (old workers can still use them) until runtime teardown. Distro php-fpm units (`php*-fpm.service`, shared pool as the web server user) are masked by bootstrap, by every reconcile pass (`Reconciler.AddHostCheck`) and by the platform `InstallPackages` before a php-fpm package installs; `host.ErrDistroPHPFPM` is fatal at startup, and a failed host check blocks tenant changes for that reconcile pass. Include transitioning services and loaded units without unit files; never depend on the distro service or its `/run/php` socket.
- **PHP ini overrides**: `RuntimeInfo.Settings` becomes `php_admin_value` lines in the php-fpm pool file. `runtime/php_ini.go` allowlists directives and value syntax and mirrors the panel's `phpIniWhitelist` (`core/internal/api/account/runtime.go`); add a directive in both places. Invalid input fails the render (pool keeps its last config), never a silent drop; `workers` is the agent's own knob and is skipped.
- **Per-domain WAF**: `Domain.waf_mode` (off/on/detect) resolves through `provisioner.NormalizeWAFMode`/`SubdomainWAFMode`. Host bootstrap prepares `/etc/nginx/modsec/phpanel/` on the debian family only and publishes `.ready` after package artifacts and managed configs converge; the web provisioner fails closed without that marker and all base files. Web and SSL nginx lifecycle mutations plus renewal reloads share one process-wide lock, and SSL rewrites require the exact current per-domain rules file, so certificate activation cannot interleave with or bypass WAF convergence. Vhost and rule writes are atomic and replace destination symlinks. The audit log path is a CSM contract (`/var/log/nginx/modsec_audit.log`) — do not move it. The cgroup is tenant-scoped, but jail configs are pool-scoped (`nsjail.cfg` and `nsjail-php-<version>.cfg`) because version definitions may select different seccomp profiles.
- **Document roots**: the web, SSL, runtime, HTTP-01 renewal and WordPress install paths resolve tenant docroots only through `provisioner.ResolveDocumentRoot`, which returns `ErrUnsafeDocumentRoot` for a root outside (or equal to) the tenant home, with `..`, or with whitespace, control or nginx syntax characters. The home path is also validated; surrounding whitespace on the document root is trimmed. DNS-01 renewal does not consume a webroot. Do not join or clean a docroot locally in new code. Vhost names and aliases go through `nginx.ValidateVHostInputs`; the web and SSL provisioners run it as a preflight before any file, label or reload changes. Aliases use the full DNS name length limit; primary names must also fit the generated `.conf` and `-access.log` file names (244 bytes), since nginx opens the log on every `nginx -t`.
- **Vhost symlink guard**: the web server user is in every tenant group, so every serving server block of the shared vhost template (web and SSL, domains and subdomains) renders `disable_symlinks if_not_owner from=<cleaned tenant home>`; suspended vhosts use the suspended page directory as the prefix. Never use `from=$document_root`: the tenant owns the docroot entry and can swap it for a link to another tenant's docroot. nginx's autoindex ignores the directive, so a listing still shows a link target's size and mtime (not its content).
- **Managed release storage**: On dedicated nodes with `tenants.static_release_root`, keep the customer UID and the hard home quota. The agent serializes account changes through the tenant lock. Prepare copies before the nginx lock and reconcile interrupted moves with the two-volume worker. Test a capped home with `PHCTL_TEST_MANAGED=1 PHCTL_TEST_LARGE=1 PHCTL_TEST_STATIC_NODE=1` on the panel integration runner.
- **Static sites**: `internal/sites` orders the work, `sitefs` (in the file worker, as the tenant) is the only code that writes below `<home>/sites`, and the web provisioner owns the rules files in `/etc/phpanel/static`. Never unpack an archive or switch a link as root. Text from `pidgin.toml` reaches nginx only through `renderStaticRules`. Lock order: tenant lock, site lock, nginx config lock. Every `nginx -t` and reload goes through `nginx.ValidateNode`/`ReloadNode`, which put back missing rules files first.
- **nginx HTTP/2 form**: never write `http2 on;` or a `listen ... http2` parameter by hand. Every TLS server block (tenant, subdomain, suspended, MTA-STS) renders its listen lines through `nginx.TLSListen` with the form `nginx.DetectHTTP2Syntax` picks from `nginx -v` after host bootstrap, even without a detected platform. The directive needs nginx 1.25.1 or newer; Ubuntu 24.04 ships 1.24.0. An unreadable version uses the compatible listen parameter, never an OS-based version guess.
- **Tenant listen addresses**: every tenant server block (domain, subdomain, static redirect, suspended) takes its listen addresses from `accountListens`, which adds the account's dedicated addresses to the wildcard listens and marks only the default domain `default_server`. Never write a bare `listen 80;` in a tenant block: the account would stop answering on its dedicated address.
- **TLS vhost rewrites share the web renderer**: the web provisioner and both SSL rewrite paths (custom certificate, ACME) render domain vhosts only through `nginx.RenderVHostWithDirs` with the same `nginx.VHostDirs`; protected directories and error pages come from `planProtectedDirectories`/`planErrorPages`, which the web provisioner also writes their files from. Never render a TLS vhost without them: the SSL pass runs after web, so its output is what nginx serves, and a divergent render drops `auth_basic` over HTTPS and flips the vhost (and reloads nginx) every pass. Vhost and error page writes go through `provisioner.WriteFileIfChanged`, htpasswd files through `provisioner.WriteGroupFileIfChanged` (`0640` in the tenant group, which holds the web server user and no other tenant, in a `0750` directory) and certificate pairs through `provisioner.InstallCertPair` (one `live` link switch); reload only on a real change.
- **Protected location handlers**: a `^~` protected prefix bypasses server-level regex locations. Nest the shared `requestHandlers` template inside it so PHP execution, dotfile denial and hotlink rules still apply while inheriting authentication. Exact protected paths need equivalent handling because they bypass regex matching too. Certificate paths always come from the renderer's `CertDir`.
- **RHEL docroot relabel**: `applyRHELSELinuxContexts` opens every tenant docroot from the home through `tenantfs` (a link at any component refuses the pass before any `chcon`) and hands it to `chcon -h -R -P` as the child's fd 3 with the operand `/proc/self/fd/3/.`. Never pass a tenant path to `chcon`, `restorecon` or any other root tool: the kernel resolves links in every directory on the way to it. Agent-owned trees (domlogs, error pages) are labelled by path with the same flags.
- **Tenant nginx logs live outside the home**: nginx's root master opens every `access_log`/`error_log` path on reload, so vhosts write to `/var/log/phpanel/domlogs/<username>/` (`internal/domlogs`: agent-owned, tenant group, `0750`, created through `O_NOFOLLOW` descriptors), never `<home>/logs`. Only tenant-written logs (`php-fpm.log`, `provisioner.PHPFPMLogPath`) stay in the home. Web and SSL render log paths from the same `domlogsDir`; SSL refuses a TLS vhost rewrite until `domlogs.RequireTenantDir` passes. Domlogs checks every ancestor's ownership and permissions (a root-owned ancestor may be group-writable only by a system group below the tenant GID floor, as Ubuntu's `root:syslog 0775` `/var/log` is) and rejects unsafe existing entries; the systemd unit grants the new tree write access with `LogsDirectory`. Suspended subdomains must migrate too. Logrotate `su` matches each directory (root for domlogs, the tenant for the home). Every root read of a tenant log (LogService, usage reporters) goes through `files.OpenConfinedRegular` (no symlink, no FIFO block, regular file only) and a bounded read.
- **Knot configuration transactions**: all provisioner `conf-begin`/mutation/commit sequences run inside `withConfLock` on the shared Knot provisioner, with each transaction opened by `confTxnLocked`. Its cancellable lock covers DNS RPCs and concurrent tenants; error cleanup uses a bounded context independent of caller cancellation and reports abort failures. Zone deletion holds that lock from its existence probe through purge and configuration removal. Code that reads, diffs and then commits (cluster apply, finalize, secondary purge, binding an existing zone's template, the DNS cluster role checks before a zone write) takes the lock once and checks under it; never take `withConfLock` while holding it. Knot 3.4.6 leaves a configuration transaction open and unabortable ("requested resource is busy") after a commit fails reference validation, until knotd restarts: never commit a removal of an object that a zone or another object still references. Freeze cleanup also uses a bounded context independent of caller cancellation. Knot refuses a configuration transaction beside any zone transaction, and two transactions on one zone ("too many transactions"), so the lock is the process-wide `knotctl.Transactions` gate: every `zone-begin` through commit or abort (record sync, SOA seeding and migration, the ACME DNS-01 solver) takes its zone slot with `Zone`. Never acquire `Conf` while holding a zone slot, or acquire a zone slot while holding `Conf`. Open every zone transaction with `knotctl.BeginZone`: a begin knotc did not answer (caller cancellation) is aborted, and a busy zone the `stale` check accepts (`Provisioner.agentZone`: tenant and agent-owned cluster zones, never operator zones) loses its stale transaction and is begun once more. `AbortStaleZoneTransactions` runs before host bootstrap under `Conf`, using tenant and cluster ownership before the applier exists, and `confTxnLocked` runs the same sweep when conf-begin answers "too many transactions", then begins once more; a conf-begin knotc did not answer is aborted on the bounded cleanup context. Failed zone mutations and commits call `knotctl.AbortZone` before releasing the slot; it has an independent cleanup timeout and its errors must be reported. knotc prints errors on stdout; report failures with `knotctl.Output`, except secret writes and configuration commits, which can echo TSIG secrets and must omit both output streams.
- **DNS trailing dots**: Knot DNS uses FQDN with trailing dots. The knot provisioner handles this, but be careful in tests.
- **Knot record data is zone file syntax**: `knotc zone-set` feeds the data argument to Knot's zone file scanner, so an unquoted `;` starts a comment, a parenthesis groups lines and blanks split character strings. CAA data goes through `parseCAA`, which refuses anything the scanner would read differently, and is compared and written in `caaRecord.String()` form, which is how `zone-read` prints it. Check a new record type against real Knot with `scripts/knot-lab/run.sh` before trusting a mock's zone-read output.
- **Provisioner ordering**: Orchestrator enforces: system → cron → runtime → web → dns → ssl → db → mail. Don't change without understanding dependencies.
- **Tenant identity floor**: tenant usernames are untrusted. `platform.ValidateUsername` holds the single reserved-name list (plus `systemd-`/`_` prefixes); `platform.ValidateAccountName` is the charset-only check for the web server user and for teardown of agent-owned paths. Tenant creation forces a private group with `useradd -U` unless a validated tenant-range group is supplied, and passes `-G ""` to suppress host default supplementary groups. Web-server membership is only into tenant groups, never the reverse. Every uid/gid a tenant account resolves to must pass `platform.CheckTenantIDs` (`UID_MIN`/`GID_MIN` from `/etc/login.defs`, default 1000): system, cron, runtime, `phpanel-cgexec`, the file worker, `tenantcmd`, and app installs all check it. wp-cli, git and app setup scripts run only through `tenantcmd.RunAsTenant`, whose `tenantcmd.Tenant` only `tenantcmd.Resolver` (reserved names plus the floor) can produce. The system stage proves an existing account is managed before provisioning, suspending, resuming, or deleting it; when it fails during provision or resume, the orchestrator skips cron, runtime, web, ssl, and mail for that tenant (`accountStages`). Reserved names are gated even without a system stage. Nginx checks both IDs before preparing logs or logrotate; `platform.ErrUnsafeTenantIdentity` from any apply stage gates later account stages, so failed web-only identity resolution also blocks SSL and mail. Suspend clears unverified IDs so nginx can withdraw service without granting access or rotating host-account logs. Reverse teardown uses `system.VerifyDeprovision` before mail touches a home; confirmed missing accounts never reach `userdel`, and cleanup never removes a recycled UID's firewall rule.
- **Migration staging cleanup**: discard and sweep retain known slots until directory removal succeeds. Pending removal is terminal for reads and acquisition; failed cleanup is retried by discard or sweep. Claim removal under the map and slot locks, release both for filesystem I/O, and never forget a slot on a removal error.
- **cPanel document roots**: `MigrationService.ApplyData` opens the root-only staging archive separately for each document root and streams it to `internal/files` (`--file-op extract-cpanel-docroot`). A root worker launch requires UID/GID at or above the tenant id floor and below 4294967295, and a supported privilege drop. `internal/cpanelarchive` matches raw entry names before cleaning, confines writes through `os.Root`, validates gzip through EOF, and replaces regular files by rename for retries over read-only files. Worker stdout carries JSON; stderr carries diagnostics.
- **File manager paths**: worker path walks use `tenantfs.OpenRootForLookup` so traversal does not require read access to every directory. Linux chmod uses a confined `O_PATH` handle and changes its inode through procfs. Keep parent components after directory links in returned paths and extraction destinations. Archive exclusions name only the active output and destination, never a filename prefix.
- **File manager uploads**: `FileService.Write` frames the upload on the write worker's stdin (`internal/files/upload.go`: uvarint-length chunks, a zero length ends the upload). The worker renames a synced temporary file over the target only after that end frame, so input that stops early for any reason leaves the original intact; anything that drives the `write` worker op must frame its input the same way. Cancellation, receive errors and panics close the worker's input and start a bounded kill grace period, so the worker can remove its own temporary file. A forcibly killed worker can leave a temporary file for manual cleanup; uploads never sweep by filename or age, which cannot prove a file is disposable. Every worker the agent starts is reaped on every exit path, and its stderr is drained concurrently into a bounded buffer. `WorkerClient.Write` reaps independently of chunk reception; its chunk callback must honor its supplied context and return `context.Cause` on cancellation. The gRPC adapter receives in one goroutine so worker exit releases an idle handler; receive panics are forwarded to the handler's recovery interceptor.
- **Root writes into tenant homes**: the tenant owns every entry below its home and can swap any of them for a symlink or a FIFO at any time, while the agent runs as root. Every root-phase write there goes through `internal/tenantfs`: open the tenant home (the only path resolved by name), walk down with `OpenPath`/`EnsurePath` (one entry at a time, `O_NOFOLLOW|O_DIRECTORY|O_NONBLOCK`), write files with `ReplaceFile` (`O_EXCL` temp file, mode and owner through its descriptor, `renameat`), open or create lock and marker files with `OpenOrCreate` (hand one to the tenant only when it reports `created`), hand directories to the tenant with `Chmod`/`EnsureOwner`, and remove with `Remove`/`RemoveAll`/`RemoveEmptyDir`. Every `internal/dav` package follows this: directories below the home are reached with `store.OpenTenantDir` (read) or `store.EnsureTenantDir` (create and reconcile to 0700 and the tenant), collections with `store.OpenCollections`/`store.SeedCollection`, and `store.Seq`, the recipient history, the draft ref index, draft blobs and snapshot walks only lock, read, append, replace and remove relative to those handles. The legacy Maildir migration (`internal/mail/migrate`) requires empty agent-private staging, copies through its held handle with size-bounded cancellable reads, publishes merged files exclusively with `LinkTo`, and checks directory identities and mailbox ancestry with `tenantfs.SameFile` before retiring legacy data; canceled partial merges converge on retry. `unblock-maildir-migrating` holds each mailbox open from archive to removal, bounds reads to the opened file size, and adds files with `ReplaceOptions{Exclusive, ModTime}` (private 0700 staging, linked in only where the name is free, nanosecond times set through the descriptor). Before removal it verifies directory identities and both completed copies; changed mail stays available for retry, and tenant mail writers must be stopped during recovery. Never `os.MkdirAll`, `os.Chown`, `os.WriteFile`, `os.Remove(All)` or `filepath.WalkDir` a tenant path as root, never chown an existing file in place (a tenant can hard-link any inode after the check), and never use `os.Root` instead: it follows symlinks that stay inside the root and its directory open blocks on a FIFO. Bulk content from a root-only source never goes through root: cPanel document roots, mailbox imports and backup restores stream to the file worker (`--file-op extract-cpanel-docroot`, `import-maildir`, `restore-home`, `restore-paths`), which writes the home as the tenant (mailbox imports get the opened Maildir as fd 3 and a limits line before the archive; `mail.ArchiveLimitsFor` derives them from the tenant quota); restic only ever restores into a root-only directory under the backup stage, and `files.StreamTree` carries that tree to the worker. Granular placement holds `store.TenantLocks()` while rechecking the tenant account, UID/GID and overwrite suspension through the worker call. Whole-home restores run `check-restore-home` as the tenant before dropping databases, and cleanup makes directories accessible as the tenant so read-only snapshot modes do not block retries. Archives go into a tenant tree through `apps.Extract`; the HTTP-01 solver takes `solver.Webroot{Base, Dir}` with Base the tenant home or an agent-owned directory, and tenant domains build it only with `solver.TenantWebroot`, which resolves the docroot with `provisioner.ResolveDocumentRoot`.
- **Root reads of tenant homes**: a root tool that walks a tenant home by path follows any directory the tenant swaps for a symlink mid-walk. `restic backup` therefore runs only through the backup source view (`backup.SourceViewFlag`, dispatched first in `main`): a private mount namespace with the home bound read-only and `nosymfollow`, verified with `statfs` before restic is executed. Restore, browse, stats and dump read only the repository and run restic directly. A new root reader of a tenant tree uses `tenantfs` descriptors or this view, never plain paths.
- **Database clients drop privilege**: every tenant-facing `mariadb` / `psql` / `mariadb-dump` / `pg_dump` / `pg_restore` invocation goes through `tenantcmd.Run` with the tenant's own uid/gid, because both clients act on meta-commands read from their input (`\copy`, `\i`, `\!`; `system`, `source`) and the SQL comes from a tenant, from a migrated cPanel account, or from the tenant's own object names inside a dump. A root agent that cannot resolve the account refuses the client rather than running it as root; resolve accounts with `tenantcmd.LookupAccount`, which never returns a nil credential under root. The `mariadb` client that reads tenant SQL gets `--sandbox` when `mariadb --no-defaults --help` lists it (`databases.mariadbClientArgs`); Ubuntu 24.04's 10.11.7 lacks it. Database client environments come from `tenantcmd.DatabaseEnv`: only `PATH`, locale/time-zone settings, and the current database password; never the agent's configuration secrets or other database credentials. Backups (`internal/backup`) dump and reload as the tenant with the database's own login from desired state; only DROP/CREATE DATABASE (and PostgreSQL's revoke of `PUBLIC`'s database rights, which the provisioner also reapplies every pass) runs privileged, with SQL built from validated names. MariaDB reloads use `--binary-mode`; PostgreSQL dumps are custom format and reload through `pg_restore`, never psql; a restore checks every database and logs in as the tenant before dropping any. PostgreSQL archive listing, filtered-list preparation and full offline archive decoding also precede every drop. Client diagnostics never enter errors or progress events because they may quote secrets or private rows. The db engines' superuser DDL goes to the client on stdin (`platform.InputExecutor`), never argv, because it can carry passwords and `/proc/<pid>/cmdline` is world-readable; its errors keep only the error code. `ImportMigratedDatabase` runs on a PostgreSQL cluster member (db-only profile, no tenant accounts), so psql runs as `tenantcmd.ClusterImportAccount` (`phpanel-dbimport`, created by host bootstrap on members and reserved for tenants in `platform.ValidateUsername`), never root or `postgres`, in psql restricted mode (`\restrict`, psql 13.22/14.19/15.14/16.10/17.6/18+), with a fresh agent-minted key even for already-wrapped dumps, behind a guard that uses a local catalog-only search path and refuses a login able to reach server programs or files, including direct or inherited `CREATEROLE`. MariaDB tenant logins hold no grant on `performance_schema`, which shows every session's statements; the slow-query view reads its digests with the agent's own access (`queryMariaDBAsAgent`), from agent-built SQL filtered to the tenant's schema.
- **Panel peer identity**: in registered mode every non-bootstrap RPC, unary and stream, requires the verified client leaf to be the panel's own certificate (CN `phpanel-core` plus explicit ClientAuth EKU; `panelClientCommonName` in `internal/server/interceptors.go`). A CA-signed chain is not enough: agent leaves share the CA and carry ClientAuth for the control channel. Any new caller of the agent's gRPC port must present the panel leaf; tests that simulate a registered peer need a panel-identity leaf, not an arbitrary CA-signed one. `BootstrapService` checks the same identity itself (bootstrap TLS verifies nothing): the leaf must chain to the CA matching `bootstrap.core_ca_fingerprint`. `Finalize` carries no token, so it requires a prior successful `Initiate` on the same transport connection (tracked by `bootstrapStatsHandler`) and verifies `signed_cert` (chains to `ca_cert`, agent's own key, CN == `agent_id`) before any write; both RPCs return `FailedPrecondition` once the CertStore is registered. Missing bootstrap configuration returns `Internal`, since the panel interprets `Initiate` with `FailedPrecondition` as already registered. Finalize verifies both server/client certificate usages and the disk key, then writes the CA and agent ID before atomically publishing `agent-cert.pem` last; startup requires regular identity files. A reconnect requires a fresh Initiate; an unregistered restart also regenerates the key and requires a fresh CSR. Failed Finalize calls remain retryable on the authorized connection.
- **Desired-state writes**: the whole desired state is one bbolt value that many packages read. Hold `store.TenantLocks()` for a tenant from the read of its desired state until its result is persisted (ApplyChange, SyncState, BackupTenant/RestoreTenant, the database entry points and the drift reconciler, one tenant at a time, all do), and persist with `orchestrator.SaveTenantDesiredState`, `CommitTenantDesiredState` (success: also releases the tenant's dropped database admissions) or `SaveSyncedDesiredState` for `SyncState`. Each re-reads and replaces only the held tenants in one bbolt transaction (`state.Store.Transact`). `SaveDesiredState` is a blind overwrite for test fixtures. `LockAll` takes multiple tenants in sorted order; never take a second tenant lock while holding one, and never do slow work inside `Transact`.
- **Secret handling**: Passwords in `TenantInfo` are transient (used for CREATE, discarded). State store encrypts secrets with AES-256-GCM under a data key wrapped by a KEK derived from the state key file (`state.key_path`, 32 random bytes, created once with O_EXCL + link, never rotated). `run` builds the one encryptor through `openStateEncryptor` before identity setup; `state.NewEncryptor` migrates the legacy agent-key + machine-id wrapping in one bbolt transaction, keeps that legacy record for rollbacks, and never replaces a data key or key file it cannot open (`ErrStateKeyMissing`, `ErrStateKeyMismatch`, `ErrLegacyKeyLost`). After migration, failure keeps the agent running, emits `state_key_unavailable`, and withholds Redis from app installs. An incomplete legacy migration (`ErrLegacyMigrationPending`) pauses startup in `waitForLegacyMigration` and retries every 30 seconds; the process stays alive to avoid automatic rollback, and `loadAgentKey` also refuses identity setup until migration succeeds. Key publication and reuse sync the file and its directory ancestry before committing a wrapping. The daemon and operator tool share `ValidateStateKeyPath`, including filesystem aliases. `phpanel-agent-tool reset-state-key --discard-secrets` (`state.ResetLostDataKey`) is the only path that drops a data key, and only for `ErrLegacyKeyLost`; a new sealed-secret owner must export a discard function and add it to that command. Never derive state keys from rotating identity material.
- **CSM fragments**: CSM decodes YAML strictly, so an unknown key in `10-phpanel-runtime.yaml` stops the daemon. Render only keys CSM 4.3.0 knows, or gate newer ones on `csm capabilities`. Across `conf.d`, sequences append to the main config and scalars override it; never render `firewall.enabled: false` or another scalar that would undo an operator setting. The fragment holds the admin token and is written `0600`. Re-signing goes through `rehashCSMFragments`: exit 4 from `csm rehash --fragment` means changes outside the agent fragments and must stop the restart. Managed writes record `.pending` sidecars before publication. Keep them until validation, rehash and service reconciliation succeed; retries must re-render the files and repeat those checks. A failed full rehash also stops service actions. A change enables and restarts CSM (restart starts a stopped unit, so a first install starts it once); `csm baseline` follows, because it is a request to the running daemon. `auto_response` blocks (firewall on, `dry_run: false`) only when `csm_config.infra_ips` lists an address beyond the panel and control hosts the agent adds, since CSM blocks every SSH login from outside `infra_ips`; otherwise the fragment renders visibility mode and warns. The exemption must contain a usable unicast address; private networks count, but loopback, unspecified and multicast entries do not. Normalize mapped IPv4 prefixes before comparing or checking `/0`; mapped prefixes shorter than `/96` are rejected. Resolve panel/control hostnames within one five-second deadline; failed or empty resolution keeps auto-response in dry run. Invalid or `/0` entries fail CSM bootstrap. A database cluster member turns CSM's firewall on only with `firewall.protocol_allow.v1` and every other member's address from the agent's etcd config (`csmVRRPPeers`); without both, keepalived's VRRP would be dropped and the VIP split. Peer discovery validates the complete etcd membership and canonical self endpoint before returning addresses. Keep verified peer rules in visibility mode, since the operator may enable the firewall independently. If discovery or capability probing later fails, refuse to replace a member fragment that already enables the firewall or declares VRRP; retry after the prerequisites recover.
- **Binary version**: Injected via ldflags at build time (`-X main.version`, `-X main.buildHash`, `-X main.buildTime`). `main.version` comes from `phpanel_build_version` in `deployments/packaging/binaries.sh` for both Make and CI: a clean release-tag build reports its package version (`1.0.0~rc.1`), which is what update pins compare against. `CI_COMMIT_TAG` selects the version in a tag pipeline, including when several tags share a commit.

DAV history reconciliation takes the recipient recorder's sidecar flock before
opening or creating the history file and holds it through the ownership handoff.
Call `store.EnsureRecipientHistory` before taking the recorder's lock, never
while holding it; provisioning and recording must serialize on the same file.

Whole-tenant and granular restore materialization share
`backupcfg.WithRestoreStage`. Hold admission from the free-space check until
restic exits. Granular restore size checks stream the snapshot listing.
DAV credential cache versions track desired hashes and the published
`/etc/phpanel/mail/passwd` inode, size and modification time. Replacing that
file invalidates credentials cached during a partial provisioning failure.

## Documentation

mdBook docs live in `docs/book/src/` and are built by the `pages` CI job.

**When code changes affect user-facing behavior, configuration, gRPC services, provisioners, or security, update the corresponding docs in `docs/book/src/`.**

## CI

GitLab CI defines the pipeline stages in `.gitlab-ci.yml`. GitHub hosts a
read-only mirror.

- Main pushes and `v*` tags run the Go and shell checks. Merge requests select Go
  and shell checks by changed paths. The `test` job also runs the documentation
  drift tests (`internal/docs`) for changes to the docs tree, this guide or
  `CONTRIBUTING.md`. The packaging tests check these rules against the CI config.
- The packaging tests use `go list -test` to check resolved embedded files
  against `.go_changes`, including test fixtures and both static Linux release
  architectures. Keep that target list aligned with the CI build targets.
- A tag fails `release:notes` without a `CHANGELOG.md` section for it. Tags
  publish signed package checksums and rebuild the signed apt repository
  (`scripts/publish-apt-repo.sh`, `scripts/build-apt-repo.sh`);
  `scripts/test-apt-repo.sh` is its test harness.
- Shell script, packaging or CI changes select the shell regression job, which
  runs in Alpine with Bash, coreutils and diffutils.
- `deploy:github` publishes the filtered public history. Outside pull requests
  are applied on GitLab. Add the contributor's public identity to
  `ci/github-mirror/identities.txt` in the same merge request to preserve authorship.
- `release:github` verifies the registry manifest against the bundled PH Panel
  release key before using its filenames. The job checks each asset digest,
  scans the notes and package contents with the mirror denylist, then uploads
  the assets before publishing the release. Retries reuse matching uploads.

## Config

Example: `configs/agent.example.yaml`. Runtime definitions: `configs/runtimes/`.
Loaded via koanf (YAML + env overlay). Validated in `internal/config/`.
