# Development

## Prerequisites

- **Go 1.27.0+**
- **buf** — protobuf code generation
- **golangci-lint v2** — linting
- **goimports** — import ordering

Install all dev tools:

```bash
make tools
```

## Build

```bash
make build          # Native binaries → bin/phpanel-agent and bin/phpanel-agent-tool
make build-linux    # Static Linux amd64 → dist/
make build-all      # Linux amd64 + arm64 static binaries
```

Version information is injected via ldflags at build time (`-X main.version`, `-X main.buildHash`, `-X main.buildTime`).

## Test

```bash
make test                                     # All tests with race detector
go test -v -race -run TestFoo ./internal/pkg/ # Single test
```

The mailbox quota tests use temporary storage and a mock command executor.
They check that the mail provisioner receives the requested limit and that
the published Dovecot row changes only for the selected mailbox.

The packaging tests check that CI runs for embedded asset changes. They use
Go's resolved file lists for the current race-enabled test configuration and
the static Linux amd64 and arm64 builds. This includes nested directories and test-only
embeds. When adding assets outside the existing CI patterns, extend
`.go_changes` in `.gitlab-ci.yml`. Keep the guard's target list aligned with
the release architectures.

Run the shell regression tests without Go or live host services:

```bash
bash scripts/test-package-hooks.sh
bash scripts/test-update-rollback-smoke.sh
bash scripts/test-mail-smoke.sh
```

The package tests cover private permissions, hot-patch staging isolation,
failed replacements and retries. On Linux they also replace each runtime
binary while it is executing. CI runs these tests in Alpine with Bash,
coreutils and diffutils on every main push and version tag. On merge requests,
shell scripts, packaging files or CI changes select the job. The Go packaging
tests also check the workflow rule order and the rules for each validation job.

Live distro smoke tests are opt-in because they mutate host services:

```bash
sudo phpanel-agent --validate-bootstrap --config /etc/phpanel/agent.yaml
sudo PHPANEL_CRON_E2E=1 go test ./internal/provisioner/cron -run TestCronProvisionerLiveE2E -count=1
sudo PHPANEL_NSJAIL_E2E=1 go test ./internal/provisioner/runtime -run TestNsjailIsolationE2E -count=1
sudo PHPANEL_MAIL_E2E=1 go test ./internal/provisioner/mail -run TestMailProvisionerLiveDeliveryE2E -count=1
scripts/smoke-test-mail.sh <mail-host> __smoketest@example.com <password>
PHPANEL_BACKUP_S3_E2E=1 \
  PHPANEL_BACKUP_S3_REPO=s3:http://127.0.0.1:9000/phpanel-e2e/restic-$(date +%s) \
  PHPANEL_BACKUP_S3_ENDPOINT=http://127.0.0.1:9000 \
  PHPANEL_BACKUP_S3_BUCKET=phpanel-e2e \
  PHPANEL_BACKUP_S3_ACCESS_KEY=minioadmin \
  PHPANEL_BACKUP_S3_SECRET_KEY=minioadmin \
  PHPANEL_BACKUP_S3_RESTIC_PASSWORD=test-passphrase \
  go test ./internal/backup -run TestResticS3E2E -count=1
sudo PHPANEL_BACKUP_DB_E2E=1 go test ./internal/backup -run 'TestRestore.*E2E' -count=1
sudo PHPANEL_BACKUP_VIEW_E2E=1 go test ./internal/backup -run 'Live$' -count=1
```

The backup source view test needs restic, `useradd` and a writable `/home`.
It creates an account and a root-only directory, then runs a tenant process
that swaps a directory in the home for a link to that directory while
backups run, and fails if any snapshot holds a root-only file.

Run them only on disposable validation hosts. The 1.0 release matrix is
Ubuntu 26.04, Ubuntu 24.04, and Debian 13. The bootstrap validator rejects
other distros, including AlmaLinux 10, for first-release evidence.
The bootstrap validator checks
the converged package repositories, installed package prerequisites, cron service,
quota enforcement, the nftables tenant listener rule, live and persistent kernel link protection
(`fs.protected_hardlinks` and `fs.protected_symlinks` both 1, with no effective
sysctl configuration overrides), mail host config, nsjail binary/profiles, PHP
runtime binaries, and package-manager visibility for pinned agent updates.
PHP versions are required when all their packages are installed or offered by
configured package sources. Other PHP versions are noted by the runtime check;
at least one must be usable. Node and Python packages declared for the host's
platform remain required even when a package source does not offer them.
Quota validation reads `LC_ALL=C quotaon -p -u -v` output. Active quotas may
return a nonzero exit code; accounting without enforcement does not pass.
Mail validation requires active, nonempty storage settings in the managed
Dovecot fragment. Comments and empty assignments do not count.
The cron test requires a running cron daemon, `useradd`, and writable
`/etc/cron.d` plus `/home`;
the nsjail test requirements are listed in [Security](security.md). The
mail test requires a bootstrapped Postfix/Dovecot node with `/etc/phpanel/mail`
as the active virtual map directory, then provisions a disposable mailbox and
sends one local message through `sendmail`. `scripts/smoke-test-mail.sh`
checks the externally reachable SMTP and IMAP path against an existing
disposable mailbox.

The cPanel database import regression needs Linux root, a local MariaDB server,
and a disposable database login with access to its database. Set
`PHPANEL_DB_E2E_TENANT_UID` and `PHPANEL_DB_E2E_TENANT_GID` to an unprivileged
tenant account, and set `PHPANEL_DB_E2E_DATABASE`, `PHPANEL_DB_E2E_USERNAME`,
and `PHPANEL_DB_E2E_PASSWORD` for the disposable database. Run it on a test
host only:

```bash
PHPANEL_DB_E2E=1 go test -race ./internal/databases -run TestImportCpanelDumpCannotRunCommandsAsRootE2E -count=1
```

The test checks the privilege drop by executing a command that can write a
tenant marker but cannot write a root-only marker. When MariaDB supports
sandboxing, it tests sandbox refusal separately and disables sandboxing only
for the privilege-drop control. Both checks use the real import client.

The Sieve sender regression uses the same `PHPANEL_MAIL_E2E` opt-in:

```bash
PHPANEL_MAIL_E2E=1 go test -race ./internal/host -run TestSieveEnvelopeSendersLiveE2E -count=1
```

It requires Dovecot 2.3 or 2.4 and `sieve-test`. It executes real Sieve actions
with temporary config and captures their outgoing envelope senders. It checks
vacation aliases, forged original recipients, inherited user email settings,
notifications and redirects. It changes no daemon config and queues no mail.

backup S3 test requires `restic` plus a pre-created disposable bucket on
MinIO or another S3-compatible service. The backup DB restore tests use a
local restic repository and require `restic`, MariaDB socket-root access,
and `sudo -u postgres` access to PostgreSQL; set
`PHPANEL_BACKUP_MARIADB_E2E=1` or `PHPANEL_BACKUP_POSTGRES_E2E=1` to run
only one engine.

The nginx symlink serving test is also opt-in. On Linux, run it as root with
nginx installed:

```bash
GOWORK=off PHPANEL_TEST_NGINX=/usr/sbin/nginx go test -race ./internal/provisioner/web/nginx -run TestSymlinkGuardWithLiveNginx -count=1
```

It starts a private nginx process on a loopback port, drops that process to an
unprivileged UID with both fixture tenants' groups, and uses only temporary
files. It checks allowed same-owner links and refused foreign file, directory,
and ACME token links, including a document root or ancestor replaced after
nginx starts. It requires no running nginx service and leaves host nginx
configuration untouched.

The static site tests use the same opt-in and need nginx 1.21.1 or newer:

```bash
GOWORK=off PHPANEL_TEST_NGINX=/usr/sbin/nginx go test -race ./internal/provisioner/web/nginx -run 'Static.*WithLiveNginx' -count=1
GOWORK=off PHPANEL_TEST_NGINX=/usr/sbin/nginx go test -race ./internal/sites -run 'TestDeployUnderLoadWithLiveNginx|TestNeighbourUndisturbedByRuleChanges' -count=1
```

The first checks how a static site and its rules are served. The second deploys
with a real nginx master and the real file worker, which runs as two accounts
the test creates, `alice` and `bob`, and removes again:
visitors load pages and their scripts during a hundred deploys, and a neighbour
site is requested while fifty sites change their rules. Both listen on port 80,
so use a disposable Debian or Ubuntu container or VM with nothing on that port.
CI does not run them.

The tests for revisions of static sites use ext4 disks in files of their own,
which they make, mount and remove. Run them as root on a disposable Linux
machine with nginx, `quota` and `e2fsprogs`; they refuse to start where an agent,
a user `alice` or `bob`, or something on port 80 is found:

```bash
PH_TEST_REVISIONS=1 go test -race -count=1 -timeout 12h -run 'Live$' ./internal/sites
PH_TEST_REVISIONS=1 go test -count=1 -timeout 30m -run TestGoingBackTimeLive ./internal/sites
```

They need about 12 GB of disk. Only times without `-race` count. `TestGoingBackTimeLive`
took at worst 33.8 seconds for one call on 8 processors and 36.2 seconds on 2 processors
with 4 GB of memory; the limit is 40. `TestKilledWorkerLive` kills a worker at every step
of each scenario. One scenario after the other takes hours, which the limit of 12 hours
allows for. `-short` kills a worker at each different step only the last time that step is
passed.

All 16 scenarios at the same time took about 13 minutes on 8 processors. For that each
one ran in a network, mount and process namespace of its own (`unshare`), with

- its own copy of the nginx binary, as the lock for port 80 belongs to the binary;
- a private `/etc`, as each makes the users `alice` and `bob`;
- its disks in memory, on a `tmpfs`.

An account of 1,000 sites needs `ulimit -n 65536`.

To split the kill test, run its scenarios one by one. Name them with underscores for
spaces, as in `-run 'TestKilledWorkerLive/^going_back$'`; `scenarios()` in
`revisions_live_linux_test.go` has the names. Only a run of all scenarios also checks that
a worker was killed at every step there is. For parts, add up the lines `killed N times at`
of their logs (`-v`): each step needs one that is not 0.
At least one of the logs must also say `a killed worker left up to N files`, with N above 1.
Parts that need disk quotas are skipped, with the reason, where the kernel has
none, as that of Docker Desktop (`CONFIG_QFMT_V2`). With
`PH_TEST_REVISIONS_QUOTA=1` they fail instead, so use it wherever quotas are
expected.

Without such a machine, use an emulated Debian guest inside a container:

1. A privileged container shares the kernel of the host. Before anything is
   installed in it, run `mount --bind /proc/sys /proc/sys` and
   `mount -o remount,bind,ro /proc/sys` there: `procps` applies its own sysctl
   settings to that kernel otherwise.
2. In that container, with `qemu-system-arm`, `mmdebstrap` and Go, make the root
   file system of Debian with `linux-image-arm64` (the `cloud` kernel has no
   `quota_v2`), `initramfs-tools`, `nginx-light`, `quota`, `e2fsprogs`,
   `iproute2`, `kmod` and `util-linux`. Put it in an ext4 image with
   `mkfs.ext4 -d`, and copy its kernel and initrd out.
3. Add a script as `init=` that mounts `/proc`, `/sys`, `/dev`, `/run` and
   `/tmp`, sets `lo` up, loads `loop`, `quota_v2` and `9pnet_virtio`, mounts a
   9p share, runs a job from it and powers off.
4. Build the test with `CGO_ENABLED=0 go test -c -o sites.test ./internal/sites`
   and put it in the share.
5. Start `qemu-system-aarch64 -machine virt -cpu max -m 2048 -smp 6` with that
   kernel, the image as a snapshot, a second sparse disk of 9 GB and no network.
   The job copies `sites.test` to the second disk, sets `TMPDIR` there and runs
   it with `PH_TEST_REVISIONS=1 PH_TEST_REVISIONS_QUOTA=1
   PH_TEST_REVISIONS_EMULATED=1`. The last one marks times as not counting.

**Testing conventions:**

- Framework: `github.com/stretchr/testify` (`assert` + `require`).
- Table-driven tests with inline mock structs implementing interfaces.
- Race detector is always on (`-race` flag).
- Use `t.TempDir()` for filesystem operations in tests.
- Platform command execution is mocked via the `platform.Executor` interface.
- No external service dependencies by default; tests that need host services
  or S3-compatible storage are opt-in and gated by environment variables.

**CGO note:** The race detector requires CGO. On Alpine Linux:

```bash
apk add gcc musl-dev
CGO_ENABLED=1 go test -race ./...
```

## Lint & format

```bash
make lint           # golangci-lint config verify + run (errcheck, govet, staticcheck, gocritic, misspell, bodyclose, nilerr, unused, ineffassign)
make sec            # gosec
make vuln           # govulncheck
make vet            # go vet
make fmt            # gofmt + goimports
make fmt-check      # Fails if code is not formatted (used in CI)
```

Linter configuration is in `.golangci.yml` (golangci-lint v2 format). `make
lint` and the CI lint job both run `golangci-lint config verify` first,
because v2 drops a config key it does not recognise without reporting it --
a stale v1 key turns its gate off in silence.

## GitHub mirror

The public history starts with the reviewed source snapshot. Later changes,
including merge resolutions and release notes, are checked before publication.
The mirror job runs on protected version tags. Maintainers can also run it on
protected main. A job using older mirror settings must be rerun from a revision
with the current settings.

After the mirror pushes a tag, the release job verifies the signed checksums
with the bundled PH Panel release key. It checks each downloaded asset and
scans the notes, asset names, archive entries and contents for redacted names.
A new GitHub release becomes public after its assets finish uploading.
Retrying the job resumes an interrupted draft. A published download that differs
from the registry copy stops the job. Release candidates are marked
as prereleases.

The mirror redacts internal host names in file contents and messages. When
adding a host pattern, test both a private name and an unrelated identifier
that shares its spelling. A match in a file name blocks publication.
A new pattern that redacts text in the first public snapshot changes every
public commit ID.

Main and release tags update together. If main has diverged or a release tag
has moved on GitHub, publication stops for a maintainer to investigate. Other
GitHub branches and tags are preserved.

## Protobuf

Proto definitions are in `api/proto/agent/v1/`. Generated Go code goes to `gen/proto/agent/v1/`.

```bash
make proto          # cd api/proto && buf generate
```

**Never edit files in `gen/proto/`** — always regenerate with `make proto`.

Uses [buf](https://buf.build/) v2 with config files at `api/proto/buf.yaml` and `api/proto/buf.gen.yaml`.

## Full CI locally

```bash
make ci             # fmt-check → vet → lint → sec → vuln → test → build
```

This runs the same checks as the GitLab CI pipeline.

## Code style

- **Import ordering** (enforced by goimports): stdlib, then external, then local (`github.com/pidginhost/ph-panel-agent/...`).
- **Logging**: `log/slog` with JSON handler. No `log.Fatal` or `fmt.Println` for runtime logging.
- **Error wrapping**: Always wrap errors with context: `fmt.Errorf("operation failed: %w", err)`.
- **Platform abstraction**: Provisioners use `platform.Executor` to run commands, never `os/exec` directly. This enables testing without real system services.

## macOS development

The agent is designed for Linux but supports macOS for development:

- `platform.Detect()` returns nil on macOS — always nil-check before using.
- The runtime provisioner uses `DirectLauncher` instead of `NsjailLauncher` on macOS (checked via `runtime.IsDarwin()`).
- File confinement falls back from `openat2` to standard path validation on macOS.

## Packaging

For untagged builds, CI gives Debian and RPM packages the version
`0.0.0+gitYYYYMMDDhhmmss.<short SHA>`. The timestamp is the commit time
in UTC. CI accepts `Z` or a signed `HH:MM` offset and rejects invalid dates,
seconds outside 00 to 59 and years outside 0001 to 9999 before or after conversion.

```bash
make package-deb    # Build .deb packages (requires dpkg-deb, Linux only)
make clean          # Remove bin/, dist/
```
