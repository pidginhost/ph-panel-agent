# Contributing to the PH Panel agent

## Development Environment

**Requirements:**
- Go 1.27.0+
- `make`
- `buf` (`make tools` installs the pinned version)
- `golangci-lint`, `gosec`, `govulncheck` (also installed by `make tools`)
- Linux host or VM for full integration — the agent's nsjail runtime
  and nftables paths are Linux-only. macOS builds succeed with
  `DirectLauncher` stubs in place of nsjail.

The panel workspace looks for the agent in a sibling directory named `phpanel-server-agent`.

```bash
git clone https://github.com/pidginhost/ph-panel-agent.git phpanel-server-agent
cd phpanel-server-agent
make tools        # install pinned lint/sec/vuln binaries
make build        # native binary at bin/phpanel-agent
make build-linux  # static linux amd64 at dist/
```

**Run tests:**
```bash
make test         # go test -v -race -count=1 ./...
```

**Lint and security scans:**
```bash
make fmt-check    # must be clean
make lint         # golangci-lint
make sec          # gosec
make vuln         # govulncheck
```

**Run everything before pushing:**
```bash
make ci           # fmt-check -> vet -> lint -> sec -> vuln -> test -> build
```

Proto changes require `make proto` (invokes `buf generate`). Never hand-edit generated files under `gen/proto/`.

## Code Style

See [`AGENTS.md`](AGENTS.md) for the full set of rules. Highlights:

- Production-grade code; no hacks, no TODOs covering gaps.
- TDD for every feature and bug fix. Tests must make real assertions, not just exercise the function.
- Wrap errors with `fmt.Errorf("context: %w", err)`.
- Structured logging via `log/slog`. No `fmt.Println`, no `log.Fatal` in runtime code.
- Comments explain WHY, not WHAT. No PR-era references in source ("added for the X flow").
- Plain ASCII in docs and commit messages. No AI-sounding phrases.

## Testing

Tests run without external services — the platform executor is mocked via the `platform.Executor` interface, and every provisioner has unit-test coverage. The race detector is always on.

```bash
make test                          # full suite
go test -race -run TestFoo ./internal/somepkg/
```

## Commit Message Format

Use [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <short description>

[optional body — explain *why*, not *what*]
```

Types: `feat`, `fix`, `docs`, `refactor`, `test`, `chore`, `build`, `ci`, `style`.

Examples:
```
feat(control): host load metrics in heartbeat
fix(provisioning): clean up ListResources API issues found on review
docs(security): cross-link bootstrap walkthrough
```

No `Co-Authored-By` trailers.

Every behavioural change updates [`CHANGELOG.md`](CHANGELOG.md) and any affected docs **in the same commit**.

## Contributing from GitHub

The GitHub repository mirrors our internal repository. Open issues and pull requests there as usual. A maintainer reviews each pull request, lands it internally with your authorship kept, and closes it once the change reaches the mirror.

## Developer Certificate of Origin

Every commit in a pull request must be signed off under the [Developer Certificate of Origin 1.1](https://developercertificate.org/). By signing off, you certify your right to submit the contribution under the project's AGPL-3.0-or-later license and acknowledge the public, permanent record of your sign-off.

Add it with `git commit -s`, which appends:

```
Signed-off-by: Your Name <you@example.com>
```

Use the same name and email as your commit author identity. If you omitted the sign-off on your latest commit, run `git commit --amend --no-edit --signoff`. For an earlier commit, mark it for editing during an interactive rebase and amend it the same way. Each author must sign off their own commits before merge.

## Merge Request Process

1. Branch from `main`.
2. Make your changes with tests.
3. `make ci` must pass locally before pushing.
4. Open a merge request with a clear description of what and why.
5. Wait for review — at least one approval required before merge.
6. Squash on merge if the branch history is noisy.

## Reporting Bugs

Open a GitHub issue with:
- Agent version (`phpanel-agent --version`)
- Host OS and kernel version
- Steps to reproduce
- Expected vs. actual behaviour
- Relevant log output (redact secrets, hostnames, IPs if needed)
