# AGENTS.md

Engineering principles and rules for working on this project. **Read this at the start of every task.**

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
- Run `make ci` (fmt-check → vet → lint → test → build) before every commit. Green is the only acceptable state.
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
- Update `CLAUDE.md` when commands, architecture, or development workflow change.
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

## Quick reference

| Command | When |
|---|---|
| `make test` | After every change, before every commit |
| `make lint` | Before every commit |
| `make ci` | Before every commit (runs all of the above plus build) |
| `make proto` | After editing any `.proto` file |
| `make fmt` | Automatic on save preferred; manually before commit if needed |

## Working order for any feature

1. Understand the requirement end-to-end. Write it down if it's non-trivial.
2. Plan the full implementation: code paths, tests, docs, migration impact.
3. Write tests that describe the desired behaviour. They should fail.
4. Implement until tests pass.
5. Run `make ci`. Fix anything it surfaces.
6. Update docs.
7. Review the diff as if you were the reviewer.
8. Commit with a focused message explaining *why*, not *what*.
