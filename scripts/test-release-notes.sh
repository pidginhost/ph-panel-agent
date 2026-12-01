#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
notes="$ROOT_DIR/scripts/release-notes.sh"

cat >"$tmp/CHANGELOG.md" <<'MD'
# Changelog

## [Unreleased]

### Fixed

- Unreleased entry.

## [1.0.0] - 2026-12-01

### Added

- Final entry.

## [1.0.0-rc.1] - 2026-11-10

### Added

- Candidate entry.

## [0.9.0] - 2026-10-01

## [0.8.0] - 2026-09-01

- Oldest entry.

[1.0.0]: https://example.com/1.0.0
[0.8.0]: https://example.com/0.8.0
MD

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

got="$(bash "$notes" v1.0.0 "$tmp/CHANGELOG.md")"
[[ "$got" == $'### Added\n\n- Final entry.' ]] || fail "release section: $got"

got="$(bash "$notes" v1.0.0-rc.1 "$tmp/CHANGELOG.md")"
[[ "$got" == $'### Added\n\n- Candidate entry.' ]] || fail "prerelease section: $got"

got="$(bash "$notes" v0.8.0 "$tmp/CHANGELOG.md")"
[[ "$got" == '- Oldest entry.' ]] || fail "last section keeps link definitions out: $got"

if bash "$notes" v0.9.0 "$tmp/CHANGELOG.md" >/dev/null 2>&1; then
  fail "empty section must fail"
fi
if bash "$notes" v2.0.0 "$tmp/CHANGELOG.md" >/dev/null 2>&1; then
  fail "missing section must fail"
fi
if bash "$notes" v1.0 "$tmp/CHANGELOG.md" >/dev/null 2>&1; then
  fail "a version prefix must not match a longer version"
fi

echo "release notes tests passed"
