#!/usr/bin/env bash
set -euo pipefail

PACKAGE="phpanel-agent"
TARGET_VERSION=""
ROLLBACK_VERSION=""
SERVICE="phpanel-agent.service"
ROLLBACK_SERVICE="phpanel-agent-rollback.service"

usage() {
  cat <<USAGE
usage: $0 --target-version VERSION [options]

Installs a candidate phpanel-agent package version, verifies the service is
active, then installs the rollback version and verifies the service again.

Options:
  --target-version VERSION      package version to install first
  --rollback-version VERSION    package version to restore (default: installed version)
  --package NAME                package name (default: phpanel-agent)
  --service NAME                systemd service (default: phpanel-agent.service)
  --rollback-service NAME       rollback unit to verify (default: phpanel-agent-rollback.service)
  -h, --help                    show this help

Test overrides:
  PHPANEL_SMOKE_PACKAGE_FAMILY  debian or rhel; default: auto-detect
  PHPANEL_SMOKE_APT_GET         apt-get command path
  PHPANEL_SMOKE_DPKG_QUERY      dpkg-query command path
  PHPANEL_SMOKE_DNF             dnf command path
  PHPANEL_SMOKE_RPM             rpm command path
  PHPANEL_SMOKE_SYSTEMCTL       systemctl command path
  PHPANEL_SMOKE_AGENT_BIN       phpanel-agent binary path
  PHPANEL_SMOKE_LIVE_BIN        binary the service runs (default: /var/lib/phpanel/bin/phpanel-agent)
  PHPANEL_SMOKE_PACKAGED_BIN    binary the package ships (default: /usr/share/phpanel-agent/phpanel-agent)
  PHPANEL_SMOKE_SKIP_CACHE_REFRESH=1 skips apt/dnf cache refresh
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target-version)
      TARGET_VERSION="$2"
      shift 2
      ;;
    --rollback-version)
      ROLLBACK_VERSION="$2"
      shift 2
      ;;
    --package)
      PACKAGE="$2"
      shift 2
      ;;
    --service)
      SERVICE="$2"
      shift 2
      ;;
    --rollback-service)
      ROLLBACK_SERVICE="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$TARGET_VERSION" ]]; then
  echo "--target-version is required" >&2
  exit 2
fi

APT_GET="${PHPANEL_SMOKE_APT_GET:-apt-get}"
DPKG_QUERY="${PHPANEL_SMOKE_DPKG_QUERY:-dpkg-query}"
DNF="${PHPANEL_SMOKE_DNF:-dnf}"
RPM="${PHPANEL_SMOKE_RPM:-rpm}"
SYSTEMCTL="${PHPANEL_SMOKE_SYSTEMCTL:-systemctl}"
AGENT_BIN="${PHPANEL_SMOKE_AGENT_BIN:-phpanel-agent}"
LIVE_BIN="${PHPANEL_SMOKE_LIVE_BIN:-/var/lib/phpanel/bin/phpanel-agent}"
PACKAGED_BIN="${PHPANEL_SMOKE_PACKAGED_BIN:-/usr/share/phpanel-agent/phpanel-agent}"
SKIP_CACHE_REFRESH="${PHPANEL_SMOKE_SKIP_CACHE_REFRESH:-0}"

detect_family() {
  if [[ -n "${PHPANEL_SMOKE_PACKAGE_FAMILY:-}" ]]; then
    printf '%s\n' "$PHPANEL_SMOKE_PACKAGE_FAMILY"
    return
  fi
  if command -v "$APT_GET" >/dev/null 2>&1 && command -v "$DPKG_QUERY" >/dev/null 2>&1; then
    printf 'debian\n'
    return
  fi
  if command -v "$DNF" >/dev/null 2>&1 && command -v "$RPM" >/dev/null 2>&1; then
    printf 'rhel\n'
    return
  fi
  echo "no supported package manager found" >&2
  exit 1
}

installed_version() {
  case "$family" in
    debian)
      "$DPKG_QUERY" -W -f='${Version}\n' "$PACKAGE"
      ;;
    rhel)
      "$RPM" -q --qf '%{VERSION}-%{RELEASE}\n' "$PACKAGE"
      ;;
    *)
      echo "unsupported package family: $family" >&2
      exit 1
      ;;
  esac
}

refresh_cache() {
  if [[ "$SKIP_CACHE_REFRESH" == "1" ]]; then
    return
  fi
  case "$family" in
    debian)
      "$APT_GET" update -qq
      ;;
    rhel)
      "$DNF" -q makecache
      ;;
  esac
}

install_version() {
  local version="$1"
  case "$family" in
    debian)
      "$APT_GET" install -y --allow-downgrades \
        -o Dpkg::Options::=--force-confold \
        "$PACKAGE=$version"
      ;;
    rhel)
      "$DNF" install -y --allowerasing "$PACKAGE-$version"
      ;;
  esac
}

verify_running_version() {
  local want="$1"
  local got agent_output base jobs
  got="$(installed_version)"
  if [[ "$got" != "$want" ]]; then
    echo "package version mismatch: want $want, got $got" >&2
    return 1
  fi
  # A restart that fails triggers the rollback unit, which puts the previous
  # binary back under the new package version. Let queued jobs finish first.
  for _ in $(seq 1 30); do
    if ! jobs="$("$SYSTEMCTL" list-jobs --no-legend "$SERVICE" "$ROLLBACK_SERVICE")"; then
      echo "failed to query service jobs after installing $want" >&2
      return 1
    fi
    [[ -z "$jobs" ]] && break
    sleep 1
  done
  if [[ -n "$jobs" ]]; then
    echo "timed out waiting for service jobs after installing $want" >&2
    return 1
  fi
  "$SYSTEMCTL" is-active "$SERVICE"
  if ! cmp -s "$LIVE_BIN" "$PACKAGED_BIN"; then
    echo "live agent binary differs from the packaged one after installing $want: $LIVE_BIN vs $PACKAGED_BIN" >&2
    return 1
  fi
  agent_output="$("$AGENT_BIN" version)"
  base="${want%%-*}"
  if [[ "$agent_output" != *"$want"* && "$agent_output" != *"$base"* ]]; then
    echo "warning: $AGENT_BIN version output does not include package version $want: $agent_output" >&2
  fi
}

restore_on_error() {
  local code=$?
  if [[ "$changed" == "1" ]]; then
    echo "smoke failed; attempting to restore $PACKAGE to $ROLLBACK_VERSION" >&2
    install_version "$ROLLBACK_VERSION" || true
    "$SYSTEMCTL" is-active "$SERVICE" || true
  fi
  exit "$code"
}

family="$(detect_family)"
initial_version="$(installed_version)"
if [[ -z "$ROLLBACK_VERSION" ]]; then
  ROLLBACK_VERSION="$initial_version"
fi
if [[ "$TARGET_VERSION" == "$initial_version" ]]; then
  echo "--target-version must differ from the installed version ($initial_version)" >&2
  exit 2
fi

"$SYSTEMCTL" is-enabled "$ROLLBACK_SERVICE"

changed=0
trap restore_on_error ERR

refresh_cache
printf 'installing %s %s\n' "$PACKAGE" "$TARGET_VERSION"
install_version "$TARGET_VERSION"
changed=1
verify_running_version "$TARGET_VERSION"

printf 'rolling back %s to %s\n' "$PACKAGE" "$ROLLBACK_VERSION"
install_version "$ROLLBACK_VERSION"
changed=0
verify_running_version "$ROLLBACK_VERSION"

printf 'update rollback smoke passed: %s %s -> %s -> %s\n' "$PACKAGE" "$initial_version" "$TARGET_VERSION" "$ROLLBACK_VERSION"
