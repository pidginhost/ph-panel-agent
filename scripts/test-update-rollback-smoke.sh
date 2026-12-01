#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

version_file="$tmp/version"
log_file="$tmp/commands.log"
printf '1.0.0\n' >"$version_file"
: >"$log_file"

cat >"$tmp/fake-dpkg-query" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
cat "$PHPANEL_TEST_VERSION_FILE"
SH

cat >"$tmp/fake-apt-get" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf 'apt-get %s\n' "$*" >>"$PHPANEL_TEST_COMMAND_LOG"
if [[ "${1:-}" == "install" ]]; then
  for arg in "$@"; do
    case "$arg" in
      phpanel-agent=*)
        version="${arg#phpanel-agent=}"
        printf '0\n' >"$PHPANEL_TEST_JOB_POLLS"
        printf '%s\n' "$version" >"$PHPANEL_TEST_VERSION_FILE"
        printf 'agent %s\n' "$version" >"$PHPANEL_SMOKE_PACKAGED_BIN"
        # Simulate the rollback unit putting the previous binary back.
        if [[ "$version" != "${PHPANEL_TEST_REVERT_VERSION:-}" ]]; then
          cp "$PHPANEL_SMOKE_PACKAGED_BIN" "$PHPANEL_SMOKE_LIVE_BIN"
        fi
        ;;
    esac
  done
fi
SH

cat >"$tmp/fake-systemctl" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf 'systemctl %s\n' "$*" >>"$PHPANEL_TEST_COMMAND_LOG"
if [[ "${1:-}" == "list-jobs" ]]; then
  polls="$(cat "$PHPANEL_TEST_JOB_POLLS")"
  printf '%s\n' "$((polls + 1))" >"$PHPANEL_TEST_JOB_POLLS"
  if [[ "$(cat "$PHPANEL_TEST_VERSION_FILE")" == "${PHPANEL_TEST_JOB_VERSION:-2.0.0}" ]]; then
    case "${PHPANEL_TEST_JOB_MODE:-}" in
      query-error)
        echo 'cannot query systemd jobs' >&2
        exit 1
        ;;
      pending)
        echo '1 phpanel-agent-rollback.service start waiting'
        ;;
      drain)
        if (( polls < 2 )); then
          echo '1 phpanel-agent-rollback.service start running'
        fi
        ;;
    esac
  fi
fi
SH

mkdir "$tmp/bin"
cat >"$tmp/bin/sleep" <<'SH'
#!/usr/bin/env bash
# Advance the smoke's polling without delaying the regression suite.
exit 0
SH
chmod +x "$tmp/bin/sleep"

cat >"$tmp/fake-agent" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "version" ]]; then
  printf '%s (commit: test, built: test)\n' "$(cat "$PHPANEL_TEST_VERSION_FILE")"
  exit 0
fi
echo "unexpected agent args: $*" >&2
exit 1
SH

chmod +x "$tmp"/fake-*

export PHPANEL_TEST_VERSION_FILE="$version_file"
export PHPANEL_TEST_COMMAND_LOG="$log_file"
export PHPANEL_TEST_JOB_POLLS="$tmp/job-polls"
export PATH="$tmp/bin:$PATH"
export PHPANEL_SMOKE_PACKAGE_FAMILY=debian
export PHPANEL_SMOKE_DPKG_QUERY="$tmp/fake-dpkg-query"
export PHPANEL_SMOKE_APT_GET="$tmp/fake-apt-get"
export PHPANEL_SMOKE_SYSTEMCTL="$tmp/fake-systemctl"
export PHPANEL_SMOKE_AGENT_BIN="$tmp/fake-agent"
export PHPANEL_SMOKE_SKIP_CACHE_REFRESH=1
export PHPANEL_SMOKE_LIVE_BIN="$tmp/live-agent"
export PHPANEL_SMOKE_PACKAGED_BIN="$tmp/packaged-agent"
printf 'agent 1.0.0\n' | tee "$PHPANEL_SMOKE_LIVE_BIN" >"$PHPANEL_SMOKE_PACKAGED_BIN"

"$ROOT_DIR/scripts/smoke-test-update-rollback.sh" --target-version 2.0.0

if [[ "$(cat "$version_file")" != "1.0.0" ]]; then
  echo "smoke did not restore the original package version" >&2
  exit 1
fi

grep -qx 'apt-get install -y --allow-downgrades -o Dpkg::Options::=--force-confold phpanel-agent=2.0.0' "$log_file"
grep -qx 'apt-get install -y --allow-downgrades -o Dpkg::Options::=--force-confold phpanel-agent=1.0.0' "$log_file"
grep -qx 'systemctl is-enabled phpanel-agent-rollback.service' "$log_file"
grep -qx 'systemctl is-active phpanel-agent.service' "$log_file"

# A package that reports the new version while the old binary still runs
# must fail the smoke, not pass it.
: >"$log_file"
if PHPANEL_TEST_REVERT_VERSION=2.0.0 "$ROOT_DIR/scripts/smoke-test-update-rollback.sh" \
  --target-version 2.0.0 2>"$tmp/revert.err"; then
  echo "smoke passed although the live binary was not the packaged one" >&2
  exit 1
fi
grep -q 'live agent binary differs from the packaged one' "$tmp/revert.err"
grep -qx 'apt-get install -y --allow-downgrades -o Dpkg::Options::=--force-confold phpanel-agent=1.0.0' "$log_file"

# Job inspection must succeed and drain on both the upgrade and downgrade.
# An active service and matching files are not sufficient while rollback is queued.
for job_version in 2.0.0 1.0.0; do
  for job_mode in drain query-error pending; do
    : >"$log_file"
    printf '1.0.0\n' >"$version_file"
    if PHPANEL_TEST_JOB_VERSION="$job_version" PHPANEL_TEST_JOB_MODE="$job_mode" \
      "$ROOT_DIR/scripts/smoke-test-update-rollback.sh" --target-version 2.0.0 \
      >"$tmp/jobs.out" 2>"$tmp/jobs.err"; then
      if [[ "$job_mode" != drain ]]; then
        echo "smoke passed with $job_mode jobs for $job_version" >&2
        exit 1
      fi
    elif [[ "$job_mode" == drain ]]; then
      echo "smoke failed after jobs drained for $job_version" >&2
      cat "$tmp/jobs.err" >&2
      exit 1
    fi
    case "$job_mode" in
      drain)
        [[ "$(grep -c '^systemctl list-jobs ' "$log_file")" == 4 ]]
        ;;
      query-error)
        grep -q 'failed to query service jobs' "$tmp/jobs.err"
        ;;
      pending)
        grep -q 'timed out waiting for service jobs' "$tmp/jobs.err"
        ;;
    esac
    [[ "$(cat "$version_file")" == 1.0.0 ]]
  done
done

printf 'update rollback smoke tests passed\n'
