#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
running=""
stop_running() {
  if [[ -n "$running" ]]; then
    kill "$running" 2>/dev/null || true
    wait "$running" 2>/dev/null || true
    running=""
  fi
}
cleanup() {
  stop_running
  rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# GNU stat first: on Linux `stat -f` reports the filesystem, not the file.
file_mode() {
  stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"
}

check_binaries() {
  local name
  for name in phpanel-agent phpanel-agent-tool phpanel-cgexec; do
    cmp "$PHPANEL_AGENT_SHARE_DIR/$name" "$PHPANEL_AGENT_BIN_DIR/$name"
    if [[ "$(file_mode "$PHPANEL_AGENT_BIN_DIR/$name")" != 755 ]] ||
       [[ ! -L "$PHPANEL_AGENT_USR_BIN_DIR/$name" ]] ||
       [[ "$(readlink "$PHPANEL_AGENT_USR_BIN_DIR/$name")" != "$PHPANEL_AGENT_BIN_DIR/$name" ]]; then
      echo "incorrect executable mode or command symlink: $name" >&2
      exit 1
    fi
  done
}

mkdir -p "$tmp/bin" "$tmp/usr/share/phpanel-agent" "$tmp/usr/bin"

cat >"$tmp/bin/systemctl" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$PHPANEL_TEST_SYSTEMCTL_LOG"
SH
chmod +x "$tmp/bin/systemctl"

export PHPANEL_TEST_SYSTEMCTL_LOG="$tmp/systemctl.log"
export PHPANEL_AGENT_ETC_DIR="$tmp/etc/phpanel"
export PHPANEL_AGENT_BIN_DIR="$tmp/var/lib/phpanel/bin"
export PHPANEL_AGENT_RUN_DIR="$tmp/run/phpanel"
export PHPANEL_AGENT_SHARE_DIR="$tmp/usr/share/phpanel-agent"
export PHPANEL_AGENT_USR_BIN_DIR="$tmp/usr/bin"
export PHPANEL_AGENT_SYSTEMCTL="$tmp/bin/systemctl"

printf 'example config\n' >"$PHPANEL_AGENT_SHARE_DIR/agent.example.yaml"
printf 'agent-v1\n' >"$PHPANEL_AGENT_SHARE_DIR/phpanel-agent"
printf 'tool-v1\n' >"$PHPANEL_AGENT_SHARE_DIR/phpanel-agent-tool"
printf 'cgexec-v1\n' >"$PHPANEL_AGENT_SHARE_DIR/phpanel-cgexec"

"$ROOT_DIR/deployments/packaging/install-agent-runtime.sh"

check_binaries
if [[ -e "$PHPANEL_AGENT_BIN_DIR/phpanel-agent.prev" ]]; then
  echo "first install must not create a rollback binary" >&2
  exit 1
fi
state_mode="$(file_mode "$(dirname "$PHPANEL_AGENT_BIN_DIR")")"
if [[ "$state_mode" != "711" ]]; then
  echo "state dir mode must be 0711 so /usr/bin/phpanel-agent can traverse it, got $state_mode" >&2
  exit 1
fi
bin_mode="$(file_mode "$PHPANEL_AGENT_BIN_DIR")"
if [[ "$bin_mode" != "755" ]]; then
  echo "agent bin dir mode must be 0755, got $bin_mode" >&2
  exit 1
fi
etc_mode="$(file_mode "$PHPANEL_AGENT_ETC_DIR")"
if [[ "$etc_mode" != "711" ]]; then
  echo "etc dir mode must be 0711 so Dovecot and tenant runtimes can traverse it, got $etc_mode" >&2
  exit 1
fi

# Opening /etc/phpanel for traversal must not expose private material,
# including an operator config previously protected by the parent mode.
for private_path in "$PHPANEL_AGENT_ETC_DIR/certs" "$PHPANEL_AGENT_ETC_DIR/agent.yaml"; do
  case "$private_path" in
    */certs) want_mode=700 ;;
    *) want_mode=600 ;;
  esac
  if [[ "$(file_mode "$private_path")" != "$want_mode" ]]; then
    echo "private path has unsafe mode: $private_path" >&2
    exit 1
  fi
done

printf 'operator config\n' >"$PHPANEL_AGENT_ETC_DIR/agent.yaml"
chmod 700 "$PHPANEL_AGENT_ETC_DIR"
chmod 644 "$PHPANEL_AGENT_ETC_DIR/agent.yaml"
chmod 755 "$PHPANEL_AGENT_ETC_DIR/certs"
printf 'agent-v2\n' >"$PHPANEL_AGENT_SHARE_DIR/phpanel-agent"
printf 'tool-v2\n' >"$PHPANEL_AGENT_SHARE_DIR/phpanel-agent-tool"
printf 'cgexec-v2\n' >"$PHPANEL_AGENT_SHARE_DIR/phpanel-cgexec"

# The hot-patch updater owns this path, even during a package upgrade.
printf 'pending hot-patch\n' >"$PHPANEL_AGENT_BIN_DIR/phpanel-agent.new"
"$ROOT_DIR/deployments/packaging/install-agent-runtime.sh"
if [[ ! -f "$PHPANEL_AGENT_BIN_DIR/phpanel-agent.new" ]] ||
   [[ "$(cat "$PHPANEL_AGENT_BIN_DIR/phpanel-agent.new")" != "pending hot-patch" ]]; then
  echo "package upgrade overwrote the hot-patch staging file" >&2
  exit 1
fi
rm "$PHPANEL_AGENT_BIN_DIR/phpanel-agent.new"

if [[ "$(file_mode "$PHPANEL_AGENT_ETC_DIR")" != 711 ]] ||
   [[ "$(file_mode "$PHPANEL_AGENT_ETC_DIR/certs")" != 700 ]] ||
   [[ "$(file_mode "$PHPANEL_AGENT_ETC_DIR/agent.yaml")" != 600 ]]; then
  echo "upgrade did not preserve traversal and private permissions" >&2
  exit 1
fi

check_binaries
if [[ "$(cat "$PHPANEL_AGENT_BIN_DIR/phpanel-agent.prev")" != "agent-v1" ]]; then
  echo "upgrade did not preserve the previous binary for rollback" >&2
  exit 1
fi
if [[ "$(cat "$PHPANEL_AGENT_ETC_DIR/agent.yaml")" != "operator config" ]]; then
  echo "upgrade overwrote the operator config" >&2
  exit 1
fi

"$ROOT_DIR/deployments/packaging/install-agent-runtime.sh"

if [[ "$(cat "$PHPANEL_AGENT_BIN_DIR/phpanel-agent.prev")" != "agent-v1" ]]; then
  echo "idempotent postinst must not rotate rollback binary to the current binary" >&2
  exit 1
fi

# Copy or rename failures must leave the executable intact, remove partial
# staging files, skip service operations and allow the next attempt to work.
PHPANEL_TEST_REAL_INSTALL="$(command -v install)"
PHPANEL_TEST_REAL_MV="$(command -v mv)"
export PHPANEL_TEST_REAL_INSTALL PHPANEL_TEST_REAL_MV
cat >"$tmp/bin/install" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
dest="${!#}"
case "$dest" in
  "$PHPANEL_AGENT_BIN_DIR/phpanel-agent.new"|"$PHPANEL_AGENT_BIN_DIR/phpanel-agent.pkg."*)
    if [[ "$PHPANEL_TEST_FAIL_COMMAND" == install ]]; then
      printf 'partial copy\n' >"$dest"
      exit 1
    fi
    ;;
esac
exec "$PHPANEL_TEST_REAL_INSTALL" "$@"
SH
cat >"$tmp/bin/mv" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${!#}" == "$PHPANEL_AGENT_BIN_DIR/phpanel-agent" ]] &&
   [[ "$PHPANEL_TEST_FAIL_COMMAND" == mv ]]; then
  exit 1
fi
exec "$PHPANEL_TEST_REAL_MV" "$@"
SH
chmod +x "$tmp/bin/install" "$tmp/bin/mv"
for fail_command in install mv; do
  cp "$PHPANEL_AGENT_BIN_DIR/phpanel-agent" "$tmp/before-failure"
  printf 'agent-after-%s-failure\n' "$fail_command" >"$PHPANEL_AGENT_SHARE_DIR/phpanel-agent"
  : >"$PHPANEL_TEST_SYSTEMCTL_LOG"
  if PATH="$tmp/bin:$PATH" PHPANEL_TEST_FAIL_COMMAND="$fail_command" \
     "$ROOT_DIR/deployments/packaging/install-agent-runtime.sh"; then
    echo "installer ignored $fail_command failure" >&2
    exit 1
  fi
  cmp "$tmp/before-failure" "$PHPANEL_AGENT_BIN_DIR/phpanel-agent"
  if compgen -G "$PHPANEL_AGENT_BIN_DIR/*.new" >/dev/null ||
     compgen -G "$PHPANEL_AGENT_BIN_DIR/*.pkg.*" >/dev/null ||
     [[ -s "$PHPANEL_TEST_SYSTEMCTL_LOG" ]]; then
    echo "failed upgrade left staged files or changed the service" >&2
    exit 1
  fi
  "$ROOT_DIR/deployments/packaging/install-agent-runtime.sh"
  cmp "$PHPANEL_AGENT_SHARE_DIR/phpanel-agent" "$PHPANEL_AGENT_BIN_DIR/phpanel-agent"
  cmp "$tmp/before-failure" "$PHPANEL_AGENT_BIN_DIR/phpanel-agent.prev"
done

# An upgrade replaces the binary while the agent runs. Writing into a
# running executable fails on Linux with "Text file busy".
if [[ "$(uname -s)" == "Linux" ]]; then
  # bash ignores argv[0], unlike multicall coreutils builds.
  bash_bin="$(command -v bash)"
  mkfifo "$tmp/hold"
  for binary in phpanel-agent phpanel-agent-tool phpanel-cgexec; do
    cp "$bash_bin" "$PHPANEL_AGENT_SHARE_DIR/$binary"
    "$ROOT_DIR/deployments/packaging/install-agent-runtime.sh"
    rm -f "$tmp/ready"
    # A blocking builtin holds bash open without leaving a sleep child.
    # The renamed bash expands its own arguments.
    # shellcheck disable=SC2016
    "$PHPANEL_AGENT_BIN_DIR/$binary" -c '
      printf "ready\n" >"$1"
      read -r -t 30 -u 3 _ || :
    ' -- "$tmp/ready" 3<>"$tmp/hold" &
    running=$!
    for ((attempt = 0; attempt < 500; attempt++)); do
      [[ -s "$tmp/ready" ]] && break
      kill -0 "$running"
      sleep 0.01
    done
    if [[ ! -s "$tmp/ready" ]]; then
      echo "running binary did not become ready: $binary" >&2
      exit 1
    fi
    printf '%s-v3\n' "$binary" >"$PHPANEL_AGENT_SHARE_DIR/$binary"
    "$ROOT_DIR/deployments/packaging/install-agent-runtime.sh"
    kill -0 "$running"
    stop_running
    cmp "$PHPANEL_AGENT_SHARE_DIR/$binary" "$PHPANEL_AGENT_BIN_DIR/$binary"
    if [[ "$binary" == phpanel-agent ]]; then
      cmp "$bash_bin" "$PHPANEL_AGENT_BIN_DIR/phpanel-agent.prev"
    fi
    if compgen -G "$PHPANEL_AGENT_BIN_DIR/*.pkg.*" >/dev/null; then
      echo "upgrade left a staged binary behind" >&2
      exit 1
    fi
  done
fi

grep -qx 'daemon-reload' "$PHPANEL_TEST_SYSTEMCTL_LOG"
grep -qx 'enable phpanel-agent.service' "$PHPANEL_TEST_SYSTEMCTL_LOG"
grep -qx 'try-restart phpanel-agent.service' "$PHPANEL_TEST_SYSTEMCTL_LOG"

# The deb postinst prints setup guidance only while the agent has not
# registered; an upgrade of an enrolled node stays quiet.
cp "$ROOT_DIR/deployments/packaging/install-agent-runtime.sh" "$PHPANEL_AGENT_SHARE_DIR/"
rm -f "$PHPANEL_AGENT_ETC_DIR/certs/agent-cert.pem"
out="$(bash "$ROOT_DIR/deployments/packaging/deb/postinst" configure "")"
if ! grep -q 'bootstrap.token' <<<"$out" || grep -q -- '--token' <<<"$out"; then
  echo "unregistered postinst must name the bootstrap settings, not a missing flag: $out" >&2
  exit 1
fi
touch "$PHPANEL_AGENT_ETC_DIR/certs/agent-cert.pem"
out="$(bash "$ROOT_DIR/deployments/packaging/deb/postinst" configure 1.0.0~rc.1)"
if [[ -n "$out" ]]; then
  echo "postinst on a registered agent must print nothing: $out" >&2
  exit 1
fi

: >"$PHPANEL_TEST_SYSTEMCTL_LOG"
PHPANEL_AGENT_SYSTEMCTL="$tmp/bin/systemctl" bash "$ROOT_DIR/deployments/packaging/deb/prerm" upgrade
if [[ -s "$PHPANEL_TEST_SYSTEMCTL_LOG" ]]; then
  echo "prerm upgrade must not stop or disable the agent" >&2
  exit 1
fi

PHPANEL_AGENT_SYSTEMCTL="$tmp/bin/systemctl" bash "$ROOT_DIR/deployments/packaging/deb/prerm" remove
grep -qx 'stop phpanel-agent.service' "$PHPANEL_TEST_SYSTEMCTL_LOG"
grep -qx 'disable phpanel-agent.service' "$PHPANEL_TEST_SYSTEMCTL_LOG"

printf 'package hook tests passed\n'
