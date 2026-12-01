#!/usr/bin/env bash
set -euo pipefail

ETC_DIR="${PHPANEL_AGENT_ETC_DIR:-/etc/phpanel}"
if [[ -n "${PHPANEL_AGENT_STATE_DIR:-}" ]]; then
  STATE_DIR="$PHPANEL_AGENT_STATE_DIR"
elif [[ -n "${PHPANEL_AGENT_BIN_DIR:-}" ]]; then
  STATE_DIR="$(dirname "$PHPANEL_AGENT_BIN_DIR")"
else
  STATE_DIR="/var/lib/phpanel"
fi
BIN_DIR="${PHPANEL_AGENT_BIN_DIR:-$STATE_DIR/bin}"
RUN_DIR="${PHPANEL_AGENT_RUN_DIR:-/run/phpanel}"
RUNTIMES_DIR="${PHPANEL_AGENT_RUNTIMES_DIR:-$ETC_DIR/runtimes}"
NSJAIL_DIR="${PHPANEL_AGENT_NSJAIL_DIR:-$ETC_DIR/nsjail}"
MAIL_DIR="${PHPANEL_AGENT_MAIL_DIR:-$ETC_DIR/mail}"
CERT_DIR="${PHPANEL_AGENT_CERT_DIR:-$ETC_DIR/certs/domains}"
SHARE_DIR="${PHPANEL_AGENT_SHARE_DIR:-/usr/share/phpanel-agent}"
USR_BIN_DIR="${PHPANEL_AGENT_USR_BIN_DIR:-/usr/bin}"
SYSTEMCTL="${PHPANEL_AGENT_SYSTEMCTL:-systemctl}"

new_bin="$SHARE_DIR/phpanel-agent"
new_tool="$SHARE_DIR/phpanel-agent-tool"
new_cgexec="$SHARE_DIR/phpanel-cgexec"
installed_bin="$BIN_DIR/phpanel-agent"
installed_tool="$BIN_DIR/phpanel-agent-tool"
installed_cgexec="$BIN_DIR/phpanel-cgexec"
previous_bin="$installed_bin.prev"
example_config="$SHARE_DIR/agent.example.yaml"
live_config="$ETC_DIR/agent.yaml"

if [[ ! -f "$new_bin" ]]; then
  echo "packaged agent binary missing: $new_bin" >&2
  exit 1
fi
if [[ ! -f "$new_tool" ]]; then
  echo "packaged agent operator tool missing: $new_tool" >&2
  exit 1
fi
if [[ ! -f "$new_cgexec" ]]; then
  echo "packaged agent cgexec binary missing: $new_cgexec" >&2
  exit 1
fi
if [[ ! -f "$example_config" ]]; then
  echo "packaged agent example config missing: $example_config" >&2
  exit 1
fi

mkdir -p "$ETC_DIR/certs" "$CERT_DIR" "$BIN_DIR" "$RUN_DIR" "$RUNTIMES_DIR" "$NSJAIL_DIR" "$MAIL_DIR" "$USR_BIN_DIR"
# Protect private material before allowing traversal of the parent, including
# an existing config that previously relied on the parent's restrictive mode.
chmod 700 "$ETC_DIR/certs"
if [[ ! -f "$live_config" ]]; then
  install -m 0600 "$example_config" "$live_config"
fi
chmod 600 "$live_config"
# 0711, as agent host bootstrap sets it: Dovecot and tenant runtimes
# traverse it to their own files, while agent.yaml (0600) and the
# certs directory (0700) stay private. 0700 stops all mail logins.
chmod 711 "$ETC_DIR"
chmod 711 "$STATE_DIR"
chmod 755 "$BIN_DIR"
chmod 755 "$RUN_DIR"

if [[ -f "$installed_bin" ]] && ! cmp -s "$installed_bin" "$new_bin"; then
  cp -p "$installed_bin" "$previous_bin"
  chmod 755 "$previous_bin"
fi

# Stage each binary beside its target and rename it into place. Writing
# over the running agent fails with "Text file busy", and a rename never
# leaves a missing or half-written binary behind. The hot-patch updater owns
# .new, so use a unique package staging file and clean it up on failure.
replace_binary() (
  staged="$(mktemp "$2.pkg.XXXXXX")"
  trap 'rm -f -- "$staged"' EXIT
  trap 'exit 1' HUP INT TERM
  install -m 0755 "$1" "$staged"
  mv -f "$staged" "$2"
)
replace_binary "$new_bin" "$installed_bin"
replace_binary "$new_tool" "$installed_tool"
replace_binary "$new_cgexec" "$installed_cgexec"

ln -sf "$installed_bin" "$USR_BIN_DIR/phpanel-agent"
ln -sf "$installed_tool" "$USR_BIN_DIR/phpanel-agent-tool"
ln -sf "$installed_cgexec" "$USR_BIN_DIR/phpanel-cgexec"

"$SYSTEMCTL" daemon-reload
"$SYSTEMCTL" enable phpanel-agent.service
"$SYSTEMCTL" try-restart phpanel-agent.service || true
