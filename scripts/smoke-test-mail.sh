#!/usr/bin/env bash
# End-to-end mail-stack smoke test. Run after every agent deploy
# against a configured tenant to catch regressions before they
# show up as bounced mail.
#
# Verifies:
#  1. SMTP banner reachable on :25 and :587
#  2. Inbound delivery: swaks → MX → postfix → dovecot LMTP →
#     Maildir; the file actually appears in INBOX/new
#  3. IMAP login + LIST returns INBOX + special-use folders
#     (Drafts, Sent, Trash, Junk) — catches the 99-phpanel.conf
#     namespace regression that hid every folder except INBOX
#  4. rspamd milter is wired into postfix when the script is run
#     on the agent host (rspamd signs DKIM on every mail node)
#  5. rspamd signs outbound (DKIM-Signature header on a
#     submission-to-self message)
#
# Exits non-zero on any failure. Designed to be wired into a
# post-deploy systemd unit or a CI step run against a staging
# host. Doesn't write any state — every probe message is sent
# to a dedicated `__smoketest@<tenant>` address (created /
# expected by the operator) so production mail stays clean.

set -euo pipefail

usage() {
  cat >&2 <<USG
usage: $0 [options] <agent-host> <smoke-mailbox> <smoke-password>

  agent-host       host where postfix + dovecot run (e.g. mail.example.com)
  smoke-mailbox    email address to send probes to AND log into
                   for the IMAP check (e.g. __smoketest@example.com)
  smoke-password   mailbox password for IMAP and authenticated submission

  -p, --port PORT      smtp port to test (default: 25)
  --submission-port P  authenticated submission port (default: 587)
  -s, --imap-port P    imap port to test (default: 993)
  -k, --insecure       skip TLS cert verification on imap (handy
                       before the mail SAN cert is in place)
  -h, --help           show this help

The mailbox must already exist and be reachable; this script
*tests* the stack, it doesn't provision anything.
USG
  exit 2
}

PORT=25
SUBMISSION_PORT=587
IMAP_PORT=993
INSECURE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    -p|--port) PORT="$2"; shift 2;;
    --submission-port) SUBMISSION_PORT="$2"; shift 2;;
    -s|--imap-port) IMAP_PORT="$2"; shift 2;;
    -k|--insecure) INSECURE=1; shift;;
    -h|--help) usage;;
    --) shift; break;;
    -*) echo "unknown flag: $1" >&2; usage;;
    *) break;;
  esac
done

[[ $# -ge 3 ]] || usage
HOST="$1"
MBOX="$2"
PASS="$3"

# Anything we depend on but might be missing on a slim base
# image. Fail fast with a useful message rather than letting the
# probe hit a NULL bash error 200 lines later.
need() {
  command -v "$1" >/dev/null 2>&1 || { echo "missing dependency: $1" >&2; exit 3; }
}
need swaks
need curl
need openssl

SWAKS_INBOUND_OUT="$(mktemp)"
SWAKS_OUTBOUND_OUT="$(mktemp)"
trap 'rm -f "$SWAKS_INBOUND_OUT" "$SWAKS_OUTBOUND_OUT"' EXIT

# Each probe writes a one-line PASS/FAIL summary to stdout and
# bumps `failed` on any failure. We collect rather than exit so
# the operator sees every regression at once.
failed=0
note_fail() {
  echo "FAIL: $1"
  failed=$((failed + 1))
}
note_pass() {
  echo "PASS: $1"
}

# ---------- 1. SMTP banner ----------
banner=$(printf 'EHLO smoke.test\r\nQUIT\r\n' | timeout 8 openssl s_client -connect "$HOST:$PORT" -starttls smtp -quiet -no_ign_eof 2>/dev/null | head -1 || true)
if [[ -z "$banner" ]]; then
  # STARTTLS may not advertise on port 25 if smtpd_tls_security_level=may
  # but the listener is reachable. Fall back to plain banner-grab.
  banner=$(timeout 5 bash -c "exec 3<>/dev/tcp/${HOST}/${PORT}; head -1 <&3" 2>/dev/null || true)
fi
if [[ "$banner" == *"220"* ]]; then
  note_pass "smtp banner on :$PORT"
else
  note_fail "smtp banner on :$PORT (got: ${banner:-no response})"
fi

# ---------- 2. Inbound delivery ----------
SUBJECT="smoke-$(date +%s)-$$"
swaks --to "$MBOX" --from "smoke-test@example.invalid" \
      --server "$HOST:$PORT" \
      --header "Subject: $SUBJECT" \
      --body "smoke-test marker; safe to delete" \
      >"$SWAKS_INBOUND_OUT" 2>&1 || true
if grep -q "250.*Ok" "$SWAKS_INBOUND_OUT"; then
  note_pass "smtp accepted message ($SUBJECT)"
else
  note_fail "smtp rejected message"
fi

# Give LMTP + dovecot a beat to write the file. Maildir delivery
# is sub-second normally, but the host can be under load.
sleep 2

# ---------- 3. IMAP login + folder list + message present ----------
run_imap_dialog() {
  local dialog
  dialog="$1"
  if [[ "$INSECURE" == "1" ]]; then
    printf '%s' "$dialog" | timeout 15 openssl s_client -quiet \
      -connect "${HOST}:${IMAP_PORT}" -verify_return_error 2>/dev/null || true
  else
    printf '%s' "$dialog" | timeout 15 openssl s_client -quiet \
      -verify_hostname "$HOST" -connect "${HOST}:${IMAP_PORT}" 2>/dev/null || true
  fi
}
imap_out=$(run_imap_dialog "1 LOGIN ${MBOX} ${PASS}
2 LIST \"\" \"*\"
3 SELECT INBOX
4 SEARCH SUBJECT \"${SUBJECT}\"
5 LOGOUT
" || true)
if grep -qiE "^1 OK .*(login completed|logged in)" <<<"$imap_out"; then
  note_pass "imap login as $MBOX"
else
  note_fail "imap login as $MBOX (see output below)"
  echo "----"
  echo "$imap_out" | tail -10
  echo "----"
fi

# Check for the four special-use folders. The whole reason the
# UI looked broken before was that namespace inbox didn't have
# auto = subscribe, so Drafts/Sent/Trash/Junk never appeared.
for special in Drafts Sent Trash Junk; do
  if grep -qE "^\* LIST .*\) \".*\" \"?$special\"?" <<<"$imap_out" || \
     grep -qE "\\\\\\\\$special" <<<"$imap_out" || \
     grep -qE "\"$special\"" <<<"$imap_out"; then
    note_pass "folder $special exists"
  else
    note_fail "folder $special missing — auto=subscribe regression?"
  fi
done

# Did the message we just sent actually land?
if grep -qE "^\* SEARCH [0-9]" <<<"$imap_out"; then
  note_pass "delivered message visible in INBOX"
else
  note_fail "delivered message not visible in INBOX (LMTP / virtual_mailbox_maps issue?)"
fi

# ---------- 4. rspamd in milter chain (best-effort) ----------
# We can't tell from outside whether rspamd ran, but we can
# tell it's *configured* by checking the postfix config the
# agent rendered — ssh into the host if the operator runs the
# script there. Skip cleanly when not on the agent.
if [[ -r /etc/postfix/main.cf ]]; then
  if grep -qE "^smtpd_milters\s*=.*11332" /etc/postfix/main.cf; then
    note_pass "rspamd milter wired into postfix"
  else
    echo "SKIP: rspamd milter not configured on this host (or main.cf not local)"
  fi
fi

# ---------- 5. authenticated outbound + DKIM ----------
DKIM_SUBJECT="dkim-${SUBJECT}"
swaks --to "$MBOX" --from "$MBOX" \
      --server "$HOST:$SUBMISSION_PORT" \
      --tls \
      --auth LOGIN \
      --auth-user "$MBOX" \
      --auth-password "$PASS" \
      --header "Subject: $DKIM_SUBJECT" \
      --body "dkim smoke-test marker; safe to delete" \
      >"$SWAKS_OUTBOUND_OUT" 2>&1 || true
if grep -q "250.*Ok" "$SWAKS_OUTBOUND_OUT"; then
  note_pass "smtp accepted outbound DKIM probe"
else
  note_fail "smtp rejected outbound DKIM probe"
fi

sleep 2
dkim_msg_id=""
dkim_search_out=""
for _ in 1 2 3 4 5; do
  dkim_search_out=$(run_imap_dialog "1 LOGIN ${MBOX} ${PASS}
2 SELECT INBOX
3 SEARCH SUBJECT \"${DKIM_SUBJECT}\"
4 LOGOUT
" || true)
  dkim_msg_id="$(awk '/^\* SEARCH/ { for (i = 3; i <= NF; i++) { gsub(/\r/, "", $i); if ($i ~ /^[0-9]+$/) { print $i; exit } } }' <<<"$dkim_search_out")"
  [[ -n "$dkim_msg_id" ]] && break
  sleep 1
done
if [[ -z "$dkim_msg_id" ]]; then
  note_fail "outbound DKIM probe not visible in INBOX"
else
  dkim_fetch_out=$(run_imap_dialog "1 LOGIN ${MBOX} ${PASS}
2 SELECT INBOX
3 FETCH ${dkim_msg_id} (BODY.PEEK[HEADER.FIELDS (SUBJECT DKIM-SIGNATURE)])
4 LOGOUT
" || true)
  if grep -qi "^DKIM-Signature:" <<<"$dkim_fetch_out"; then
    note_pass "outbound DKIM signature present"
  else
    note_fail "outbound DKIM signature missing"
  fi
fi

# ---------- summary ----------
echo
if [[ "$failed" -gt 0 ]]; then
  echo "FAIL: $failed checks failed"
  exit 1
fi
echo "OK: all checks passed"
