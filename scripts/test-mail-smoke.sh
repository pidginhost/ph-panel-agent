#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

bin_dir="$tmp/bin"
mkdir -p "$bin_dir"
log_file="$tmp/commands.log"
dkim_count_file="$tmp/dkim-search-count"
: >"$log_file"

cat >"$bin_dir/timeout" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
shift
"$@"
SH

cat >"$bin_dir/sleep" <<'SH'
#!/usr/bin/env bash
exit 0
SH

cat >"$bin_dir/curl" <<'SH'
#!/usr/bin/env bash
exit 0
SH

cat >"$bin_dir/swaks" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf 'swaks' >>"$PHPANEL_TEST_MAIL_LOG"
for arg in "$@"; do
  printf ' %s' "$arg" >>"$PHPANEL_TEST_MAIL_LOG"
done
printf '\n' >>"$PHPANEL_TEST_MAIL_LOG"
printf '250 Ok\n'
SH

cat >"$bin_dir/openssl" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
input="$(cat || true)"
printf 'openssl %s\n' "$*" >>"$PHPANEL_TEST_MAIL_LOG"

if [[ "$input" == *"EHLO smoke.test"* ]]; then
  printf '220 mail.test ESMTP\r\n'
  exit 0
fi

if [[ "$input" == *"SEARCH SUBJECT \"smoke-"* ]]; then
  cat <<'OUT'
1 OK [CAPABILITY IMAP4rev1] Logged in
* LIST (\Drafts) "." "Drafts"
* LIST (\Sent) "." "Sent"
* LIST (\Trash) "." "Trash"
* LIST (\Junk) "." "Junk"
* SEARCH 1
5 OK Logout completed
OUT
  exit 0
fi

if [[ "$input" == *"SEARCH SUBJECT \"dkim-"* ]]; then
  count=0
  if [[ -f "$PHPANEL_TEST_MAIL_DKIM_SEARCH_COUNT" ]]; then
    count="$(cat "$PHPANEL_TEST_MAIL_DKIM_SEARCH_COUNT")"
  fi
  count=$((count + 1))
  printf '%s' "$count" >"$PHPANEL_TEST_MAIL_DKIM_SEARCH_COUNT"
  if [[ "$count" -eq 1 ]]; then
    cat <<'OUT'
1 OK [CAPABILITY IMAP4rev1] Logged in
* 2 EXISTS
* SEARCH
4 OK Logout completed
OUT
    exit 0
  fi
  printf '1 OK [CAPABILITY IMAP4rev1] Logged in\r\n'
  printf '* 2 EXISTS\r\n'
  printf '* SEARCH 2\r\n'
  printf '4 OK Logout completed\r\n'
  exit 0
fi

if [[ "$input" == *"FETCH 2"* ]]; then
  cat <<'OUT'
1 OK [CAPABILITY IMAP4rev1] Logged in
* 2 FETCH (BODY[HEADER.FIELDS (SUBJECT DKIM-SIGNATURE)] {88}
Subject: dkim-smoke
DKIM-Signature: v=1; a=rsa-sha256; d=example.test; s=phpanel;
)
4 OK Logout completed
OUT
  exit 0
fi

printf '1 OK Login completed\n'
SH

chmod +x "$bin_dir/timeout" "$bin_dir/sleep" "$bin_dir/curl" "$bin_dir/swaks" "$bin_dir/openssl"

PATH="$bin_dir:$PATH" \
PHPANEL_TEST_MAIL_LOG="$log_file" \
PHPANEL_TEST_MAIL_DKIM_SEARCH_COUNT="$dkim_count_file" \
  "$ROOT_DIR/scripts/smoke-test-mail.sh" --insecure mail.test __smoketest@example.test secret >"$tmp/out"

grep -q "PASS: smtp accepted outbound DKIM probe" "$tmp/out"
grep -q "PASS: outbound DKIM signature present" "$tmp/out"
grep -q -- "--server mail.test:587" "$log_file"
grep -q -- "--auth-user __smoketest@example.test" "$log_file"
grep -q -- "--auth-password secret" "$log_file"
if grep -E 'openssl .*:993.*-no_ign_eof|openssl .*-no_ign_eof.*:993' "$log_file"; then
  echo "IMAP openssl probe must not use -no_ign_eof" >&2
  exit 1
fi
grep -qx "2" "$dkim_count_file"

printf 'mail smoke tests passed\n'
