#!/usr/bin/env bash
# Authenticate the checksum manifest produced from this protected tag's build
# artifacts. Registry write access alone must not grant apt signing authority.
set -euo pipefail

: "${CI_COMMIT_TAG:?tag pipelines only}"
: "${PHPANEL_GPG_SIGNING_KEY:?PHPANEL_GPG_SIGNING_KEY is not set; is the tag protected?}"
manifest="${1:?usage: sign-release.sh <checksum-manifest>}"
[[ -s "$manifest" ]] || { echo "sign-release: empty manifest" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --quiet --import "$PHPANEL_GPG_SIGNING_KEY"
gpg --batch --yes --digest-algo SHA512 --detach-sign --output "$manifest.sig" "$manifest"
