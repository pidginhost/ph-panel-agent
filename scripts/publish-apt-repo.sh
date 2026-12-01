#!/usr/bin/env bash
# Rebuild the signed apt repository from every release in the GitLab package
# registry and push it to the mirror. Runs in the tag pipeline after publish.
#
# Required CI variables (protected, so only protected tags see them):
#   PHPANEL_GPG_SIGNING_KEY     file: armored secret key of the release key
#   PHPANEL_MIRROR_SSH_KEY      file: deploy key for the mirror's rrsync account
#   PHPANEL_MIRROR_KNOWN_HOSTS  mirror host keys
# PHPANEL_MIRROR_TARGET overrides the rsync destination (the rrsync chroot that
# nginx serves as https://mirrors.pidginhost.com/phpanel/).
set -euo pipefail

: "${CI_COMMIT_TAG:?tag pipelines only}"
: "${PHPANEL_GPG_SIGNING_KEY:?PHPANEL_GPG_SIGNING_KEY is not set; is the tag protected?}"
: "${PHPANEL_MIRROR_SSH_KEY:?PHPANEL_MIRROR_SSH_KEY is not set; is the tag protected?}"
: "${PHPANEL_MIRROR_KNOWN_HOSTS:?PHPANEL_MIRROR_KNOWN_HOSTS is not set; is the tag protected?}"
target="${PHPANEL_MIRROR_TARGET:-csm-deploy@mirrors.pidginhost.com:}"
registry="${CI_API_V4_URL}/projects/${CI_PROJECT_ID}/packages"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
. "$ROOT_DIR/deployments/packaging/binaries.sh"
work="$(mktemp -d)"
export GNUPGHOME="$work/gnupg"
# Keys never outlive the job, including on cancellation.
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -m 700 "$GNUPGHOME" "$work/ssh"

# Every release version, oldest upload first, with its first upload time.
page=1
: > "$work/packages.json"
while :; do
  body="$(curl --fail --silent --show-error --header "JOB-TOKEN: ${CI_JOB_TOKEN}" \
    "${registry}?package_type=generic&package_name=phpanel-agent&per_page=100&page=${page}")"
  [[ "$(jq length <<<"$body")" == 0 ]] && break
  printf '%s\n' "$body" >> "$work/packages.json"
  page=$((page + 1))
done
jq -rs 'add // [] | map(select(.name == "phpanel-agent" and (.version | test("^v[0-9]"))))
  | group_by(.version) | map(min_by(.created_at)) | sort_by(.created_at)
  | .[] | "\(.version) \(.created_at)"' "$work/packages.json" > "$work/releases"
if ! awk -v tag="$CI_COMMIT_TAG" '$1 == tag { found = 1 } END { exit !found }' "$work/releases"; then
  echo "publish-apt-repo: ${CI_COMMIT_TAG} is not in the package registry" >&2
  exit 1
fi
cat "$work/releases"

mkdir "$work/debs"
gpg --batch --quiet --import "$PHPANEL_GPG_SIGNING_KEY"
: > "$work/verified-releases"
while read -r tag released_at; do
  phpanel_package_version "$tag" >/dev/null
  url="${registry}/generic/phpanel-agent/${tag}"
  # The signature is uploaded last. Missing signatures belong to incomplete
  # or untrusted uploads, not releases. Other HTTP/network errors stay fatal.
  # Basic auth follows same-host redirects without forwarding the job token
  # to an object-storage host, unlike a custom JOB-TOKEN header.
  if status="$(curl --fail --silent --show-error --location \
    --user "gitlab-ci-token:${CI_JOB_TOKEN}" --write-out '%{http_code}' \
    --output "$work/SHA256SUMS.sig" "$url/SHA256SUMS.sig")"; then
    :
  elif [[ "$status" == 404 && "$tag" != "$CI_COMMIT_TAG" ]]; then
    continue
  else
    echo "publish-apt-repo: cannot fetch signed manifest for $tag" >&2
    exit 1
  fi
  curl --fail --silent --show-error --location --user "gitlab-ci-token:${CI_JOB_TOKEN}" \
    --output "$work/SHA256SUMS" "$url/SHA256SUMS"
  gpg --batch --no-auto-key-retrieve --verify "$work/SHA256SUMS.sig" "$work/SHA256SUMS"
  for arch in amd64 arm64; do
    file="phpanel-agent_${tag}_${arch}.deb"
    expected="$(awk -v file="$file" '$2 == file { print $1 }' "$work/SHA256SUMS")"
    if [[ ! "$expected" =~ ^[0-9a-f]{64}$ ]]; then
      echo "publish-apt-repo: missing or ambiguous checksum for $file" >&2
      exit 1
    fi
    curl --fail --silent --show-error --location --user "gitlab-ci-token:${CI_JOB_TOKEN}" \
      --output "$work/debs/$file" "$url/$file"
    actual="$(sha256sum "$work/debs/$file" | cut -d' ' -f1)"
    if [[ "$actual" != "$expected" ]]; then
      echo "publish-apt-repo: checksum mismatch for $file" >&2
      exit 1
    fi
  done
  printf '%s %s\n' "$tag" "$released_at" >> "$work/verified-releases"
done < "$work/releases"

CHANGELOG_URL_BASE="${CI_PROJECT_URL}/-/releases" \
  bash "$ROOT_DIR/scripts/build-apt-repo.sh" "$work/verified-releases" "$work/debs" "$work/out"

tr -d '\r' < "$PHPANEL_MIRROR_SSH_KEY" > "$work/ssh/key"
printf '\n' >> "$work/ssh/key"
printf '%s\n' "$PHPANEL_MIRROR_KNOWN_HOSTS" > "$work/ssh/known_hosts"
chmod 600 "$work/ssh/key" "$work/ssh/known_hosts"
ssh_cmd="ssh -i $work/ssh/key -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$work/ssh/known_hosts"
# Publish every dependency before the signed snapshots and panel catalog.
# Retain old blobs and by-hash indexes for clients using an earlier snapshot.
# --checksum also detects same-size changes within one mtime tick on retries.
rsync -rltzc --delay-updates --chmod=D755,F644 -e "$ssh_cmd" \
  --exclude=InRelease --exclude=Release --exclude=Release.gpg --exclude=versions.json \
  "$work/out/" "$target"
rsync -rltzc --delay-updates --chmod=D755,F644 -e "$ssh_cmd" \
  --include='*/' --include=InRelease --include=Release --include=Release.gpg --exclude='*' \
  "$work/out/" "$target"
# Advertise versions only after every suite's signed snapshot is available.
rsync -rltzc --delay-updates --chmod=D755,F644 -e "$ssh_cmd" \
  --include='*/' --include=versions.json --exclude='*' \
  "$work/out/" "$target"
echo "publish-apt-repo: published $(wc -l < "$work/verified-releases") releases to ${target}"
