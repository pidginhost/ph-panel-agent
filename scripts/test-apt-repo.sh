#!/usr/bin/env bash
# Builds a signed repository from fake releases and checks it with gpgv, the
# panel's versions.json contract and a real apt-get update, then runs the
# publish driver against stub registry and mirror commands. Runs as root on
# Debian with apt-utils, dpkg-dev, gnupg, jq and rsync installed.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
build="$ROOT_DIR/scripts/build-apt-repo.sh"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

export GNUPGHOME="$tmp/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --quiet --passphrase '' --quick-gen-key 'repo test' ed25519 sign never
gpg --batch --export > "$tmp/key.gpg"
gpg --batch --armor --export-secret-keys > "$tmp/secret.asc"

mkdir "$tmp/debs"
fake_deb() { # <tag> <version> <arch>
  local dir="$tmp/pkg-$1-$3"
  mkdir -p "$dir/DEBIAN"
  printf 'Package: phpanel-agent\nVersion: %s\nArchitecture: %s\nMaintainer: t <t@example.com>\nDescription: test\n' "$2" "$3" > "$dir/DEBIAN/control"
  dpkg-deb --build --root-owner-group "$dir" "$tmp/debs/phpanel-agent_$1_$3.deb" >/dev/null
}
for arch in amd64 arm64; do
  fake_deb v1.0.0-rc.1 '1.0.0~rc.1' "$arch"
  fake_deb v1.0.0 1.0.0 "$arch"
  fake_deb v1.1.0-rc.1 '1.1.0~rc.1' "$arch"
done
# A development package stays below both the candidate and final release.
dpkg --compare-versions '0.0.0+git20261110120000.abc1234' lt '1.0.0~rc.1' || fail "development ordering"
dpkg --compare-versions '1.0.0~rc.1' lt 1.0.0 || fail "prerelease ordering"
cat > "$tmp/releases" <<'TXT'
v1.0.0-rc.1 2026-11-10T10:00:00.000Z
v1.1.0-rc.1 2026-12-10T10:00:00.000Z
v1.0.0 2026-11-20T10:00:00.000Z
TXT

CHANGELOG_URL_BASE=https://example.com/releases bash "$build" "$tmp/releases" "$tmp/debs" "$tmp/out"

for suite in debian-13 ubuntu-24.04 ubuntu-26.04; do
  root="$tmp/out/apt/$suite"
  for channel in stable beta; do
    gpgv --keyring "$tmp/key.gpg" "$root/dists/$channel/InRelease" 2>/dev/null || fail "$suite $channel InRelease signature"
    gpgv --keyring "$tmp/key.gpg" "$root/dists/$channel/Release.gpg" "$root/dists/$channel/Release" 2>/dev/null ||
      fail "$suite $channel Release.gpg signature"
    grep -qx "Suite: $channel" "$root/dists/$channel/Release" || fail "$suite $channel suite name"
    grep -qx 'Acquire-By-Hash: yes' "$root/dists/$channel/Release" || fail "apt must use immutable indexes"
    for arch in amd64 arm64; do
      for index in Packages Packages.gz; do
        for algorithm in SHA256 SHA512; do
          case "$algorithm" in
            SHA256) sum=sha256sum ;;
            SHA512) sum=sha512sum ;;
          esac
          dir="$root/dists/$channel/main/binary-$arch"
          hash="$($sum "$dir/$index" | cut -d' ' -f1)"
          cmp "$dir/$index" "$dir/by-hash/$algorithm/$hash" || fail "missing immutable $index"
        done
      done
    done
  done
  got="$(grep '^Version:' "$root/dists/stable/main/binary-amd64/Packages" | sort | tr '\n' ' ')"
  [[ "$got" == "Version: 1.0.0 " ]] || fail "$suite stable must hold only releases: $got"
  got="$(grep -c '^Version:' "$root/dists/beta/main/binary-arm64/Packages")"
  [[ "$got" == 3 ]] || fail "$suite beta must hold every version: $got"
  grep '^Filename:' "$root/dists/beta/main/binary-amd64/Packages" | while read -r _ file; do
    [[ -f "$root/$file" ]] || fail "$suite missing pool file $file"
  done
done

jq -e '.channel == "stable" and .package == "phpanel-agent" and .distro == ""
  and ([.versions[].version] == ["1.0.0"])' "$tmp/out/apt/stable/versions.json" >/dev/null ||
  fail "stable versions.json: $(cat "$tmp/out/apt/stable/versions.json")"
jq -e '[.versions[].version] == ["1.1.0~rc.1", "1.0.0", "1.0.0~rc.1"]' "$tmp/out/apt/beta/versions.json" >/dev/null ||
  fail "beta versions.json must be newest first: $(cat "$tmp/out/apt/beta/versions.json")"
want_sha="$(sha256sum "$tmp/debs/phpanel-agent_v1.0.0_amd64.deb" | cut -d' ' -f1)"
jq -e --arg sha "$want_sha" '.versions[0] | .sha256 == $sha and .released_at == "2026-11-20T10:00:00.000Z"
  and .changelog_url == "https://example.com/releases/v1.0.0" and .severity == "regular"' \
  "$tmp/out/apt/stable/versions.json" >/dev/null || fail "stable entry: $(cat "$tmp/out/apt/stable/versions.json")"
gpg --batch --import "$tmp/out/phpanel-signing.asc" 2>/dev/null || fail "published public key"

# apt itself must accept both channels and see the right candidates.
for channel in stable beta; do
  state="$tmp/apt-$channel"
  mkdir -p "$state/lists/partial" "$state/cache/archives/partial"
  echo "deb [signed-by=$tmp/key.gpg] file://$tmp/out/apt/debian-13 $channel main" > "$state/sources.list"
  apt_opts=(-o "Dir::Etc::SourceList=$state/sources.list" -o "Dir::Etc::SourceParts=-"
    -o "Dir::State::Lists=$state/lists" -o "Dir::Cache=$state/cache" -o "APT::Update::Error-Mode=any"
    -o "APT::Sandbox::User=root")
  apt-get "${apt_opts[@]}" -qq update || fail "apt-get update $channel"
  candidate="$(apt-cache "${apt_opts[@]}" policy phpanel-agent | awk '/Candidate:/ {print $2}')"
  case "$channel" in
    stable) [[ "$candidate" == 1.0.0 ]] || fail "stable candidate: $candidate" ;;
    beta) [[ "$candidate" == '1.1.0~rc.1' ]] || fail "beta candidate: $candidate" ;;
  esac
done

# The publish driver lists every registry page, keeps only release versions
# and pushes the signed tree.
mkdir -p "$tmp/bin" "$tmp/registry" "$tmp/mirror"
cat > "$tmp/registry/1" <<'JSON'
[{"name":"phpanel-agent","version":"v1.0.0-rc.1","created_at":"2026-11-10T10:00:00.000Z"},
 {"name":"phpanel-agent","version":"abc1234","created_at":"2026-11-11T10:00:00.000Z"},
 {"name":"phpanel-agent","version":"latest","created_at":"2026-11-12T10:00:00.000Z"},
 {"name":"phpanel-agent","version":"v1.0.0","created_at":"2026-11-20T10:00:00.000Z"},
 {"name":"phpanel-agent","version":"v1.0.0","created_at":"2026-11-21T10:00:00.000Z"}]
JSON
cat > "$tmp/registry/2" <<'JSON'
[{"name":"phpanel-agent","version":"v1.1.0-rc.1","created_at":"2026-12-10T10:00:00.000Z"},
 {"name":"phpanel-agent-extra","version":"v9.0.0","created_at":"2026-12-11T10:00:00.000Z"}]
JSON
cat > "$tmp/bin/curl" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
out=""
args=" $* "
for arg; do url="$arg"; done
while [[ $# -gt 0 ]]; do
  [[ "$1" == --output ]] && out="$2"
  shift
done
case "$url" in
  *"/packages?"*)
    page="${url##*page=}"
    cat "$TEST_REGISTRY/$page" 2>/dev/null || echo '[]' ;;
  *"/packages/generic/phpanel-agent/"*)
    file="${url##*/}"
    tag="${url%/*}"; tag="${tag##*/}"
    printf '%s\n' "$tag/$file" >> "$TEST_DOWNLOAD_LOG"
    case "$file" in
      SHA256SUMS*) src="$TEST_DEBS/$tag/$file" ;;
      *) src="$TEST_DEBS/$file" ;;
    esac
    if [[ -f "$src" ]]; then
      cp "$src" "$out"
      [[ "$args" != *--write-out* ]] || printf 200
    else
      [[ "$args" != *--write-out* ]] || printf 404
      exit 22
    fi ;;
  *) echo "unexpected curl $url" >&2; exit 1 ;;
esac
SH
cat > "$tmp/bin/rsync" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$@" > "$TEST_MIRROR.args"
case " $* " in
  *" --exclude=InRelease "*) stage=1 ;;
  *" --include=InRelease "*) stage=2 ;;
  *) stage=3 ;;
esac
[[ "${TEST_RSYNC_FAIL:-}" != "$stage" ]] || exit 1
# Use the real rsync locally so filters and publication order are exercised.
args=("${@:1:$#-1}")
"$TEST_RSYNC" "${args[@]}" "$TEST_MIRROR/"
if [[ " $* " == *" --exclude=InRelease "* ]]; then
  # The first pass may add blobs, but must leave the signed snapshot intact.
  if [[ -f "$TEST_MIRROR.before" ]]; then
    cmp "$TEST_MIRROR.before" "$TEST_MIRROR/apt/debian-13/dists/beta/InRelease"
  else
    [[ ! -f "$TEST_MIRROR/apt/debian-13/dists/beta/InRelease" ]]
  fi
fi
if [[ " $* " == *" --include=InRelease "* ]]; then
  # The catalog must not advertise a release before all apt snapshots exist.
  if [[ -f "$TEST_MIRROR.catalog-before" ]]; then
    cmp "$TEST_MIRROR.catalog-before" "$TEST_MIRROR/apt/beta/versions.json"
  else
    [[ ! -f "$TEST_MIRROR/apt/beta/versions.json" ]]
  fi
fi
SH
chmod +x "$tmp/bin/curl" "$tmp/bin/rsync"
real_rsync="$(command -v rsync)"
for tag in v1.0.0-rc.1 v1.0.0 v1.1.0-rc.1; do
  mkdir -p "$tmp/debs/$tag"
  (cd "$tmp/debs" && sha256sum "phpanel-agent_${tag}_amd64.deb" "phpanel-agent_${tag}_arm64.deb") > "$tmp/debs/$tag/SHA256SUMS"
  CI_COMMIT_TAG="$tag" PHPANEL_GPG_SIGNING_KEY="$tmp/secret.asc" \
    bash "$ROOT_DIR/scripts/sign-release.sh" "$tmp/debs/$tag/SHA256SUMS"
  gpgv --keyring "$tmp/key.gpg" "$tmp/debs/$tag/SHA256SUMS.sig" "$tmp/debs/$tag/SHA256SUMS" 2>/dev/null || fail "release signature"
done
if CI_COMMIT_TAG='' PHPANEL_GPG_SIGNING_KEY="$tmp/secret.asc" \
  bash "$ROOT_DIR/scripts/sign-release.sh" "$tmp/debs/v1.0.0/SHA256SUMS" >/dev/null 2>&1; then
  fail "untagged build must not sign a release"
fi
: > "$tmp/empty-manifest"
if CI_COMMIT_TAG=v1.0.0 PHPANEL_GPG_SIGNING_KEY="$tmp/secret.asc" \
  bash "$ROOT_DIR/scripts/sign-release.sh" "$tmp/empty-manifest" >/dev/null 2>&1; then
  fail "empty release manifest must not be signed"
fi
echo 'stub-key' > "$tmp/ssh-key"
publish() {
  if [[ -f "$tmp/mirror/apt/beta/versions.json" ]]; then
    cp "$tmp/mirror/apt/beta/versions.json" "$tmp/mirror.catalog-before"
  fi
  env -u GNUPGHOME PATH="$tmp/bin:$PATH" TEST_REGISTRY="$tmp/registry" TEST_DEBS="$tmp/debs" TEST_MIRROR="$tmp/mirror" \
    TEST_RSYNC="$real_rsync" TEST_DOWNLOAD_LOG="$tmp/downloads" \
    CI_COMMIT_TAG="$1" CI_API_V4_URL=https://git.example.com/api/v4 CI_PROJECT_ID=845 CI_JOB_TOKEN=token \
    CI_PROJECT_URL=https://git.example.com/agent PHPANEL_GPG_SIGNING_KEY="$tmp/secret.asc" \
    PHPANEL_MIRROR_SSH_KEY="$tmp/ssh-key" PHPANEL_MIRROR_KNOWN_HOSTS='mirror ssh-ed25519 AAAA' \
    bash "$ROOT_DIR/scripts/publish-apt-repo.sh"
}
publish v1.1.0-rc.1 >/dev/null || fail "publish driver"
jq -e '[.versions[].version] == ["1.1.0~rc.1", "1.0.0", "1.0.0~rc.1"]
  and .versions[1].released_at == "2026-11-20T10:00:00.000Z"
  and .versions[1].changelog_url == "https://git.example.com/agent/-/releases/v1.0.0"' \
  "$tmp/mirror/apt/beta/versions.json" >/dev/null || fail "published beta: $(cat "$tmp/mirror/apt/beta/versions.json")"
gpgv --keyring "$tmp/key.gpg" "$tmp/mirror/apt/ubuntu-26.04/dists/stable/InRelease" 2>/dev/null || fail "published InRelease"
grep -qx 'csm-deploy@mirrors.pidginhost.com:' "$tmp/mirror.args" || fail "rsync target: $(cat "$tmp/mirror.args")"
# A second publication must retain indexes referenced by earlier signed snapshots.
cp "$tmp/mirror/apt/debian-13/dists/beta/InRelease" "$tmp/mirror.before"
index_dir="$tmp/mirror/apt/debian-13/dists/beta/main/binary-amd64"
old_index="$index_dir/by-hash/SHA256/$(sha256sum "$index_dir/Packages" | cut -d' ' -f1)"
cp "$index_dir/Packages" "$tmp/old-Packages"
publish v1.1.0-rc.1 >/dev/null || fail "repeat publication"
[[ -f "$old_index" ]] || fail "old immutable indexes must survive publication"
cp "$tmp/mirror/apt/debian-13/dists/beta/InRelease" "$tmp/mirror.before"

# Matching the pipeline tag is literal, not a regular expression.
cp "$tmp/registry/1" "$tmp/registry-before"
jq 'map(if .version == "v1.0.0" then .version = "v1x0x0" else . end)' \
  "$tmp/registry-before" > "$tmp/registry/1"
: > "$tmp/downloads"
if publish v1.0.0 >/dev/null 2>&1; then
  fail "a similar registry tag must not satisfy the pipeline tag"
fi
[[ ! -s "$tmp/downloads" ]] || fail "missing pipeline tag must stop before downloading packages"
cp "$tmp/registry-before" "$tmp/registry/1"
if publish v2.0.0 >/dev/null 2>&1; then
  fail "a tag missing from the registry must fail"
fi

# Unsigned/incomplete uploads never enter the signed repository. A current
# tag must be complete; other in-flight uploads wait for their own pipeline.
mv "$tmp/debs/v1.1.0-rc.1/SHA256SUMS.sig" "$tmp/signature"
if publish v1.1.0-rc.1 >/dev/null 2>&1; then
  fail "unsigned current release must fail"
fi
publish v1.0.0 >/dev/null || fail "unrelated incomplete upload must not block publication"
jq -e '[.versions[].version] == ["1.0.0", "1.0.0~rc.1"]' "$tmp/mirror/apt/beta/versions.json" >/dev/null || fail "unsigned release was advertised"
cmp "$old_index" "$tmp/old-Packages" || fail "previous signed snapshot lost its index"
mv "$tmp/signature" "$tmp/debs/v1.1.0-rc.1/SHA256SUMS.sig"
cp "$tmp/mirror/apt/debian-13/dists/beta/InRelease" "$tmp/mirror.before"

cp "$tmp/debs/phpanel-agent_v1.0.0_arm64.deb" "$tmp/original.deb"
printf 'tampered\n' >> "$tmp/debs/phpanel-agent_v1.0.0_arm64.deb"
if publish v1.1.0-rc.1 >/dev/null 2>&1; then
  fail "modified registry package must not be signed"
fi
cp "$tmp/original.deb" "$tmp/debs/phpanel-agent_v1.0.0_arm64.deb"
cp "$tmp/debs/v1.0.0/SHA256SUMS" "$tmp/original-sums"
printf 'tampered\n' >> "$tmp/debs/v1.0.0/SHA256SUMS"
if publish v1.1.0-rc.1 >/dev/null 2>&1; then
  fail "modified checksum manifest must not be trusted"
fi
cp "$tmp/original-sums" "$tmp/debs/v1.0.0/SHA256SUMS"

# Even a validly signed manifest must identify each architecture exactly once.
for mode in missing duplicate; do
  case "$mode" in
    missing) sed '/_arm64.deb$/d' "$tmp/original-sums" > "$tmp/debs/v1.0.0/SHA256SUMS" ;;
    duplicate) cat "$tmp/original-sums" "$tmp/original-sums" > "$tmp/debs/v1.0.0/SHA256SUMS" ;;
  esac
  gpg --batch --yes --detach-sign "$tmp/debs/v1.0.0/SHA256SUMS"
  if publish v1.1.0-rc.1 >/dev/null 2>&1; then
    fail "$mode checksum must fail publication"
  fi
done

# A signature made by a different key cannot authorize packages for this repo.
mkdir -m 700 "$tmp/untrusted-gnupg"
GNUPGHOME="$tmp/untrusted-gnupg" gpg --batch --quiet --passphrase '' --quick-gen-key 'untrusted test' ed25519 sign never
cp "$tmp/original-sums" "$tmp/debs/v1.0.0/SHA256SUMS"
GNUPGHOME="$tmp/untrusted-gnupg" gpg --batch --yes --detach-sign "$tmp/debs/v1.0.0/SHA256SUMS"
if publish v1.1.0-rc.1 >/dev/null 2>&1; then
  fail "untrusted signature must fail publication"
fi

# A legitimate rebuild of the same tag must not change bytes referenced by a
# client that already downloaded the earlier signed index.
old_pool="$(awk '$1 == "Version:" { wanted = ($2 == "1.0.0") } wanted && $1 == "Filename:" { print $2 }' "$tmp/old-Packages")"
[[ -n "$old_pool" ]] || fail "old package reference"
cp "$tmp/mirror/apt/debian-13/$old_pool" "$tmp/old-package.deb"
mkdir -p "$tmp/pkg-v1.0.0-amd64/usr/share/phpanel-agent"
printf 'rebuilt\n' > "$tmp/pkg-v1.0.0-amd64/usr/share/phpanel-agent/build"
dpkg-deb --build --root-owner-group "$tmp/pkg-v1.0.0-amd64" "$tmp/debs/phpanel-agent_v1.0.0_amd64.deb" >/dev/null
(cd "$tmp/debs" && sha256sum phpanel-agent_v1.0.0_amd64.deb phpanel-agent_v1.0.0_arm64.deb) > "$tmp/debs/v1.0.0/SHA256SUMS"
gpg --batch --yes --detach-sign "$tmp/debs/v1.0.0/SHA256SUMS"
publish v1.1.0-rc.1 >/dev/null || fail "authorized rebuild"
cmp "$tmp/mirror/apt/debian-13/$old_pool" "$tmp/old-package.deb" || fail "old snapshot lost its package bytes"

# Failed transfers stop the remaining stages and never advertise a partial
# publication. The next job can repeat all stages without a separate rollback.
for stage in 1 2 3; do
  cp "$tmp/mirror/apt/debian-13/dists/beta/InRelease" "$tmp/mirror.before"
  cp "$tmp/mirror/apt/beta/versions.json" "$tmp/catalog-before-failure"
  if TEST_RSYNC_FAIL="$stage" publish v1.1.0-rc.1 >/dev/null 2>&1; then
    fail "transfer failure in stage $stage must stop publication"
  fi
  cmp "$tmp/catalog-before-failure" "$tmp/mirror/apt/beta/versions.json" || fail "failed publication changed the catalog"
done
cp "$tmp/mirror/apt/debian-13/dists/beta/InRelease" "$tmp/mirror.before"
publish v1.1.0-rc.1 >/dev/null || fail "retry after interrupted publication"

# A package filename is not evidence of its package name or architecture.
for field in Package Architecture; do
  case "$field" in
    Package) value=unrelated-package ;;
    Architecture) value=amd64 ;;
  esac
  sed "s/^$field:.*/$field: $value/" "$tmp/pkg-v1.0.0-arm64/DEBIAN/control" > "$tmp/control"
  cp "$tmp/control" "$tmp/pkg-v1.0.0-arm64/DEBIAN/control"
  dpkg-deb --build --root-owner-group "$tmp/pkg-v1.0.0-arm64" "$tmp/debs/phpanel-agent_v1.0.0_arm64.deb" >/dev/null
  if CHANGELOG_URL_BASE=https://example.com/releases bash "$build" "$tmp/releases" "$tmp/debs" "$tmp/invalid-$field" >/dev/null 2>&1; then
    fail "wrong $field must fail the build"
  fi
  sed "s/^Package:.*/Package: phpanel-agent/" "$tmp/pkg-v1.0.0-arm64/DEBIAN/control" > "$tmp/control"
  cp "$tmp/control" "$tmp/pkg-v1.0.0-arm64/DEBIAN/control"
done

# A listed release without its package must stop the build.
rm "$tmp/debs/phpanel-agent_v1.0.0_arm64.deb"
if CHANGELOG_URL_BASE=https://example.com/releases bash "$build" "$tmp/releases" "$tmp/debs" "$tmp/out2" 2>/dev/null; then
  fail "missing package must fail the build"
fi

echo "apt repository tests passed"
