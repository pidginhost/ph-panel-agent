#!/usr/bin/env bash
# Build the signed apt repository and the per-channel versions.json that agents
# and the panel read from mirrors.pidginhost.com/phpanel. The tree is rebuilt
# from every published release on each tag, so it always holds every version
# an operator might pin or roll back to.
#
# usage: build-apt-repo.sh <releases> <deb-dir> <out-dir>
#   <releases>  one "<tag> <released-at RFC 3339>" line per release
#   <deb-dir>   phpanel-agent_<tag>_<arch>.deb for every release and arch
#   <out-dir>   receives apt/<suite>/{pool,dists}, apt/<channel>/versions.json
#               and phpanel-signing.asc
# Environment: GNUPGHOME holding the signing key, CHANGELOG_URL_BASE.
#
# A prerelease (a version with "~") is published to beta only; a release to
# stable and beta. Every suite carries the same packages: the agent .deb does
# not depend on the distribution release.
set -euo pipefail

releases="${1:?usage: build-apt-repo.sh <releases> <deb-dir> <out-dir>}"
debs="${2:?usage: build-apt-repo.sh <releases> <deb-dir> <out-dir>}"
out="${3:?usage: build-apt-repo.sh <releases> <deb-dir> <out-dir>}"
: "${CHANGELOG_URL_BASE:?CHANGELOG_URL_BASE is required}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=deployments/packaging/binaries.sh
. "$ROOT_DIR/deployments/packaging/binaries.sh"

pkg=phpanel-agent
suites="debian-13 ubuntu-24.04 ubuntu-26.04"
archs="amd64 arm64"
channels="stable beta"

key="$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1 == "fpr" { print $10; exit }')"
if [[ -z "$key" ]]; then
  echo "build-apt-repo: no secret signing key in GNUPGHOME" >&2
  exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
archive="$work/archive"
mkdir -p "$archive/pool/main"
for channel in $channels; do
  mkdir -p "$work/scan-$channel/pool/main"
  : > "$work/$channel.tsv"
done

while read -r tag released_at; do
  [[ -n "$tag" ]] || continue
  version="$(phpanel_package_version "$tag")"
  case "$version" in
    *~*) targets="beta" ;;
    *) targets="stable beta" ;;
  esac
  for arch in $archs; do
    src="$debs/${pkg}_${tag}_${arch}.deb"
    if [[ ! -f "$src" ]]; then
      echo "build-apt-repo: missing $src" >&2
      exit 1
    fi
    got="$(dpkg-deb --field "$src" Version)"
    if [[ "$got" != "$version" ]]; then
      echo "build-apt-repo: $src carries version $got, want $version" >&2
      exit 1
    fi
    if [[ "$(dpkg-deb --field "$src" Package)" != "$pkg" ||
          "$(dpkg-deb --field "$src" Architecture)" != "$arch" ]]; then
      echo "build-apt-repo: $src carries the wrong package or architecture" >&2
      exit 1
    fi
    # A retried build can have new bytes at the same version. Old signed
    # indexes must keep referring to their original package contents.
    digest="$(sha256sum "$src" | cut -d' ' -f1)"
    file="${pkg}_${version}_${digest}_${arch}.deb"
    cp "$src" "$archive/pool/main/$file"
    for channel in $targets; do
      cp "$src" "$work/scan-$channel/pool/main/$file"
    done
  done
  sha="$(sha256sum "$debs/${pkg}_${tag}_amd64.deb" | cut -d' ' -f1)"
  for channel in $targets; do
    printf '%s\t%s\t%s\t%s\n' "$version" "$released_at" "$sha" "$tag" >> "$work/$channel.tsv"
  done
done < "$releases"

for channel in $channels; do
  dist="$archive/dists/$channel"
  for arch in $archs; do
    mkdir -p "$dist/main/binary-$arch"
    # Scanning the channel's own pool copy keeps other channels' versions out;
    # the Filename paths are the same as in the shared pool.
    (cd "$work/scan-$channel" && apt-ftparchive --arch "$arch" packages pool/main) > "$dist/main/binary-$arch/Packages"
    gzip -9nkf "$dist/main/binary-$arch/Packages"
  done
  apt-ftparchive \
    -o APT::FTPArchive::Release::Origin=PidginHost \
    -o APT::FTPArchive::Release::Label=PHPanel \
    -o "APT::FTPArchive::Release::Suite=$channel" \
    -o "APT::FTPArchive::Release::Codename=$channel" \
    -o APT::FTPArchive::Release::Components=main \
    -o APT::FTPArchive::Release::Acquire-By-Hash=yes \
    -o "APT::FTPArchive::Release::Architectures=$archs" \
    release "$dist" > "$work/Release"
  mv "$work/Release" "$dist/Release"
  # Keep indexes addressable by the digest in each signed snapshot. Generate
  # these after Release so old digest paths are not included in its checksums.
  for arch in $archs; do
    dir="$dist/main/binary-$arch"
    mkdir -p "$dir/by-hash/SHA256" "$dir/by-hash/SHA512"
    for index in Packages Packages.gz; do
      cp "$dir/$index" "$dir/by-hash/SHA256/$(sha256sum "$dir/$index" | cut -d' ' -f1)"
      cp "$dir/$index" "$dir/by-hash/SHA512/$(sha512sum "$dir/$index" | cut -d' ' -f1)"
    done
  done
  gpg --batch --yes --local-user "$key" --digest-algo SHA512 --clearsign --output "$dist/InRelease" "$dist/Release"
  gpg --batch --yes --local-user "$key" --digest-algo SHA512 --armor --detach-sign --output "$dist/Release.gpg" "$dist/Release"

  mkdir -p "$out/apt/$channel"
  sort -t "$(printf '\t')" -k2,2r "$work/$channel.tsv" |
    jq -Rn --arg channel "$channel" --arg base "$CHANGELOG_URL_BASE" --arg package "$pkg" '{
      channel: $channel, distro: "", package: $package,
      versions: [inputs | split("\t") | {version: .[0], released_at: .[1], sha256: .[2],
        changelog_url: ($base + "/" + .[3]), severity: "regular"}]
    }' > "$out/apt/$channel/versions.json"
done

for suite in $suites; do
  mkdir -p "$out/apt/$suite"
  cp -R "$archive/." "$out/apt/$suite/"
done
gpg --batch --armor --export "$key" > "$out/phpanel-signing.asc"
