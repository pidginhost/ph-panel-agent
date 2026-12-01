#!/usr/bin/env bash
# Print the CHANGELOG.md section for a release tag, for the GitLab release
# description. A missing or empty section fails, so a tag without release notes
# stops in the check stage before anything is published.
set -euo pipefail

tag="${1:?usage: release-notes.sh <tag> [changelog]}"
changelog="${2:-CHANGELOG.md}"
version="${tag#v}"

# Exact header match: "## [1.0]" must not select "## [1.0.0]". Link reference
# definitions ("[1.0.0]: https://...") close the last section.
notes="$(awk -v header="## [$version]" '
  index($0, header) == 1 && (length($0) == length(header) || substr($0, length(header) + 1, 1) == " ") { found = 1; next }
  found && (/^## \[/ || /^\[[^]]+\]: /) { exit }
  found { print }
' "$changelog" | sed -e '/./,$!d')"

if [[ -z "${notes//[[:space:]]/}" ]]; then
  echo "release-notes: no CHANGELOG section for ${version} in ${changelog}" >&2
  exit 1
fi
printf '%s\n' "$notes"
