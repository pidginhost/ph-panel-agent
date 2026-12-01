#!/bin/sh
# Run under the same GitLab resource group as publish.
set -eu

packages="${CI_API_V4_URL}/projects/${CI_PROJECT_ID}/packages"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Spool only the metadata needed for retention. Read every page before deleting
# anything, since each deletion can change the offsets of subsequent pages.
list_pages() {
    page=1
    while :; do
        curl -fsS --header "JOB-TOKEN: ${CI_JOB_TOKEN}" --output "$work/page" \
            "$1&per_page=100&page=$page"
        count=$(jq -ser '
            if length == 1 and (.[0] | type == "array" and
                all(.[]; .id | type == "number" and . > 0 and . == floor))
            then .[0] | length else error("invalid package registry page") end
        ' "$work/page")
        [ "$count" -gt 0 ] || break
        jq -c "$2" "$work/page"
        page=$((page + 1))
    done
}

list_pages "$packages?package_name=$BINARY_NAME&package_type=generic&order_by=created_at&sort=desc" \
    '.[] | {id, name, version, created_at}' > "$work/packages"
# GitLab searches package_name by substring. Only the exact package belongs
# to this publisher, and only commit versions are disposable.
jq -cs --arg name "$BINARY_NAME" 'unique_by(.id) | map(select(.name == $name))' \
    "$work/packages" > "$work/agent"
jq -r 'map(select(.version | strings | test("^[0-9a-f]{7,40}$")))
    | sort_by(.created_at, .id) | reverse | .[2:][].id' "$work/agent" > "$work/delete"
latest=$(jq -r 'map(select(.version == "latest")) |
    if length > 1 then error("ambiguous latest package") else .[0].id // empty end' "$work/agent")

if [ -n "$latest" ]; then
    list_pages "$packages/$latest/package_files?order_by=id&sort=asc" \
        '.[] | if (.file_name | type == "string" and length > 0)
         then {id, file_name} else error("missing registry file name") end' > "$work/files"
    # publish uploads SHA256SUMS last. A higher ID can belong to a later
    # publish that stopped halfway. Keep it and the last completed build.
    jq -rs --arg name "$BINARY_NAME" --arg prefix "$latest/package_files/" '
        def key:
            (.file_name | select(startswith($name + "_")) | ltrimstr($name + "_")
             | capture("^v?[0-9][0-9A-Za-z._+~-]*_(?<arch>amd64[.]deb|arm64[.]deb|x86_64[.]rpm|aarch64[.]rpm)$")
             | [.arch]) // .file_name;
        unique_by(.id)
        | (map(select(.file_name == "SHA256SUMS").id) | max) as $complete
        | map(select(.id <= $complete)) | group_by(key)[]
        | sort_by(.id) | .[:-1][] | $prefix + (.id | tostring)
    ' "$work/files" >> "$work/delete"
fi

while IFS= read -r target; do
    echo "Deleting registry entry $target"
    status=$(curl -fsS --request DELETE --header "JOB-TOKEN: ${CI_JOB_TOKEN}" \
        --output /dev/null --write-out '%{http_code}' "$packages/$target")
    case "$status" in
        2??) ;;
        *) echo "Unexpected registry status $status" >&2; exit 1 ;;
    esac
done < "$work/delete"
