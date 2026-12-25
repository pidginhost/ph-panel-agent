#!/usr/bin/env bash
# Simulate a kept lab across a digest update without pulling any images.
set -euo pipefail

runner="$(dirname "$0")/knot-lab/run.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export PATH="$tmp:$PATH" KNOT_LAB_RUNTIME=podman KNOT_LAB_KEEP=1 KNOT_LAB_GOCACHE="$tmp"

cat >"$tmp/go" <<'EOF'
#!/usr/bin/env bash
echo "$KNOT_LAB_GOCACHE/mod"
EOF
cat >"$tmp/podman" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
cd "$KNOT_LAB_GOCACHE"
case "$1" in
    run)
        [[ "$3" == --name ]]
        echo "${@: -3:1}" >"$4"
        echo "$4" >>starts
        ;;
    exec)
        shift
        while [[ "$1" == -e ]]; do shift 2; done
        [[ -f "$1" ]]
        if [[ "$2" == bash && "$4" == *"go test"* ]]; then cat "$1"; fi
        ;;
    stop) ;;
    rm) rm -f -- "$3" ;;
    *) exit 1 ;;
esac
EOF
chmod +x "$tmp/go" "$tmp/podman"

sed -E "s/@sha256:[0-9a-f]{64}/@sha256:$(printf '%064d' 0)/" "$runner" >"$tmp/old.sh"
bash "$tmp/old.sh" 3.4 >/dev/null
image="$(sed -n 's/^IMAGE="\(.*\)"$/\1/p' "$runner")"
for attempt in 1 2; do
    actual="$(bash "$runner" 3.4)"
    if [[ -z "$actual" || "$actual" != "$image" ]]; then
        echo "Knot lab ran tests with the wrong image on attempt $attempt" >&2
        exit 1
    fi
done
[[ "$(wc -l <"$tmp/starts")" -eq 2 ]] || { echo "Knot lab did not reuse the current image" >&2; exit 1; }
