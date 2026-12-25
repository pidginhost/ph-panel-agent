#!/usr/bin/env bash
# Run the knotlive tests against a pinned Knot release in a Linux container.
#
#   scripts/knot-lab/run.sh <3.4|3.5>
#
# 3.4 is the Debian 13 package; 3.5 comes from the CZ.NIC Labs repository.
# Uses Apple `container`, then podman when it is missing or cannot provision.
# Override with KNOT_LAB_RUNTIME=container|podman. Reuse a container for the
# same Knot version and Go image. Delete it at exit unless KNOT_LAB_KEEP=1.
set -euo pipefail

usage() { echo "usage: $0 <3.4|3.5>" >&2; exit 2; }
[ $# -eq 1 ] || usage

# golang:1.27.5 (Debian 13 trixie) multi-arch index.
IMAGE="docker.io/library/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb"
CZNIC_KEY_FPR="9C71D59CD4CE8BD2966A7A3EAB6A303124019B64"

case "$1" in
3.4)
	KNOT_VERSION="3.4.6-2"
	REPO="debian"
	PACKAGES="knot=$KNOT_VERSION knot-dnsutils=$KNOT_VERSION libknot15=$KNOT_VERSION libdnssec9t64=$KNOT_VERSION libzscanner4t64=$KNOT_VERSION"
	;;
3.5)
	KNOT_VERSION="3.5.10-cznic.1~trixie"
	REPO="cznic"
	PACKAGES="knot=$KNOT_VERSION knot-dnsutils=$KNOT_VERSION libknot16=$KNOT_VERSION libdnssec10=$KNOT_VERSION libzscanner5=$KNOT_VERSION"
	;;
*) usage ;;
esac

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# A kept container from an earlier image must not bypass the current pin.
digest="${IMAGE##*@sha256:}"
NAME="phpanel-knot-lab-${1/./}-${digest:0:32}"
MODCACHE="$(go env GOMODCACHE)"
GOCACHE_DIR="${KNOT_LAB_GOCACHE:-$HOME/.cache/phpanel-agent-linux-gocache}"
mkdir -p "$GOCACHE_DIR"

# shellcheck disable=SC2016 # expanded inside the container
PROVISION='
set -euo pipefail
if [ "$(dpkg-query -W -f="\${Version}" knot 2>/dev/null || true)" = "$KNOT_VERSION" ] && command -v ip >/dev/null; then
	exit 0
fi
export DEBIAN_FRONTEND=noninteractive
if [ "$REPO" = cznic ]; then
	keyring=/usr/share/keyrings/cznic-labs-pkg.gpg
	curl -fsSL -o "$keyring" https://pkg.labs.nic.cz/gpg
	fpr="$(gpg --show-keys --with-colons "$keyring" | awk -F: "\$1 == \"fpr\" { print \$10; exit }")"
	if [ "$fpr" != "$CZNIC_KEY_FPR" ]; then
		echo "unexpected CZ.NIC Labs signing key: $fpr" >&2
		exit 1
	fi
	echo "deb [signed-by=$keyring] https://pkg.labs.nic.cz/knot-dns trixie main" \
		>/etc/apt/sources.list.d/cznic-labs-knot-dns.list
fi
apt-get update -qq
apt-get install -y -qq --no-install-recommends $PACKAGES iproute2 >/dev/null
'

# shellcheck disable=SC2016 # expanded inside the container
RUN='
set -euo pipefail
dpkg-query -W -f="\${Package} \${Version}\n" knot knot-dnsutils
knotd -VV
cd /src
go test -race -count=1 -tags knotlive -run Live -v ./internal/provisioner/dns/knot/
'

if [ -n "${KNOT_LAB_RUNTIME:-}" ]; then
	runtimes="$KNOT_LAB_RUNTIME"
else
	runtimes=""
	for r in container podman; do
		command -v "$r" >/dev/null && runtimes="$runtimes $r"
	done
fi
[ -n "$runtimes" ] || { echo "neither Apple container nor podman is installed" >&2; exit 1; }

RT=""
remove() {
	"$1" stop "$NAME" >/dev/null 2>&1 || true
	if [ "$1" = podman ]; then podman rm -f "$NAME" >/dev/null 2>&1 || true; else container delete "$NAME" >/dev/null 2>&1 || true; fi
}
cleanup() {
	if [ -n "$RT" ] && [ "${KNOT_LAB_KEEP:-0}" != 1 ]; then remove "$RT"; fi
}
trap cleanup EXIT

envs=(-e "KNOT_VERSION=$KNOT_VERSION" -e "REPO=$REPO" -e "PACKAGES=$PACKAGES" -e "CZNIC_KEY_FPR=$CZNIC_KEY_FPR")
for rt in $runtimes; do
	RT="$rt"
	if ! "$rt" exec "$NAME" true >/dev/null 2>&1; then
		remove "$rt"
		started=0
		# NET_ADMIN lets the applier test put documentation addresses on lo.
		"$rt" run -d --name "$NAME" --cap-add CAP_NET_ADMIN \
			-v "$ROOT_DIR:/src" -v "$MODCACHE:/go/pkg/mod" -v "$GOCACHE_DIR:/root/.cache/go-build" \
			-w /src "$IMAGE" sleep infinity >/dev/null && started=1
	else
		started=1
	fi
	if [ "$started" = 1 ] && "$rt" exec "${envs[@]}" "$NAME" bash -c "$PROVISION"; then
		break
	fi
	echo "knot-lab: provisioning with $rt failed" >&2
	remove "$rt"
	RT=""
done
[ -n "$RT" ] || { echo "knot-lab: no container runtime could provision Knot $1" >&2; exit 1; }

"$RT" exec "$NAME" bash -c "$RUN"
