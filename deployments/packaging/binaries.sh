#!/usr/bin/env sh
# Single source of truth for the binaries every phpanel-agent package ships.
#
# Sourced by the Makefile recipes and by .gitlab-ci.yml so a new binary is added
# in exactly one place and the .deb / .rpm can never ship an incomplete runtime.
# install-agent-runtime.sh installs all of these into /usr/bin; the agent is
# non-functional without phpanel-agent-tool (privilege-drop helper) and
# phpanel-cgexec (cgroup exec helper), so every one of them must be packaged.
#
# phpanel_agent_binaries emits one "<binary-name> <go-package-path>" per line.
phpanel_agent_binaries() {
	cat <<'EOF'
phpanel-agent ./cmd/agent
phpanel-agent-tool ./cmd/agent-tools/phpanel-agent-tool
phpanel-cgexec ./cmd/cgexec
EOF
}

# phpanel_package_version converts a v-prefixed release tag to the version both
# the .deb and the .rpm carry. RPM reserves hyphens as NEVRA separators and dpkg
# reads the last hyphen as a Debian revision, which sorts 1.0.0-rc.1 above
# 1.0.0; the tilde sorts a prerelease below its release in both.
phpanel_package_version() {
	version=${1#v}
	case "$version" in
	"" | -* | *- | *[!0-9A-Za-z._+-]*)
		printf 'invalid package version tag: %s\n' "$1" >&2
		return 1
		;;
	esac

	case "$version" in
	*-*)
		base=${version%%-*}
		prerelease=${version#*-}
		prerelease=$(printf '%s' "$prerelease" | tr '-' '.')
		printf '%s~%s\n' "$base" "$prerelease"
		;;
	*)
		printf '%s\n' "$version"
		;;
	esac
}

# phpanel_build_version is the version stamped into the binaries. A clean
# checkout of a release tag reports its package version, because the update
# reconciler counts a node as converged only when the running version equals
# the pinned package version. Any other build keeps git describe.
phpanel_build_version() {
	# Several release tags can point at one commit. The pipeline's tag, not
	# git describe's preference for annotated tags, selects its package.
	if [ -n "${CI_COMMIT_TAG:-}" ]; then
		phpanel_package_version "$CI_COMMIT_TAG"
		return
	fi
	if tag=$(git describe --tags --exact-match --match 'v[0-9]*' 2>/dev/null) &&
		git diff --quiet HEAD -- 2>/dev/null; then
		phpanel_package_version "$tag"
		return
	fi
	git describe --tags --always --dirty 2>/dev/null || echo dev
}

# phpanel_utc_stamp prints an ISO 8601 time (CI_COMMIT_TIMESTAMP) as
# YYYYMMDDhhmmss in UTC. GitLab writes a merge commit's time in the merging
# user's time zone, so the offset is applied here, in POSIX shell arithmetic,
# because the package images carry neither git nor a date that reads offsets.
phpanel_utc_stamp() {
	case "$1" in
	[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z) off=+00:00 ;;
	[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9][+-][0-9][0-9]:[0-9][0-9])
		off=$(printf '%s' "$1" | cut -c20-25) ;;
	*) return 1 ;;
	esac
	# A leading 1 keeps fields such as 08 from reading as octal.
	y=$(printf '%s' "$1" | cut -c1-4)
	mo=$((1$(printf '%s' "$1" | cut -c6-7) - 100))
	d=$((1$(printf '%s' "$1" | cut -c9-10) - 100))
	h=$((1$(printf '%s' "$1" | cut -c12-13) - 100))
	mi=$((1$(printf '%s' "$1" | cut -c15-16) - 100))
	sec=$((1$(printf '%s' "$1" | cut -c18-19) - 100))
	oh=$((1$(printf '%s' "$off" | cut -c2-3) - 100))
	om=$((1$(printf '%s' "$off" | cut -c5-6) - 100))
	[ "$mo" -ge 1 ] && [ "$mo" -le 12 ] && [ "$d" -ge 1 ] && [ "$d" -le 31 ] &&
		[ "$h" -le 23 ] && [ "$mi" -le 59 ] && [ "$sec" -le 60 ] &&
		[ "$oh" -le 23 ] && [ "$om" -le 59 ] || return 1
	shift_s=$((oh * 3600 + om * 60))
	case "$off" in -*) shift_s=$((-shift_s)) ;; esac
	# Days since 1970-01-01 from the civil date and back (H. Hinnant's
	# algorithms, for years from 1 on).
	yy=$((y - (mo <= 2)))
	era=$((yy / 400))
	yoe=$((yy - era * 400))
	if [ "$mo" -gt 2 ]; then mp=$((mo - 3)); else mp=$((mo + 9)); fi
	doy=$(((153 * mp + 2) / 5 + d - 1))
	doe=$((yoe * 365 + yoe / 4 - yoe / 100 + doy))
	t=$(((era * 146097 + doe - 719468) * 86400 + h * 3600 + mi * 60 + sec - shift_s))
	z=$((t / 86400 + 719468))
	r=$((t % 86400))
	era=$((z / 146097))
	doe=$((z - era * 146097))
	yoe=$(((doe - doe / 1460 + doe / 36524 - doe / 146096) / 365))
	doy=$((doe - (365 * yoe + yoe / 4 - yoe / 100)))
	mp=$(((5 * doy + 2) / 153))
	d=$((doy - (153 * mp + 2) / 5 + 1))
	if [ "$mp" -lt 10 ]; then mo=$((mp + 3)); else mo=$((mp - 9)); fi
	y=$((yoe + era * 400 + (mo <= 2)))
	printf '%04d%02d%02d%02d%02d%02d\n' "$y" "$mo" "$d" $((r / 3600)) $((r % 3600 / 60)) $((r % 60))
}

# phpanel_dev_version gives an untagged build its package version from its
# commit time (CI_COMMIT_TIMESTAMP, converted to UTC) and short SHA. The time
# comes first, so dpkg and rpm order development builds by commit; a hash
# alone orders them at random.
phpanel_dev_version() {
	if ! stamp=$(phpanel_utc_stamp "$1"); then
		printf 'invalid commit timestamp: %s\n' "$1" >&2
		return 1
	fi
	case "$2" in
	"" | *[!0-9a-f]*)
		printf 'invalid commit SHA: %s\n' "$2" >&2
		return 1
		;;
	esac
	printf '0.0.0+git%s.%s\n' "$stamp" "$2"
}
