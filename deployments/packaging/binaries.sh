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

# Gregorian month length for a decimal year and month.
phpanel_month_days() {
	case "$2" in
	2)
		if [ "$(($1 % 400 == 0 || ($1 % 4 == 0 && $1 % 100 != 0)))" -eq 1 ]; then
			echo 29
		else
			echo 28
		fi
		;;
	4 | 6 | 9 | 11) echo 30 ;;
	1 | 3 | 5 | 7 | 8 | 10 | 12) echo 31 ;;
	*) return 1 ;;
	esac
}

# phpanel_utc_stamp prints CI_COMMIT_TIMESTAMP as YYYYMMDDhhmmss in UTC.
# Package images do not all have git or a date that reads offsets.
phpanel_utc_stamp() {
	timestamp=$1
	case "$timestamp" in *Z) timestamp=${timestamp%Z}+00:00 ;; esac
	case "$timestamp" in
	[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9][+-][0-9][0-9]:[0-9][0-9]) ;;
	*) return 1 ;;
	esac
	IFS='-T:+' read -r y mo d h mi sec oh om <<EOF || return 1
$timestamp
EOF
	# A leading 1 keeps fields such as 08 from reading as octal.
	y=$((1$y - 10000))
	mo=$((1$mo - 100))
	d=$((1$d - 100))
	h=$((1$h - 100))
	mi=$((1$mi - 100))
	sec=$((1$sec - 100))
	oh=$((1$oh - 100))
	om=$((1$om - 100))
	last=$(phpanel_month_days "$y" "$mo") || return 1
	[ "$y" -ge 1 ] && [ "$d" -ge 1 ] && [ "$d" -le "$last" ] &&
		[ "$h" -le 23 ] && [ "$mi" -le 59 ] && [ "$sec" -le 59 ] &&
		[ "$oh" -le 23 ] && [ "$om" -le 59 ] || return 1

	# The offset is less than one day, so only an adjacent date is possible.
	offset=$((oh * 60 + om))
	case "$timestamp" in *T*-*) offset=$((-offset)) ;; esac
	minutes=$((h * 60 + mi - offset))
	if [ "$minutes" -lt 0 ]; then
		minutes=$((minutes + 1440))
		d=$((d - 1))
		if [ "$d" -eq 0 ]; then
			mo=$((mo - 1))
			if [ "$mo" -eq 0 ]; then
				mo=12
				y=$((y - 1))
			fi
			d=$(phpanel_month_days "$y" "$mo") || return 1
		fi
	elif [ "$minutes" -ge 1440 ]; then
		minutes=$((minutes - 1440))
		d=$((d + 1))
		if [ "$d" -gt "$last" ]; then
			d=1
			mo=$((mo + 1))
			if [ "$mo" -eq 13 ]; then
				mo=1
				y=$((y + 1))
			fi
		fi
	fi
	[ "$y" -ge 1 ] && [ "$y" -le 9999 ] || return 1
	printf '%04d%02d%02d%02d%02d%02d\n' "$y" "$mo" "$d" "$((minutes / 60))" "$((minutes % 60))" "$sec"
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
