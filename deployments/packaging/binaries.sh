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

# phpanel_dev_version gives an untagged build its package version from its
# commit time (CI_COMMIT_TIMESTAMP, in UTC: GitLab writes +00:00) and short
# SHA. The time comes first, so dpkg and rpm order development builds by
# commit; a hash alone orders them at random.
phpanel_dev_version() {
	case "$1" in
	[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z) ;;
	[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]+00:00) ;;
	*)
		printf 'invalid commit timestamp: %s\n' "$1" >&2
		return 1
		;;
	esac
	case "$2" in
	"" | *[!0-9a-f]*)
		printf 'invalid commit SHA: %s\n' "$2" >&2
		return 1
		;;
	esac
	printf '0.0.0+git%s.%s\n' "$(printf '%s' "$1" | cut -c1-19 | tr -d ':T-')" "$2"
}
