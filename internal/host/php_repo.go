package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// Ubuntu LTS releases before 26.04 ship a single PHP version (24.04 =
// 8.3, 22.04 = 8.1) and never publish newer minor lines through the
// archive. A tenant on any other version would hit ENOENT at runtime
// spawn (no /usr/sbin/php-fpm8.5 binary to execve) without a
// supplemental archive.
//
// The Sury PPA at ppa.launchpad.net/ondrej/php/ubuntu is the
// industry-standard source for parallel-installable PHP minor lines
// across LTS Ubuntu releases. It's signed with a stable GPG key
// (14AA40EC0831756756D7F66C4F4EA0AAE5267A6C) and updates within
// hours of upstream PHP releases. Ubuntu 26.04 ships PHP 8.5 in its
// own archive and the PPA publishes no suite for it.
//
// Debian (Bookworm / Trixie) gets a parallel Sury archive at
// packages.sury.org/php/ - same maintainer, same key. RHEL family
// uses Remi's repos for parallel-installable php83/php84/php85 package
// names and EPEL for DNS/mail packages such as Knot/OpenDKIM.
const (
	phpAptManagedHeader = "# Managed by phpanel-agent. Do not hand-edit; rewritten on every bootstrap.\n"
	phpAptKeyURL        = "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x14aa40ec0831756756d7f66c4f4ea0aae5267a6c"
	phpAptUbuntuRepo    = "https://ppa.launchpadcontent.net/ondrej/php/ubuntu"
	phpAptDebianRepo    = "https://packages.sury.org/php"
	phpAptDebianGpg     = "https://packages.sury.org/php/apt.gpg"
	phpRemiRepoBase     = "https://rpms.remirepo.net/enterprise"
)

// Variables so tests can redirect them.
var (
	phpAptKeyring    = "/etc/apt/keyrings/ondrej-php.gpg"
	phpAptUbuntuList = "/etc/apt/sources.list.d/ondrej-php.list"
	phpAptDebianList = "/etc/apt/sources.list.d/sury-php.list"
)

var (
	// errAptSuiteMissing marks an apt-get update that found no Release file
	// for the configured suite: the archive does not publish that release.
	errAptSuiteMissing = errors.New("archive has no Release file for this suite")
	// errAptSuiteUnsigned marks an apt-get update that found the suite not
	// signed by the list's signed-by key.
	errAptSuiteUnsigned = errors.New("archive suite is not signed by the configured key")
)

// ensurePhpRepo writes the apt source list + dearmored GPG keyring
// for the operator's distro family so PHP minor versions the distro
// archive lacks become installable. Idempotent: keyring fetch is
// skipped when the file already exists, source list writes are
// last-writer-wins, apt-get update only runs against the newly-added
// source. Debian uses sury.org's archive (same maintainer); RHEL-family
// hosts install EPEL + Remi release packages so the built-in runtime
// package names resolve.
func ensurePhpRepo(ctx context.Context, plat platform.Platform) error {
	if plat == nil {
		return nil
	}
	suite := strings.ToLower(strings.TrimSpace(plat.String()))
	switch plat.ID() {
	case "debian":
		switch {
		case strings.HasPrefix(suite, "ubuntu-"):
			if ubuntuCodename(suite) == "" && suite != "ubuntu-26.04" {
				return fmt.Errorf("no PHP archive codename mapping for %s", suite)
			}
			return ensurePHPAptSource(ctx, phpAptUbuntuList, phpAptUbuntuRepo, ubuntuCodename(suite), writeOndrejKeyring)
		case strings.HasPrefix(suite, "debian-"):
			if debianCodename(suite) == "" {
				return fmt.Errorf("no PHP archive codename mapping for %s", suite)
			}
			return ensurePHPAptSource(ctx, phpAptDebianList, phpAptDebianRepo, debianCodename(suite), writeSuryDebianKeyring)
		default:
			return nil
		}
	case "rhel":
		return ensurePhpRepoRHEL(ctx, suite)
	default:
		return nil
	}
}

// ensurePHPAptSource points apt at repo's codename suite. An empty
// codename means the archive does not serve this release, so apt installs
// PHP from the distro archive and a list an earlier agent wrote is
// removed. A list for a suite the archive does not publish fails every
// later host-wide apt-get update, so it is never left behind.
func ensurePHPAptSource(ctx context.Context, listPath, repo, codename string, writeKeyring func(context.Context) error) error {
	if codename == "" {
		return removePHPAptList(listPath)
	}
	if err := writeKeyring(ctx); err != nil {
		return err
	}
	body := phpAptManagedHeader +
		"deb [signed-by=" + phpAptKeyring + "] " + repo + " " + codename + " main\n"
	if err := os.MkdirAll(filepath.Dir(listPath), 0755); err != nil { // #nosec G301 -- standard apt sources dir
		return fmt.Errorf("mkdir apt sources dir: %w", err)
	}
	if err := os.WriteFile(listPath, []byte(body), 0644); err != nil { // #nosec G306 -- apt source list, world-readable
		return fmt.Errorf("write %s: %w", listPath, err)
	}
	err := aptUpdateSingleList(ctx, "sources.list.d/"+filepath.Base(listPath))
	if errors.Is(err, errAptSuiteMissing) {
		return errors.Join(fmt.Errorf("%s does not serve %s; PHP installs from the distro archive: %w", repo, codename, err),
			removePHPAptList(listPath))
	}
	return err
}

func removePHPAptList(listPath string) error {
	info, err := os.Lstat(listPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect %s: %w", listPath, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refuse to remove non-regular PHP source %s", listPath)
	}
	body, err := os.ReadFile(listPath) // #nosec G304 -- listPath is one of the agent's fixed apt source list paths, checked regular above
	if err != nil {
		return fmt.Errorf("read %s: %w", listPath, err)
	}
	if !strings.HasPrefix(string(body), phpAptManagedHeader) {
		return fmt.Errorf("refuse to remove operator-owned PHP source %s", listPath)
	}
	if err := os.Remove(listPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", listPath, err)
	}
	return nil
}

func ensurePhpRepoRHEL(ctx context.Context, distroSuite string) error {
	major := rhelMajor(distroSuite)
	if major == "" {
		return fmt.Errorf("ensurePhpRepoRHEL: no major-version mapping for %q", distroSuite)
	}
	// #nosec G204 -- dnf + constant package names; remiReleaseURL returns a constant URL derived from agent-controlled major version
	cmd := exec.CommandContext(ctx, "dnf", "install", "-y",
		"--disablerepo=phpanel",
		"--disablerepo=nsjail",
		"epel-release",
		remiReleaseURL(major),
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("dnf install epel/remi release repos: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func writeOndrejKeyring(ctx context.Context) error {
	if _, err := os.Stat(phpAptKeyring); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", phpAptKeyring, err)
	}
	if err := os.MkdirAll(filepath.Dir(phpAptKeyring), 0755); err != nil { // #nosec G301 -- standard apt keyring dir
		return fmt.Errorf("mkdir keyring dir: %w", err)
	}
	// #nosec G204 -- url is a constant; the keyring path is an agent-owned package variable
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "curl -fsSL '"+phpAptKeyURL+"' | gpg --dearmor -o "+phpAptKeyring)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("fetch + dearmor ondrej key: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return os.Chmod(phpAptKeyring, 0644) // #nosec G302 -- public GPG key, world-readable
}

func writeSuryDebianKeyring(ctx context.Context) error {
	if _, err := os.Stat(phpAptKeyring); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", phpAptKeyring, err)
	}
	if err := os.MkdirAll(filepath.Dir(phpAptKeyring), 0755); err != nil { // #nosec G301 -- standard apt keyring dir
		return fmt.Errorf("mkdir keyring dir: %w", err)
	}
	// #nosec G204 -- url is a constant; the keyring path is an agent-owned package variable
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "curl -fsSL '"+phpAptDebianGpg+"' | gpg --dearmor -o "+phpAptKeyring)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("fetch + dearmor sury debian key: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return os.Chmod(phpAptKeyring, 0644) // #nosec G302 -- public GPG key, world-readable
}

// aptUpdateSingleList runs apt-get update against only the source list
// at sourcelist (relative to /etc/apt, or absolute), adding opts as -o
// settings. Targeting one list keeps the bootstrap fast on rerun and
// avoids surfacing unrelated apt errors (a stale third-party repo, a
// flaky archive mirror). LC_ALL=C keeps apt's messages untranslated so
// a missing or unsigned suite is recognised; the error then wraps
// errAptSuiteMissing or errAptSuiteUnsigned and callers decide which
// one rejects their list.
func aptUpdateSingleList(ctx context.Context, sourcelist string, opts ...string) error {
	args := []string{"update", "-qq",
		"-o", "Dir::Etc::sourcelist=" + sourcelist,
		"-o", "Dir::Etc::sourceparts=-",
		"-o", "APT::Get::List-Cleanup=0"}
	for _, opt := range opts {
		args = append(args, "-o", opt)
	}
	out, err := hostCommandOutputEnv(ctx, append(os.Environ(), "LC_ALL=C"), "apt-get", args...)
	if err != nil {
		detail := strings.TrimSpace(string(out))
		switch {
		case strings.Contains(detail, "does not have a Release file"):
			err = fmt.Errorf("%w: %w", errAptSuiteMissing, err)
		case strings.Contains(detail, "is not signed"):
			err = fmt.Errorf("%w: %w", errAptSuiteUnsigned, err)
		}
		return fmt.Errorf("apt-get update (%s): %w (%s)", sourcelist, err, detail)
	}
	return nil
}

// ubuntuCodename maps the platform's String() ("ubuntu-24.04") to
// the apt suite codename Sury's PPA publishes ("noble"). Returns ""
// for releases the PPA does not serve, Ubuntu 26.04 included (its
// own archive ships PHP 8.5), so no 404 source list is written.
func ubuntuCodename(distroSuite string) string {
	switch strings.ToLower(strings.TrimSpace(distroSuite)) {
	case "ubuntu-22.04":
		return "jammy"
	case "ubuntu-24.04":
		return "noble"
	}
	return ""
}

// debianCodename maps "debian-13" to "trixie", etc. Sury's debian
// archive uses Debian release codenames. Same fall-through contract
// as ubuntuCodename.
func debianCodename(distroSuite string) string {
	switch strings.ToLower(strings.TrimSpace(distroSuite)) {
	case "debian-12":
		return "bookworm"
	case "debian-13", "debian-13.0":
		return "trixie"
	}
	return ""
}

func rhelMajor(distroSuite string) string {
	s := strings.ToLower(strings.TrimSpace(distroSuite))
	for _, prefix := range []string{"almalinux-", "alma-", "rhel-", "rocky-"} {
		if rest, ok := strings.CutPrefix(s, prefix); ok {
			major := strings.SplitN(rest, ".", 2)[0]
			if major == "10" {
				return major
			}
			return ""
		}
	}
	return ""
}

func remiReleaseURL(major string) string {
	return phpRemiRepoBase + "/remi-release-" + major + ".rpm"
}
