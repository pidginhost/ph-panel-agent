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

// nsjail is shipped from the PHPanel-managed mirror as signed deb /
// rpm packages. The agent installs it from there instead of building
// from upstream source — pre-baked binaries cut first-boot install
// time from minutes to seconds and remove the build-toolchain pkg
// surface (libprotobuf-dev, bison, flex, build-essential, ...) from
// fleet hosts.
const (
	nsjailRepoBase    = "https://mirrors.pidginhost.com/nsjail"
	nsjailKeyURL      = nsjailRepoBase + "/nsjail-signing.gpg"
	nsjailAptRepoURL  = nsjailRepoBase + "/deb"
	nsjailRPMRepoBase = nsjailRepoBase + "/rpm"

	nsjailAptKeyring = "/etc/apt/keyrings/nsjail.gpg"
	nsjailAptSource  = "/etc/apt/sources.list.d/nsjail.list"
	nsjailYumRepo    = "/etc/yum.repos.d/nsjail.repo"
)

// installNsjailRepo writes the apt keyring + source list (Debian /
// Ubuntu) or yum repo file (RHEL family) that points at the PHPanel
// nsjail mirror. Idempotent: keyring re-fetch is skipped when the
// dearmored file already exists, source/repo writes are
// last-writer-wins.
func installNsjailRepo(ctx context.Context, plat platform.Platform) error {
	if plat == nil {
		return errors.New("nsjail: platform not detected")
	}
	switch plat.ID() {
	case "debian":
		return installNsjailAptRepo(ctx, plat.String())
	case "rhel":
		return installNsjailYumRepo(plat.String())
	default:
		return fmt.Errorf("nsjail: unsupported platform %q", plat.ID())
	}
}

func installNsjailAptRepo(ctx context.Context, distroSuite string) error {
	suite := nsjailDebianSuite(distroSuite)
	if suite == "" {
		return fmt.Errorf("nsjail: no apt suite mapping for %q", distroSuite)
	}
	if err := os.MkdirAll(filepath.Dir(nsjailAptKeyring), 0755); err != nil { // #nosec G301 -- standard apt keyring dir
		return fmt.Errorf("mkdir keyring dir: %w", err)
	}
	if _, err := os.Stat(nsjailAptKeyring); errors.Is(err, os.ErrNotExist) {
		// #nosec G204 -- url + path are constants
		cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "curl -fsSL "+nsjailKeyURL+" | gpg --dearmor -o "+nsjailAptKeyring)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("fetch + dearmor key: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		if err := os.Chmod(nsjailAptKeyring, 0644); err != nil { // #nosec G302 -- apt keyring readable by _apt
			return fmt.Errorf("chmod keyring: %w", err)
		}
	}

	body := "deb [signed-by=" + nsjailAptKeyring + "] " + nsjailAptRepoURL + " " + suite + " main\n"
	if err := atomicWrite(nsjailAptSource, []byte(body), 0644); err != nil {
		return fmt.Errorf("write sources entry: %w", err)
	}

	if out, err := exec.CommandContext(ctx, "apt-get", "update", "-qq",
		"-o", "Dir::Etc::sourcelist=sources.list.d/nsjail.list",
		"-o", "Dir::Etc::sourceparts=-",
		"-o", "APT::Get::List-Cleanup=0").CombinedOutput(); err != nil {
		return fmt.Errorf("apt-get update (nsjail only): %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func installNsjailYumRepo(distroSuite string) error {
	major := nsjailRHELMajor(distroSuite)
	if major == "" {
		return fmt.Errorf("nsjail: no rpm release mapping for %q", distroSuite)
	}
	body := fmt.Sprintf(
		"# Managed by phpanel-agent. Do not edit; rewritten on every bootstrap.\n"+
			"[nsjail]\n"+
			"name=PHPanel nsjail\n"+
			"baseurl=%s/el%s/$basearch\n"+
			"enabled=1\n"+
			"gpgcheck=1\n"+
			"gpgkey=%s\n",
		nsjailRPMRepoBase, major, nsjailKeyURL,
	)
	if err := os.MkdirAll(filepath.Dir(nsjailYumRepo), 0755); err != nil { // #nosec G301 -- /etc/yum.repos.d is the OS-standard dnf repo dir
		return fmt.Errorf("mkdir yum.repos.d: %w", err)
	}
	return atomicWrite(nsjailYumRepo, []byte(body), 0644)
}

func installNsjailPackage(ctx context.Context, plat platform.Platform) error {
	if plat == nil {
		return errors.New("nsjail: platform not detected")
	}
	switch plat.ID() {
	case "debian":
		cmd := exec.CommandContext(ctx, "apt-get", "install", "-y", "-qq",
			"-o", "Dpkg::Options::=--force-confold",
			"nsjail")
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("apt-get install nsjail: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	case "rhel":
		cmd := exec.CommandContext(ctx, "dnf", "install", "-y", "-q", "nsjail")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("dnf install nsjail: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	default:
		return fmt.Errorf("nsjail: unsupported platform %q", plat.ID())
	}
}

// nsjailDebianSuite maps the platform's String() ("ubuntu-24.04",
// "debian-13", "ubuntu-26.04") to the apt suite codename the mirror
// publishes (noble, trixie, resolute). Returns "" for unsupported
// distros so callers fail loudly rather than write a 404 source list.
func nsjailDebianSuite(distroSuite string) string {
	switch strings.ToLower(strings.TrimSpace(distroSuite)) {
	case "ubuntu-24.04":
		return "noble"
	case "ubuntu-26.04":
		return "resolute"
	case "debian-13", "debian-13.0":
		return "trixie"
	}
	return ""
}

// nsjailRHELMajor extracts the EL major version from the platform
// suite. The mirror only publishes el10 today; older majors return
// "" so the caller surfaces an actionable error.
func nsjailRHELMajor(distroSuite string) string {
	s := strings.ToLower(strings.TrimSpace(distroSuite))
	switch {
	case strings.HasPrefix(s, "alma-10"), strings.HasPrefix(s, "almalinux-10"),
		strings.HasPrefix(s, "rhel-10"), strings.HasPrefix(s, "rocky-10"):
		return "10"
	}
	return ""
}
