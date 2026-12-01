package host

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// phpanelSigningKey is the GPG public key the package pipeline
// signs releases with. The agent ships it as part of the binary
// so first boot doesn't require an out-of-band copy from the
// operator. Update the file in place when rotating the signing
// key; the host bootstrap re-writes the on-disk keyring every
// run so a binary upgrade naturally rolls a new key. While the
// file is a placeholder no node gets a package source. A
// variable so tests can replace it.
//
//go:embed package-keyring/phpanel.gpg
var phpanelSigningKey []byte

// updateChannel is the channel the agent's own apt/yum source
// targets at install time. Operators flip this to "beta" by
// editing /etc/apt/sources.list.d/phpanel.list (or the yum repo
// entry) directly; the panel-pushed AgentUpdateChannel field is
// recorded for cross-checking but does not rewrite the source
// list — that would change apt's view of "available" mid-flight
// and surprise the operator. Default is stable.
const (
	updateChannelStable = "stable"
	// The agent's tree on the shared mirror host, beside csm/ and nsjail/.
	mirrorBaseURL = "https://mirrors.pidginhost.com/phpanel"
)

// Variables so tests can redirect them.
var (
	keyringPath   = "/etc/phpanel/keyring.gpg"
	aptSourceFile = "/etc/apt/sources.list.d/phpanel.list"
	yumRepoFile   = "/etc/yum.repos.d/phpanel.repo"
)

var (
	// errNoPhpanelSigningKey marks an agent built without the
	// release signing key: there is no package source to configure.
	errNoPhpanelSigningKey = errors.New("agent ships no package signing key")
	// errPackageSourceRejected marks a probe showing apt or dnf
	// refuses the phpanel source, so every host-wide run would fail.
	errPackageSourceRejected = errors.New("package manager rejects the phpanel source")
)

// ensurePhpanelPackageSources writes the apt source list (Debian /
// Ubuntu) or yum repo file (AlmaLinux) so the agent's update
// reconciler can `apt-get install` or `dnf install` versions
// pinned by the panel. Also drops the GPG public keyring at
// /etc/phpanel/keyring.gpg.
//
// Publish only after a bounded probe succeeds. A missing signing key or
// confirmed rejection removes stale agent files; uncertain failures preserve
// existing configuration. Skipped silently when plat is nil (macOS dev).
func ensurePhpanelPackageSources(ctx context.Context, plat platform.Platform) (retErr error) {
	if plat == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	var sourcePath string
	var render func(string) []byte
	var probe func(context.Context, string) error
	switch plat.ID() {
	case "debian":
		sourcePath = aptSourceFile
		render = func(key string) []byte { return aptSourceContent(plat.String(), key) }
		probe = probeAptSource
	case "rhel":
		sourcePath = yumRepoFile
		render, probe = yumRepoContent, probeYumRepo
	default:
		return fmt.Errorf("unsupported platform for phpanel package source: %s", plat.ID())
	}
	if !isOpenPGPPublicKey(phpanelSigningKey) {
		return errors.Join(errNoPhpanelSigningKey, removePhpanelPackageSources())
	}

	// Probe a candidate without exposing an unverified source to concurrent
	// package runs or overwriting a working source/key on a transient failure.
	stage, err := os.MkdirTemp("", "phpanel-package-source-")
	if err != nil {
		return fmt.Errorf("stage package source: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(stage); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("remove package source staging: %w", err))
		}
	}()
	// Only public repository configuration lives here; _apt must read the key.
	if err := os.Chmod(stage, 0755); err != nil { // #nosec G302 -- public repository configuration must be readable by _apt
		return fmt.Errorf("allow package source probe access: %w", err)
	}
	key, err := stageSigningKey(ctx, stage)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("prepare package signing key: %w", ctxErr)
		}
		return err
	}
	candidate := filepath.Join(stage, filepath.Base(sourcePath))
	if err := writePackageSource(candidate, render(filepath.Join(stage, "keyring.gpg"))); err != nil {
		return err
	}
	err = probe(ctx, candidate)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("probe package source: %w", ctxErr)
	}
	if errors.Is(err, errPackageSourceRejected) {
		return errors.Join(fmt.Errorf("no phpanel package source: %w", err), removePhpanelPackageSources())
	}
	if err != nil {
		return err
	}
	if err := writePackageSource(keyringPath, key); err != nil {
		return fmt.Errorf("publish package signing key: %w", err)
	}
	return writePackageSource(sourcePath, render(keyringPath))
}

// stageSigningKey normalizes armored keys before handing a .gpg file to apt.
// Use the host's GnuPG rather than implementing an OpenPGP decoder in the agent.
func stageSigningKey(ctx context.Context, stage string) ([]byte, error) {
	key := phpanelSigningKey
	path := filepath.Join(stage, "keyring.gpg")
	if bytes.HasPrefix(bytes.TrimSpace(key), []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----")) {
		input := filepath.Join(stage, "keyring.asc")
		if err := writePackageSource(input, key); err != nil {
			return nil, err
		}
		if _, err := hostCommandOutput(ctx, "gpg", "--batch", "--yes", "--no-options", "--dearmor", "--output", path, input); err != nil {
			return nil, fmt.Errorf("dearmor package signing key: %w", err)
		}
		var err error
		key, err = os.ReadFile(path) // #nosec G304 -- agent-owned staging path
		if err != nil {
			return nil, fmt.Errorf("read dearmored signing key: %w", err)
		}
		if !isBinaryOpenPGPPublicKey(key) {
			return nil, errors.New("dearmored signing key is not a public key")
		}
	}
	if err := writePackageSource(path, key); err != nil {
		return nil, err
	}
	return key, nil
}

// isOpenPGPPublicKey reports whether key is an OpenPGP public key,
// ASCII-armored or binary (a tag 6 packet in old or new format). It
// tells a shipped key from the placeholder; apt and dnf verify the
// key itself.
func isOpenPGPPublicKey(key []byte) bool {
	if bytes.HasPrefix(bytes.TrimSpace(key), []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----")) {
		return true
	}
	return isBinaryOpenPGPPublicKey(key)
}

func isBinaryOpenPGPPublicKey(key []byte) bool {
	return len(key) > 0 && (key[0]&0xfc == 0x98 || key[0] == 0xc6)
}

// writePackageSource atomically replaces public, agent-owned configuration.
func writePackageSource(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil { // #nosec G301 -- public package manager configuration
		return fmt.Errorf("mkdir package source directory: %w", err)
	}
	if err := atomicWrite(path, data, 0644); err != nil {
		return fmt.Errorf("write package source %s: %w", path, err)
	}
	return nil
}

func aptSourceContent(distroSuite, key string) []byte {
	return []byte(fmt.Sprintf(
		"# Managed by phpanel-agent. Do not edit; rewritten on every bootstrap.\n"+
			"deb [signed-by=%s] %s/apt/%s %s main\n",
		key, mirrorBaseURL, normalizeDebianSuite(distroSuite), updateChannelStable,
	))
}

func yumRepoContent(key string) []byte {
	return []byte(fmt.Sprintf(
		"# Managed by phpanel-agent. Do not edit; rewritten on every bootstrap.\n"+
			"[phpanel]\n"+
			"name=PHPanel %s\n"+
			"baseurl=%s/rpm/almalinux-10/%s\n"+
			"enabled=1\n"+
			"gpgcheck=1\n"+
			"gpgkey=file://%s\n",
		updateChannelStable, mirrorBaseURL, updateChannelStable, key,
	))
}

// probeAptSource runs apt-get update against the phpanel list alone.
// apt exits non-zero for a suite with no Release file or one not
// signed by the shipped key, and every host-wide apt-get update then
// fails the same way. Error-Mode=any makes a failed fetch an error too,
// so a candidate apt could not read is never published; a lock or
// network failure says nothing about the suite and is returned
// unmarked.
func probeAptSource(ctx context.Context, list string) error {
	err := aptUpdateSingleList(ctx, list, "APT::Update::Error-Mode=any")
	if errors.Is(err, errAptSuiteMissing) || errors.Is(err, errAptSuiteUnsigned) {
		return fmt.Errorf("%w: %w", errPackageSourceRejected, err)
	}
	return err
}

// probeYumRepo forces a metadata refresh and prevents skip_if_unavailable from
// turning a failed fetch into success. Only a confirmed missing metadata URL
// rejects the source; locks, network failures and unknown errors preserve it.
func probeYumRepo(ctx context.Context, repo string) error {
	// LC_ALL=C keeps dnf's messages untranslated so a missing URL is recognised.
	out, err := hostCommandOutputEnv(ctx, append(os.Environ(), "LC_ALL=C"), "dnf", "-q", "makecache", "--refresh", "--repo=phpanel",
		"--setopt=reposdir="+filepath.Dir(repo), "--setopt=phpanel.skip_if_unavailable=False", "--setopt=exit_on_lock=True")
	if err == nil {
		return nil
	}
	detail := strings.TrimSpace(string(out))
	metadataURL := mirrorBaseURL + "/rpm/almalinux-10/" + updateChannelStable + "/repodata/repomd.xml"
	if strings.Contains(detail, "Status code: 404 for "+metadataURL) || strings.Contains(detail, "Status code: 410 for "+metadataURL) {
		err = fmt.Errorf("%w: %w", errPackageSourceRejected, err)
	}
	return fmt.Errorf("dnf makecache (phpanel): %w (%s)", err, detail)
}

// removePhpanelPackageSources deletes the agent's apt list, dnf repo
// and keyring. Missing files are not an error.
func removePhpanelPackageSources() error {
	var errs []error
	for _, path := range []string{aptSourceFile, yumRepoFile} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove %s: %w", path, err))
		}
	}
	if len(errs) != 0 {
		// A surviving source may still reference this key. Never break it by
		// deleting the key when source removal failed.
		return errors.Join(errs...)
	}
	if err := os.Remove(keyringPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", keyringPath, err)
	}
	return nil
}

// PhpanelPackageSourceConfigured requires a key and an enabled signed source
// in the agent-managed format (including an operator's beta channel switch).
// Merely finding a directory, disabled source, or leftover file is not enough.
func PhpanelPackageSourceConfigured(plat platform.Platform) bool {
	if plat == nil {
		return false
	}
	var path string
	switch plat.ID() {
	case "debian":
		path = aptSourceFile
	case "rhel":
		path = yumRepoFile
	default:
		return false
	}
	key, err := readPackageSourceFile(keyringPath)
	if err != nil || !isBinaryOpenPGPPublicKey(key) {
		return false
	}
	body, err := readPackageSourceFile(path)
	if err != nil {
		return false
	}
	if plat.ID() == "debian" {
		for _, line := range strings.Split(string(body), "\n") {
			line, _, _ = strings.Cut(line, "#")
			fields := strings.Fields(line)
			if len(fields) == 5 && fields[0] == "deb" && fields[1] == "[signed-by="+keyringPath+"]" &&
				fields[2] == mirrorBaseURL+"/apt/"+normalizeDebianSuite(plat.String()) &&
				(fields[3] == "stable" || fields[3] == "beta") && fields[4] == "main" {
				return true
			}
		}
		return false
	}
	values := make(map[string]string)
	section := ""
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section = line
			continue
		}
		if section == "[phpanel]" {
			if key, value, ok := strings.Cut(line, "="); ok {
				values[strings.TrimSpace(key)] = strings.TrimSpace(value)
			}
		}
	}
	base := mirrorBaseURL + "/rpm/almalinux-10/"
	return values["enabled"] == "1" && values["gpgcheck"] == "1" && values["gpgkey"] == "file://"+keyringPath &&
		(values["baseurl"] == base+"stable" || values["baseurl"] == base+"beta")
}

// readPackageSourceFile refuses directories, empty files and special files.
func readPackageSourceFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, fmt.Errorf("invalid package source file %s", path)
	}
	return os.ReadFile(path) // #nosec G304 -- fixed agent-managed configuration path
}

// normalizeDebianSuite maps the platform's String() output
// ("debian-13", "ubuntu-24.04", "ubuntu-26.04") into the
// path segment the mirror uses. The mirror's directory layout
// uses lowercase distro names matching what apt's lsb_release
// would emit; this function locks the contract on the agent side
// so an operator-typo in the distro detection doesn't 404 the
// repo silently.
func normalizeDebianSuite(distroSuite string) string {
	s := strings.ToLower(strings.TrimSpace(distroSuite))
	// Map known suites to mirror paths. Unknown values fall through
	// as-is: bespoke distros would need a mirror entry anyway.
	switch s {
	case "debian-13", "debian-13.0":
		return "debian-13"
	case "ubuntu-24.04":
		return "ubuntu-24.04"
	case "ubuntu-26.04":
		return "ubuntu-26.04"
	}
	return s
}
