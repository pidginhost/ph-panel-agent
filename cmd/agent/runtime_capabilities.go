package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	phpruntime "github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
)

// runtimeCapability is the heartbeat token for one installed runtime
// version. It is a wire contract with the panel, which builds the same token
// from a runtime choice and offers tenants only the versions a node reports;
// do not change the encoding without changing the panel.
func runtimeCapability(name, version string) string {
	return "runtime-" + strings.ToLower(strings.TrimSpace(name)) + "-" +
		strings.ReplaceAll(strings.TrimSpace(version), ".", "_")
}

// installedRuntimeCapabilities follows the provisioner's version selection,
// no-process handling and platform restrictions, then checks the selected
// binary. It does not execute runtimes or check their dependencies.
func installedRuntimeCapabilities(defs map[string]*phpruntime.Definition, platformName, platformID string, executable func(string) bool) []string {
	availableTokens := make(map[string]bool)
	for _, def := range defs {
		if def == nil || strings.TrimSpace(def.Name) == "" {
			continue
		}
		seen := make(map[string]bool, len(def.Versions))
		for i := range def.Versions {
			version := &def.Versions[i]
			// GetVersion selects the first definition for an ID, even if
			// a later duplicate points at an installed binary.
			if seen[version.ID] {
				continue
			}
			seen[version.ID] = true
			token := runtimeCapability(def.Name, version.ID)
			if strings.TrimSpace(version.ID) == "" || !validRuntimeCapabilityToken(token) {
				continue
			}
			binary := version.BinaryForPlatform(def.Name, platformID)
			// Provision and RenderLaunchSpec skip both the binary and
			// package installation for no-process runtimes. Otherwise use
			// the exact binary path that the launcher receives.
			available := def.Name == "static" || version.SocketType == "none" || binary == ""
			if !available {
				_, supported := version.PackagesForPlatform(platformName, platformID)
				available = (len(version.Packages) == 0 || supported) && executable(binary)
			}
			// Distinct choices can share a wire token (for example 1.0
			// and 1_0). Advertising it enables all of them in the panel.
			if previous, seen := availableTokens[token]; seen {
				available = available && previous
			}
			availableTokens[token] = available
		}
	}
	var caps []string
	for token, available := range availableTokens {
		if available {
			caps = append(caps, token)
		}
	}
	slices.Sort(caps)
	return caps
}

// phpDefaultExtensions are the extensions the built-in PHP catalog installs
// for every version beyond the distro base set. The heartbeat reports which
// of them each installed version loads.
var phpDefaultExtensions = []string{"gmp", "igbinary", "imagick", "redis", "soap", "sqlite3"}

// phpConfRoot holds the per-version ini trees of Debian's PHP packages.
const phpConfRoot = "/etc/php"

var (
	phpVersionPattern  = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)
	phpEnabledModuleRe = regexp.MustCompile(`^[0-9]+-([a-z0-9_]+)\.ini$`)
)

// phpExtensionCapability is the heartbeat token for one extension a PHP
// version loads. Wire contract with the panel (service.PHPExtensionCapability).
func phpExtensionCapability(version, ext string) string {
	return "php-ext-" + strings.ReplaceAll(strings.TrimSpace(version), ".", "_") + "-" + ext
}

// installedPHPExtensionCapabilities reports, for every PHP version already
// in runtimeCaps, the default extensions its FPM SAPI enables. Tenant pools
// run that SAPI, and phpenmod enables a module there by linking its ini as
// fpm/conf.d/<priority>-<module>.ini. Only the Debian family uses that layout.
func installedPHPExtensionCapabilities(defs map[string]*phpruntime.Definition, runtimeCaps []string, platformID, confRoot string) []string {
	php := defs["php"]
	if platformID != "debian" || php == nil {
		return nil
	}
	var caps []string
	seen := make(map[string]bool)
	for i := range php.Versions {
		v := &php.Versions[i]
		if seen[v.ID] {
			continue
		}
		seen[v.ID] = true
		version := strings.TrimSpace(v.ID)
		// No-process and custom binaries need not use Debian's FPM ini tree.
		if v.SocketType == "none" || v.BinaryForPlatform("php", platformID) != "/usr/sbin/php-fpm"+version {
			continue
		}
		// The version names a directory: only a plain major.minor does.
		if !phpVersionPattern.MatchString(version) || !slices.Contains(runtimeCaps, runtimeCapability("php", version)) {
			continue
		}
		dir := filepath.Join(confRoot, version, "fpm", "conf.d")
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			m := phpEnabledModuleRe.FindStringSubmatch(entry.Name())
			if m == nil || !slices.Contains(phpDefaultExtensions, m[1]) {
				continue
			}
			// Follow phpenmod links, but ignore broken links and non-files.
			info, err := os.Stat(filepath.Join(dir, entry.Name()))
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			if token := phpExtensionCapability(version, m[1]); validRuntimeCapabilityToken(token) && !slices.Contains(caps, token) {
				caps = append(caps, token)
			}
		}
	}
	slices.Sort(caps)
	return caps
}

// The panel drops tokens outside this alphabet or longer than 64 bytes.
// Do not rewrite or truncate them: that would change the wire encoding.
func validRuntimeCapabilityToken(token string) bool {
	if len(token) == 0 || len(token) > 64 {
		return false
	}
	for _, c := range token {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// isExecutableFile reports whether path is a regular file with an execute
// bit set.
func isExecutableFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}
