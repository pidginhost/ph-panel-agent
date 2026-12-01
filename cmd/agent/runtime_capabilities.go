package main

import (
	"os"
	"slices"
	"strings"

	phpruntime "github.com/pidginhost/phpanel-server-agent/internal/provisioner/runtime"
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
