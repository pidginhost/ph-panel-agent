package host

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

const rspamdRPMRepoBase = "https://rspamd.com/rpm-stable"

var rspamdYumRepoPath = "/etc/yum.repos.d/rspamd.repo"

func ensureRspamdRepo(ctx context.Context, plat platform.Platform) error {
	if plat == nil || plat.ID() != "rhel" {
		return nil
	}
	major := rhelMajor(strings.ToLower(strings.TrimSpace(plat.String())))
	if major == "" {
		return fmt.Errorf("ensureRspamdRepo: no major-version mapping for %q", plat.String())
	}
	if err := os.MkdirAll(filepath.Dir(rspamdYumRepoPath), 0755); err != nil { // #nosec G301 -- standard yum repos dir
		return fmt.Errorf("mkdir %s: %w", filepath.Dir(rspamdYumRepoPath), err)
	}
	out, err := hostCommandOutput(ctx, "curl", "-fsSL", "-o", rspamdYumRepoPath, rspamdRepoURL(major))
	if err != nil {
		return fmt.Errorf("download rspamd repo: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	out, err = hostCommandOutput(ctx, "rpm", "--import", rspamdRPMGPGKeyURL())
	if err != nil {
		return fmt.Errorf("import rspamd rpm key: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func rspamdRepoURL(major string) string {
	return rspamdRPMRepoBase + "/centos-" + major + "/rspamd.repo"
}

func rspamdRPMGPGKeyURL() string {
	return "https://rspamd.com/rpm/rspamd.asc"
}
