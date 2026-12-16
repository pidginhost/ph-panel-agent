package host

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
)

// kernelReleasePath is a variable so tests can point it at a fixture.
var kernelReleasePath = "/proc/sys/kernel/osrelease"

// ensureCronRunning also repairs an installed but disabled or stopped daemon.
// Package installation alone does not guarantee that cron jobs can run.
// Only accounts that run code have any.
func ensureCronRunning(ctx context.Context, plat platform.Platform, cfg *config.Config) error {
	if plat == nil || strings.EqualFold(strings.TrimSpace(cfg.Provisioners.System), "none") || !RunsTenantCode(cfg) {
		return nil
	}
	unit, err := cronServiceUnit(plat.ID())
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := plat.ServiceEnable(ctx, unit); err != nil {
		return fmt.Errorf("enable %s: %w", unit, err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := plat.ServiceStart(ctx, unit); err != nil {
		return fmt.Errorf("start %s: %w", unit, err)
	}
	return ctx.Err()
}

func cronServiceUnit(platformID string) (string, error) {
	switch platformID {
	case "debian":
		return "cron", nil
	case "rhel":
		return "crond", nil
	default:
		return "", fmt.Errorf("cron service: unsupported platform family %s", platformID)
	}
}

// ensureRepoTools installs what the third-party archive setup shells out
// to (curl fetches each signing key, gpg dearmors it) before any archive is
// added. Minimal images such as Debian 13 cloud ship without gpg, and the
// main package install runs only after the archives exist.
func ensureRepoTools(ctx context.Context, plat platform.Platform) error {
	if plat == nil || plat.ID() != "debian" {
		return nil
	}
	return plat.InstallPackages(ctx, "ca-certificates", "curl", "gnupg")
}

// ensureQuotaFormatModule makes the VFS quota format available before
// quotaon runs. Ubuntu's virtual kernel flavour ships quota_v2 in
// linux-modules-extra, so without it every quotaon fails with "Quota
// format not supported in kernel" and tenant disk limits are not enforced.
func ensureQuotaFormatModule(ctx context.Context, plat platform.Platform) error {
	if plat == nil {
		return nil
	}
	firstErr := loadQuotaFormatModule(ctx)
	if firstErr == nil {
		return nil
	}
	if plat.ID() != "debian" || !strings.HasPrefix(strings.ToLower(plat.String()), "ubuntu-") {
		return firstErr
	}
	raw, err := os.ReadFile(kernelReleasePath)
	if err != nil {
		return fmt.Errorf("%w; read kernel release: %w", firstErr, err)
	}
	release := strings.TrimSpace(string(raw))
	if release == "" {
		return fmt.Errorf("%w; empty kernel release", firstErr)
	}
	if err := plat.InstallPackages(ctx, "linux-modules-extra-"+release); err != nil {
		return fmt.Errorf("%w; install linux-modules-extra-%s: %w", firstErr, release, err)
	}
	return loadQuotaFormatModule(ctx)
}

func loadQuotaFormatModule(ctx context.Context) error {
	out, err := hostCommandOutput(ctx, "modprobe", "quota_v2")
	if err != nil {
		return fmt.Errorf("modprobe quota_v2: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
