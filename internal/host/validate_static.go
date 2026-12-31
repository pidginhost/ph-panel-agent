package host

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
)

// CheckStaticPlatform refuses a distribution a static node cannot serve sites
// on: SELinux, on the families other than Debian's, refuses their document
// root behind a link.
func CheckStaticPlatform(plat platform.Platform) error {
	if plat == nil {
		return errors.New("a static node needs Debian or Ubuntu, and the distribution of this host was not recognised")
	}
	if plat.ID() != "debian" {
		return fmt.Errorf("a static node needs Debian or Ubuntu; this host runs %s", plat.String())
	}
	return nil
}

// validateStaticNode takes the place of the checks for the services a static
// node does not run. Nothing is uninstalled when a hosting node becomes a
// static one, so the skipped checks name what is still running. A static node
// that runs DNS has its Knot service checked.
func validateStaticNode(ctx context.Context, plat platform.Platform, exec platform.Executor, cfg *config.Config, add addValidationCheck) {
	err := CheckStaticPlatform(plat)
	if err == nil {
		err = nginx.CheckStaticSites(ctx, exec)
	}
	if err != nil {
		add("static sites", ValidationStatusFail, err.Error())
	} else {
		add("static sites", ValidationStatusPass, "distribution and nginx release can serve static sites")
	}
	validateLogRotation(ctx, exec, add)

	running, listErr := activeServices(ctx, exec)
	skip := func(name, detail string, leftover func(unit string) bool) {
		detail = "static node: " + detail
		if leftover != nil {
			var units []string
			for _, unit := range running {
				if leftover(unit) {
					units = append(units, unit)
				}
			}
			switch {
			case listErr != nil:
				detail += "; cannot tell whether one is left from an earlier setup: " + listErr.Error()
			case len(units) > 0:
				detail += "; still running from an earlier setup, the agent does not stop it: " + strings.Join(units, ", ")
			}
		}
		add(name, ValidationStatusSkip, detail)
	}
	// An instance (postgresql@17-main) counts as its template.
	named := func(services ...string) func(string) bool {
		return func(unit string) bool {
			service, _, _ := strings.Cut(strings.TrimSuffix(unit, ".service"), "@")
			return slices.Contains(services, service)
		}
	}
	skip("php package source", "sites need no PHP archive", nil)
	skip("php runtime binaries", "sites need no PHP", nil)
	skip("distro php-fpm", "no site uses PHP-FPM", platform.IsDistroPHPFPMUnit)
	skip("nsjail", "accounts run no code to confine", nil)
	skip("cron service", "accounts have no scheduled jobs", named("cron", "crond"))
	skip("database service", "no database server", named("mariadb", "mysql", "postgresql"))
	skip("mail host config", "no mail server", named("postfix", "dovecot", "opendkim", "rspamd"))
	if cfg.Provisioners.DNS == "knot" {
		validateDNSService(ctx, exec, add)
	} else {
		skip("dns service", "no DNS server", named("knot"))
	}
	if !redisRequired(cfg) {
		skip("redis service", "only CSM needs Redis, and it is disabled", named("redis-server", "valkey"))
	}
}

func validateDNSService(ctx context.Context, exec platform.Executor, add addValidationCheck) {
	const unit = "knot"
	for _, action := range []string{"is-enabled", "is-active"} {
		if err := systemctlOK(ctx, exec, action, unit); err != nil {
			add("dns service", ValidationStatusFail, err.Error())
			return
		}
	}
	add("dns service", ValidationStatusPass, unit+" enabled and active")
}

// validateLogRotation covers what the cron check covers on other nodes: with
// systemd, logrotate runs from its own timer and its cron job does nothing.
func validateLogRotation(ctx context.Context, exec platform.Executor, add addValidationCheck) {
	const timer = "logrotate.timer"
	for _, action := range []string{"is-enabled", "is-active"} {
		if err := systemctlOK(ctx, exec, action, timer); err != nil {
			add("log rotation", ValidationStatusFail, err.Error())
			return
		}
	}
	add("log rotation", ValidationStatusPass, timer+" enabled and active")
}

func activeServices(ctx context.Context, exec platform.Executor) ([]string, error) {
	res, err := exec.Run(ctx, "systemctl", activeUnitsArgs...)
	if err != nil {
		return nil, fmt.Errorf("systemctl list-units: %w", err)
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("systemctl list-units: exit %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	var units []string
	for _, line := range strings.Split(res.Stdout, "\n") {
		if fields := strings.Fields(line); len(fields) > 0 {
			units = append(units, fields[0])
		}
	}
	return units, nil
}
