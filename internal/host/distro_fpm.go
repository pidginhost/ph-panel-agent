package host

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/config"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// ErrDistroPHPFPM marks a mandatory tenant isolation prerequisite.
var ErrDistroPHPFPM = errors.New("distro php-fpm isolation required")

// Include transitions: a masked service can still have a pending start job.
var activeUnitsArgs = []string{"list-units", "--type=service", "--state=active,activating,deactivating,reloading", "--no-legend", "--plain"}

// EnsureDistroPHPFPMMasked stops, disables and masks every distro php-fpm
// unit on the host, including units of packages installed before the agent
// or by hand later. Each runs a shared pool as the web server user; see
// platform.IsDistroPHPFPMUnit. The php-fpm binaries stay installed for the
// per-tenant pools. Bootstrap and every reconcile pass run it; on a
// converged host it costs two systemctl listings.
func EnsureDistroPHPFPMMasked(ctx context.Context) error {
	if err := ensureDistroPHPFPMMasked(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrDistroPHPFPM, err)
	}
	return nil
}

func ensureDistroPHPFPMMasked(ctx context.Context) error {
	out, err := hostCommandOutput(ctx, "systemctl", "list-unit-files", "--type=service", "--no-legend")
	if err != nil {
		return fmt.Errorf("systemctl list-unit-files: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	unitFiles := distroPHPFPMUnits(string(out))
	out, err = hostCommandOutput(ctx, "systemctl", activeUnitsArgs...)
	if err != nil {
		return fmt.Errorf("systemctl list-units: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	active := make(map[string]bool)
	listed := make(map[string]bool, len(unitFiles))
	for _, unit := range unitFiles {
		listed[unit[0]] = true
	}
	for _, unit := range distroPHPFPMUnits(string(out)) {
		active[unit[0]] = true
		// Loaded services can outlive their unit files (or be transient).
		if !listed[unit[0]] {
			unitFiles = append(unitFiles, [2]string{unit[0], ""})
			listed[unit[0]] = true
		}
	}
	var errs []error
	for _, unit := range unitFiles {
		name, state := unit[0], unit[1]
		var steps [][]string
		switch {
		case state != "masked":
			// Block new starts before stopping an existing process. Keep
			// attempting each step even if another fails.
			if state != "" {
				steps = append(steps, []string{"disable", name})
			}
			steps = append(steps, []string{"mask", name}, []string{"stop", name})
		case active[name]:
			// Masked while it was running.
			steps = [][]string{{"stop", name}}
		}
		for _, args := range steps {
			if out, err := hostCommandOutput(ctx, "systemctl", args...); err != nil {
				errs = append(errs, fmt.Errorf("systemctl %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out))))
			}
		}
	}
	return errors.Join(errs...)
}

// distroPHPFPMUnits returns the {unit, second column} pairs of the distro
// php-fpm units in a systemctl listing: the unit file state for
// list-unit-files, the load state for list-units.
func distroPHPFPMUnits(listing string) [][2]string {
	var units [][2]string
	for _, line := range strings.Split(listing, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && platform.IsDistroPHPFPMUnit(fields[0]) {
			units = append(units, [2]string{fields[0], fields[1]})
		}
	}
	return units
}

// validateDistroPHPFPM fails while a distro php-fpm unit is active: a tenant
// can route its own vhost to that pool and run as the web server user.
func validateDistroPHPFPM(ctx context.Context, exec platform.Executor, cfg *config.Config, add addValidationCheck) {
	const name = "distro php-fpm"
	if strings.EqualFold(strings.TrimSpace(cfg.Provisioners.System), "none") {
		add(name, ValidationStatusSkip, "system provisioner disabled")
		return
	}
	res, err := exec.Run(ctx, "systemctl", activeUnitsArgs...)
	if err != nil {
		add(name, ValidationStatusFail, "systemctl list-units failed: "+err.Error())
		return
	}
	if res.ExitCode != 0 {
		add(name, ValidationStatusFail, fmt.Sprintf("systemctl list-units: exit %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr)))
		return
	}
	var active []string
	for _, unit := range distroPHPFPMUnits(res.Stdout) {
		active = append(active, unit[0])
	}
	if len(active) > 0 {
		add(name, ValidationStatusFail, "active distro php-fpm units run a shared pool as the web server user: "+strings.Join(active, ", "))
		return
	}
	add(name, ValidationStatusPass, "no distro php-fpm unit active")
}
