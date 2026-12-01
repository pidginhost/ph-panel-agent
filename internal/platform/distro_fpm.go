package platform

import (
	"context"
	"fmt"
	"path"
)

// distroPHPFPMUnitPattern matches the php-fpm units distro packages ship:
// phpX.Y-fpm on Debian and Ubuntu, php-fpm from AppStream and phpXY-php-fpm
// from Remi on RHEL. Each runs a shared pool as the web server user, which is
// in every tenant group, so a tenant that points its backend socket name at
// that pool runs its scripts with read access to every tenant's
// group-readable files. Tenant pools run the same php-fpm binaries under the
// agent's own supervisor, so the agent never needs a distro unit.
const distroPHPFPMUnitPattern = "php*-fpm.service"

// IsDistroPHPFPMUnit reports whether unit is a distro php-fpm service unit.
func IsDistroPHPFPMUnit(unit string) bool {
	ok, _ := path.Match(distroPHPFPMUnitPattern, unit)
	return ok
}

// maskDistroPHPFPMUnits masks the unit of every distro php-fpm package in
// pkgs before the package manager installs it, so the package scripts cannot
// enable or start its shared pool even briefly. A unit can be masked before
// its file exists, and package upgrades keep an administrator mask.
func maskDistroPHPFPMUnits(ctx context.Context, exec Executor, pkgs []string) error {
	for _, pkg := range pkgs {
		unit := pkg + ".service"
		if !IsDistroPHPFPMUnit(unit) {
			continue
		}
		res, err := exec.Run(ctx, "systemctl", "mask", unit)
		if err != nil {
			return fmt.Errorf("systemctl mask %s: %w", unit, err)
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("systemctl mask %s: exit %d: %s", unit, res.ExitCode, res.Stderr)
		}
	}
	return nil
}
