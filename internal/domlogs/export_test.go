package domlogs

import "github.com/pidginhost/phpanel-server-agent/internal/platform"

// SetTenantIDFloor replaces the floor that group-writable ancestors are
// checked against and returns a function that restores it.
func SetTenantIDFloor(floor platform.TenantIDFloor, err error) (restore func()) {
	previous := tenantIDFloor
	tenantIDFloor = func() (platform.TenantIDFloor, error) { return floor, err }
	return func() { tenantIDFloor = previous }
}
