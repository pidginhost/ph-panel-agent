package platform

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
)

// LoginDefsPath is the shadow-utils configuration that sets the id ranges
// useradd allocates regular accounts from.
const LoginDefsPath = "/etc/login.defs"

// DefaultTenantIDMin is the floor used when login.defs is absent or leaves
// UID_MIN / GID_MIN unset. It is the shadow-utils built-in default and the
// value every supported distribution ships.
const DefaultTenantIDMin = 1000

// ErrUnsafeTenantIdentity marks an identity failure that must also prevent
// later account-dependent stages from applying policy to the same account.
var ErrUnsafeTenantIdentity = errors.New("unsafe tenant identity")

// TenantIDFloor is the lowest uid and gid a tenant account may carry. Ids
// below it belong to root and to the system accounts that packages create
// (www-data, mysql, postfix, ...); a tenant resolved to one of them would run
// with, or hand its files to, a host service's privileges.
type TenantIDFloor struct {
	UID int
	GID int
}

// ReadTenantIDFloor reads UID_MIN and GID_MIN from a login.defs file. A
// missing file or key keeps DefaultTenantIDMin, matching what useradd itself
// does. A present but malformed or non-positive value is an error: the floor
// is a security boundary, so it fails closed instead of guessing.
func ReadTenantIDFloor(path string) (TenantIDFloor, error) {
	floor := TenantIDFloor{UID: DefaultTenantIDMin, GID: DefaultTenantIDMin}
	data, err := os.ReadFile(path) // #nosec G304 -- callers pass the fixed login.defs path or a test fixture
	if errors.Is(err, os.ErrNotExist) {
		return floor, nil
	}
	if err != nil {
		return TenantIDFloor{}, fmt.Errorf("read %s: %w", path, err)
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		var target *int
		switch fields[0] {
		case "UID_MIN":
			target = &floor.UID
		case "GID_MIN":
			target = &floor.GID
		default:
			continue
		}
		if len(fields) < 2 {
			return TenantIDFloor{}, fmt.Errorf("%s: %s has no value", path, fields[0])
		}
		value, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || value < 1 || value >= math.MaxUint32 {
			return TenantIDFloor{}, fmt.Errorf("%s: %s %q is not a valid id", path, fields[0], fields[1])
		}
		*target = int(value)
	}
	if err := scanner.Err(); err != nil {
		return TenantIDFloor{}, fmt.Errorf("scan %s: %w", path, err)
	}
	return floor, nil
}

// HostTenantIDFloor reads the floor from this host's login.defs. It is read on
// every call rather than cached, so it follows the same file useradd reads.
func HostTenantIDFloor() (TenantIDFloor, error) {
	return ReadTenantIDFloor(LoginDefsPath)
}

// Check refuses a uid or gid that is root, inside the system range, or the
// all-ones "no change" id that the kernel's uint32 credential fields reserve.
func (f TenantIDFloor) Check(uid, gid int) error {
	if err := checkTenantID("uid", uid, f.UID); err != nil {
		return fmt.Errorf("%w: %w", ErrUnsafeTenantIdentity, err)
	}
	if err := checkTenantID("gid", gid, f.GID); err != nil {
		return fmt.Errorf("%w: %w", ErrUnsafeTenantIdentity, err)
	}
	return nil
}

func checkTenantID(kind string, id, floor int) error {
	if floor < 1 {
		floor = 1
	}
	if id < floor {
		return fmt.Errorf("tenant %s %d is below the tenant floor %d; refusing a root or system identity", kind, id, floor)
	}
	if int64(id) >= math.MaxUint32 {
		return fmt.Errorf("tenant %s %d is out of range", kind, id)
	}
	return nil
}

// CheckTenantIDs checks uid and gid against this host's tenant floor. Every
// path that resolves a tenant account, or drops privileges to one, goes
// through it.
func CheckTenantIDs(uid, gid int) error {
	floor, err := HostTenantIDFloor()
	if err != nil {
		return fmt.Errorf("%w: load tenant id floor: %w", ErrUnsafeTenantIdentity, err)
	}
	return floor.Check(uid, gid)
}
