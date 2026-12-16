package update

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
)

// ErrClusterDowngrade refuses an agent version that cannot read the DNS
// cluster state this node holds.
var ErrClusterDowngrade = errors.New("downgrade below 1.2.0 is refused while this node is in the DNS cluster; withdraw it in the panel and wait until it reports STANDALONE")

// clusterFloor is the first release that reads and enforces DNS cluster
// state.
var clusterFloor = [3]int{1, 2, 0}

// releaseVersion is a package version: numeric major.minor.patch with an
// optional suffix. No epoch, no leading v, no whitespace.
var releaseVersion = regexp.MustCompile(`^([0-9]{1,9})\.([0-9]{1,9})\.([0-9]{1,9})([~+-][0-9A-Za-z.~+-]*)?$`)

// atFloor compares a version with the minimum release. The numeric
// release decides: 1.2.0 release candidates (1.2.0~rc.1, 1.2.0-rc.1) and
// Debian revisions (1.2.0-1) read cluster state and count as 1.2.0. A
// malformed version is below the floor.
func atFloor(version string, floor [3]int) bool {
	m := releaseVersion.FindStringSubmatch(version)
	if m == nil {
		return false
	}
	var v [3]int
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1]) // nine digits always fit
	}
	for i := range v {
		if v[i] != floor[i] {
			return v[i] > floor[i]
		}
	}
	return true
}

// CheckClusterFloor refuses target while this node is enrolled in the DNS
// cluster, unless it is 1.2.0 or later: older agents cannot read the
// cluster state. An unreadable enrollment counts as enrolled. A nil
// enrolled reader, or a never-enrolled node, allows any target.
func CheckClusterFloor(target string, enrolled func() (bool, error)) error {
	if enrolled == nil || atFloor(target, clusterFloor) {
		return nil
	}
	in, err := enrolled()
	if err != nil {
		return fmt.Errorf("%w (dns cluster enrollment unreadable: %v)", ErrClusterDowngrade, err)
	}
	if in {
		return ErrClusterDowngrade
	}
	return nil
}

// profileFloor is the first package release that understands node profiles.
var profileFloor = [3]int{1, 6, 0}

// ErrProfileDowngrade prevents a static node becoming a hosting node.
var ErrProfileDowngrade = fmt.Errorf("node profile requires agent %d.%d.%d or newer", profileFloor[0], profileFloor[1], profileFloor[2])

// CheckNodeFloor checks both independent minimum versions. An unreadable
// profile is treated as present, even when the file failed validation.
func CheckNodeFloor(target string, enrolled, profiled func() (bool, error)) error {
	if err := CheckClusterFloor(target, enrolled); err != nil {
		return err
	}
	if profiled == nil || atFloor(target, profileFloor) {
		return nil
	}
	active, err := profiled()
	if err != nil {
		return fmt.Errorf("%w (profile unreadable: %v)", ErrProfileDowngrade, err)
	}
	if active {
		return ErrProfileDowngrade
	}
	return nil
}
