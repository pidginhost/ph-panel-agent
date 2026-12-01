package tenantfs

import "golang.org/x/sys/unix"

func directoryAccessMode(lookup bool) int {
	if lookup {
		return unix.O_PATH
	}
	return unix.O_RDONLY
}
