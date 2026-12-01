//go:build !linux

package tenantfs

import "golang.org/x/sys/unix"

func directoryAccessMode(_ bool) int { return unix.O_RDONLY }
