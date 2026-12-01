//go:build !linux

package provisioner

import "os"

// Linux service ACLs and SELinux labels do not apply to development hosts.
func copySystemFileAccess(_, _ *os.File) error { return nil }
