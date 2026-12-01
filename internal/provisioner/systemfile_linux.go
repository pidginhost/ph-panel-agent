package provisioner

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func copySystemFileAccess(source, target *os.File) error {
	// Apply the security label before the ACL can grant access to other readers.
	for _, name := range []string{"security.selinux", "system.posix_acl_access"} {
		value, err := systemFileAttribute(source, name)
		if err != nil {
			return fmt.Errorf("read host configuration %s: %w", name, err)
		}
		if value != nil {
			if err := unix.Fsetxattr(int(target.Fd()), name, value, 0); err != nil {
				return fmt.Errorf("preserve host configuration %s: %w", name, err)
			}
		} else if name == "system.posix_acl_access" {
			// A directory default must not grant new readers to an existing file.
			if err := unix.Fremovexattr(int(target.Fd()), name); err != nil &&
				!errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) {
				return fmt.Errorf("remove inherited host configuration ACL: %w", err)
			}
		}
	}
	return nil
}

func systemFileAttribute(file *os.File, name string) ([]byte, error) {
	size, err := unix.Fgetxattr(int(file.Fd()), name, nil)
	if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	value := make([]byte, size)
	n, err := unix.Fgetxattr(int(file.Fd()), name, value)
	if err != nil {
		return nil, err
	}
	if n > len(value) {
		return nil, fmt.Errorf("host configuration attribute changed during read")
	}
	return value[:n], nil
}
