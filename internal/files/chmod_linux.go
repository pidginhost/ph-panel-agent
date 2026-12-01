package files

import (
	"errors"
	"fmt"
	"os"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

func chmodPath(baseDir, relPath string, mode os.FileMode) (err error) {
	var file *os.File
	if relPath == "" || relPath == "." {
		home, openErr := tenantfs.OpenRootForLookup(baseDir)
		if openErr != nil {
			return openErr
		}
		file, err = home.File()
		if err := errors.Join(err, home.Close()); err != nil {
			if file != nil {
				err = errors.Join(err, file.Close())
			}
			return err
		}
	} else {
		file, err = OpenConfined(baseDir, relPath, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	// O_PATH needs no read access and cannot block on a FIFO. Its procfs
	// handle pins the inode even when the tenant replaces the original name.
	if err := os.Chmod("/proc/self/fd/"+strconv.FormatUint(uint64(file.Fd()), 10), mode); err != nil {
		return fmt.Errorf("chmod %s: %w", relPath, err)
	}
	return nil
}
