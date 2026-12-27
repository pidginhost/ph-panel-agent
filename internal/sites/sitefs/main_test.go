package sitefs

import (
	"errors"
	"os"
	"runtime"
	"syscall"
	"testing"
)

// TestMain spares the drive. On macOS (*os.File).Sync also waits until the
// drive has emptied its own cache, some milliseconds for each of the thousands
// of files here, which no test can see. Without that the same call is still
// made for the same file, and fails for the same reasons.
func TestMain(m *testing.M) {
	if runtime.GOOS == "darwin" {
		flush = func(f *os.File) error {
			c, err := f.SyscallConn()
			if err != nil {
				return err
			}
			var failed error
			err = c.Control(func(fd uintptr) {
				for failed = syscall.EINTR; failed == syscall.EINTR; { // as Sync does
					failed = syscall.Fsync(int(fd)) // #nosec G115 -- a descriptor is small
				}
			})
			return errors.Join(err, failed)
		}
	}
	os.Exit(m.Run())
}
