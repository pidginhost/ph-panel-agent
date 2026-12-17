package backup_test

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// racerEnv names the tenant home a re-executed test binary swaps entries in
// for the symlink race test, instead of running the tests.
const racerEnv = "PHPANEL_BACKUP_VIEW_RACER"

func TestMain(m *testing.M) {
	if home := os.Getenv(racerEnv); home != "" {
		swapForever(home)
	}
	os.Exit(m.Run())
}

// swapForever exchanges the directory d and the link l in home until the
// test kills it, the way a tenant process would race a root reader.
func swapForever(home string) {
	d, l := filepath.Join(home, "d"), filepath.Join(home, "l")
	for {
		if err := unix.Renameat2(unix.AT_FDCWD, d, unix.AT_FDCWD, l, unix.RENAME_EXCHANGE); err != nil {
			os.Exit(2)
		}
	}
}
