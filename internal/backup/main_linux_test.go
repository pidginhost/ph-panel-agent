package backup_test

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/ph-panel-agent/internal/backup"
)

// racerEnv names the tenant home a re-executed test binary swaps entries in
// for the symlink race test, instead of running the tests.
const racerEnv = "PHPANEL_BACKUP_VIEW_RACER"

// TestMain also runs the backup source view when a live test starts this
// binary as the agent, the way the agent's main does.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == backup.SourceViewFlag {
		_, _ = io.WriteString(os.Stderr, backup.RunSourceView(os.Args[2:]).Error()+"\n")
		os.Exit(1)
	}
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
