package runtime

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// archiveRootPHPLog preserves the log a pre-drop direct PHP master opened
// as root (0600). A tenant-run master cannot append to it. Move the entry
// aside so PHP can create a new log as the tenant, without reading, copying,
// chmodding or chowning any existing inode in the tenant's tree.
func archiveRootPHPLog(home string) (err error) {
	root, err := tenantfs.OpenRoot(home)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open home for PHP log migration: %w", err)
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	logs, err := root.OpenDir("logs")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open PHP log directory: %w", err)
	}
	defer func() { err = errors.Join(err, logs.Close()) }()
	name := filepath.Base(provisioner.PHPFPMLogPath(home))
	info, err := logs.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect legacy PHP log: %w", err)
	}
	if !info.IsRegular() || info.UID != 0 {
		return nil
	}

	// Reserve a unique archive name without overwriting any previous log.
	// Rename operates only on entries through the held directory. Even if
	// the tenant swaps either name, it never follows a link or opens a FIFO,
	// and never grants access to the contents of an existing root file.
	archive, archiveName, err := logs.CreateTemp(".php-fpm.log.root-", 0o600)
	if err != nil {
		return fmt.Errorf("reserve legacy PHP log archive: %w", err)
	}
	if err := archive.Close(); err != nil {
		return errors.Join(fmt.Errorf("close legacy PHP log archive: %w", err), logs.Remove(archiveName))
	}
	if err := logs.Rename(name, archiveName); err != nil {
		return errors.Join(fmt.Errorf("archive legacy PHP log: %w", err), logs.Remove(archiveName))
	}
	return nil
}
