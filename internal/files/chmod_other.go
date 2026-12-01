//go:build !linux

package files

import (
	"errors"
	"fmt"
	"os"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

func chmodPath(baseDir, relPath string, mode os.FileMode) (err error) {
	dir, name, err := resolveEntry(baseDir, relPath, true, 0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	if name == "" {
		return chmodDir(dir, mode)
	}
	info, err := dir.Lstat(name)
	if err != nil {
		return err
	}
	if info.IsDir() {
		child, err := dir.OpenDir(name)
		if err != nil {
			return err
		}
		return errors.Join(chmodDir(child, mode), child.Close())
	}
	file, _, err := dir.OpenFile(name)
	if err != nil {
		return fmt.Errorf("chmod %s: %w", relPath, err)
	}
	return errors.Join(file.Chmod(mode), file.Close())
}

// chmodDir applies mode through a descriptor of dir. Dir.Chmod keeps only
// the 0777 bits, while a tenant may set setgid or sticky on its own dirs.
func chmodDir(dir *tenantfs.Dir, mode os.FileMode) error {
	file, err := dir.File()
	if err != nil {
		return err
	}
	return errors.Join(file.Chmod(mode), file.Close())
}
