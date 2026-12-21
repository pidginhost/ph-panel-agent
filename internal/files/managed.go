package files

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Only the dropped-privilege worker opens the tenant's release volume.
// Refuse a missing mount or a folder another account could replace.
func openManagedVolume(home *os.Root, path string) (*os.Root, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("invalid managed volume")
	}
	parent, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("inspect release mount: %w", err)
	}
	p, ok := parent.Sys().(*syscall.Stat_t)
	if !ok || !parent.IsDir() || p.Uid != 0 || parent.Mode().Perm()&0022 != 0 {
		return nil, errors.New("untrusted managed volume parent")
	}
	owner, err := home.Stat(".")
	if err != nil {
		return nil, err
	}
	h, ok := owner.Sys().(*syscall.Stat_t)
	if !ok || h.Uid == 0 || int(h.Uid) != os.Geteuid() {
		return nil, errors.New("unexpected home owner")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect managed tenant volume: %w", err)
	}
	v, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || h.Dev == v.Dev || v.Uid != h.Uid || v.Gid != h.Gid || info.Mode().Perm() != 0750 {
		return nil, errors.New("managed releases require a separate tenant volume with mode 0750")
	}
	return os.OpenRoot(path)
}
