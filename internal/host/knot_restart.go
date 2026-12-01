package host

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// knotRestart records bootstrap activation work before changing startup
// inputs. The cluster listener has its own ListenRestart journal; bootstrap
// also runs on standalone hosts, before that store is available.
type knotRestart string

func (r knotRestart) needed() (bool, error) {
	info, err := os.Lstat(string(r))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read pending Knot restart: %w", err)
	}
	if !info.Mode().IsRegular() {
		return false, errors.New("pending Knot restart is not a regular file")
	}
	return true, nil
}

func (r knotRestart) mark() error {
	// Unlike operator configuration, a journal must replace links rather
	// than following them. Persist the directory entry before any mutation.
	if _, err := provisioner.WriteFileIfChanged(string(r), []byte("pending\n"), 0o600); err != nil {
		return fmt.Errorf("record pending Knot restart: %w", err)
	}
	return syncDir(filepath.Dir(string(r)))
}

func (r knotRestart) complete() error {
	if err := os.Remove(string(r)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear pending Knot restart: %w", err)
	}
	return syncDir(filepath.Dir(string(r)))
}
