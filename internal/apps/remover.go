package apps

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// RemoveAppFilesRequest describes which filesystem tree to remove.
type RemoveAppFilesRequest struct {
	// HomeDir is the tenant's home directory. DocumentRoot must be HomeDir
	// or lie below it, and it is reached through a handle on HomeDir
	// without following a link at any component.
	HomeDir string

	// DocumentRoot is the absolute path to the app's docroot.
	DocumentRoot string

	// RemoveRoot, when true, deletes DocumentRoot itself (sub-path installs
	// whose directory was created solely for the app). When false the
	// directory is kept but all of its contents are removed (root installs
	// that share the domain docroot with other tenant content).
	RemoveRoot bool
}

// RemoveAppResult is the outcome of a RemoveAppFiles call.
type RemoveAppResult struct {
	AlreadyUninstalled bool
	Message            string
}

// RemoveAppFiles removes an app's file tree from DocumentRoot in a
// generic, app-agnostic way. The function is safe to call on a
// missing docroot (idempotent: returns AlreadyUninstalled=true).
//
// It deletes as root inside a tree the tenant controls. The docroot is
// reached from HomeDir one entry at a time without following a link, and
// every removal is relative to a directory descriptor, so a link the tenant
// planted is removed as a link and never followed to its target.
func RemoveAppFiles(req RemoveAppFilesRequest) (result *RemoveAppResult, retErr error) {
	if req.DocumentRoot == "" {
		return nil, fmt.Errorf("document_root is required")
	}
	if !filepath.IsAbs(req.DocumentRoot) {
		return nil, fmt.Errorf("document_root must be absolute, got %q", req.DocumentRoot)
	}
	if !filepath.IsAbs(req.HomeDir) {
		return nil, fmt.Errorf("home_dir must be absolute, got %q", req.HomeDir)
	}
	names, err := docrootEntries(req.HomeDir, req.DocumentRoot)
	if err != nil {
		return nil, err
	}
	if req.RemoveRoot && len(names) == 0 {
		return nil, fmt.Errorf("remove_root would remove the tenant home itself")
	}
	home, err := tenantfs.OpenRoot(req.HomeDir)
	if errors.Is(err, fs.ErrNotExist) {
		return &RemoveAppResult{
			AlreadyUninstalled: true,
			Message:            fmt.Sprintf("docroot %s does not exist; nothing to do", req.DocumentRoot),
		}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open tenant home: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, home.Close()) }()

	docroot, err := home.OpenPath(names...)
	if errors.Is(err, fs.ErrNotExist) {
		return &RemoveAppResult{
			AlreadyUninstalled: true,
			Message:            fmt.Sprintf("docroot %s does not exist; nothing to do", req.DocumentRoot),
		}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open docroot: %w", err)
	}

	if req.RemoveRoot {
		// Sub-path install: delete the docroot directory itself. It is
		// removed by name from its parent's descriptor; if the tenant
		// swapped it for a link since the check above, the link itself is
		// unlinked.
		if err := docroot.Close(); err != nil {
			return nil, err
		}
		last := len(names) - 1
		parent, err := home.OpenPath(names[:last]...)
		if err != nil {
			return nil, fmt.Errorf("open docroot parent: %w", err)
		}
		removeErr := parent.RemoveAll(names[last])
		if err := errors.Join(removeErr, parent.Close()); err != nil {
			return nil, fmt.Errorf("remove docroot: %w", err)
		}
		return &RemoveAppResult{
			Message: fmt.Sprintf("removed app directory %s", req.DocumentRoot),
		}, nil
	}
	defer func() { retErr = errors.Join(retErr, docroot.Close()) }()

	// Root install: clear the contents of DocumentRoot but keep the
	// directory itself (other tenant content may live alongside the app).
	entries, err := docroot.ReadDirNames()
	if err != nil {
		return nil, fmt.Errorf("read docroot: %w", err)
	}
	for _, name := range entries {
		if err := docroot.RemoveAll(name); err != nil {
			return nil, fmt.Errorf("remove %s: %w", filepath.Join(req.DocumentRoot, name), err)
		}
	}
	return &RemoveAppResult{
		Message: fmt.Sprintf("cleared app contents from %s", req.DocumentRoot),
	}, nil
}
