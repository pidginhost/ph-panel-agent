package quota

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Kind identifies the quota mechanism a filesystem requires.
type Kind string

const (
	// KindVFS is the Linux VFS quota subsystem (ext4, xfs, ...).
	KindVFS Kind = "vfsquota"
	// KindZFS is ZFS dataset-per-tenant refquota.
	KindZFS Kind = "zfs"
)

// FilesystemInfo describes the filesystem backing a path.
type FilesystemInfo struct {
	// Kind is the quota mechanism the filesystem requires.
	Kind Kind
	// FSType is the raw mountinfo filesystem type ("ext4", "xfs",
	// "zfs", ...). Retained for diagnostics and validation messages.
	FSType string
	// Mount is the mount point that owns the queried path.
	Mount string
	// Source is the mountinfo source field: a device node for block
	// filesystems, or the dataset name (e.g. "tank/home") for ZFS. The
	// ZFS backend uses it as the parent dataset for per-tenant children.
	Source string
}

const defaultMountinfoPath = "/proc/self/mountinfo"

// DetectFilesystem resolves the filesystem backing path by walking the
// process mountinfo (longest matching mount point wins).
func DetectFilesystem(path string) (FilesystemInfo, error) {
	return detectFilesystem(defaultMountinfoPath, path)
}

func detectFilesystem(mountinfoPath, path string) (FilesystemInfo, error) {
	e, err := lookupMountEntry(mountinfoPath, path)
	if err != nil {
		return FilesystemInfo{}, err
	}
	kind := KindVFS
	if e.fstype == "zfs" {
		kind = KindZFS
	}
	return FilesystemInfo{
		Kind:   kind,
		FSType: e.fstype,
		Mount:  e.mount,
		Source: e.source,
	}, nil
}

// mountEntry is the parsed mountinfo record for the mount that owns a
// queried path.
type mountEntry struct {
	mount   string
	options string
	fstype  string
	source  string
}

// lookupMountEntry reads a mountinfo file and returns the record for
// the longest mount point that is a path-prefix of path. The match is
// component-aware: "/home" covers "/home/alice" but not "/home2".
func lookupMountEntry(mountinfoPath, path string) (mountEntry, error) {
	body, err := os.ReadFile(mountinfoPath) // #nosec G304 -- agent reads its own /proc mountinfo or a test fixture
	if err != nil {
		return mountEntry{}, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return mountEntry{}, err
	}

	var best mountEntry
	found := false
	for _, line := range strings.Split(string(body), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		// mountinfo: <left fields...> - <fstype> <source> <super-opts>
		// The " - " separator is mandatory and unambiguous because the
		// optional fields before it never contain a lone "-" token.
		left, right, ok := splitMountinfoLine(line)
		if !ok {
			continue
		}
		// left: id parent major:minor root mountpoint options ...
		if len(left) < 6 || len(right) < 2 {
			continue
		}
		mp := left[4]
		if !pathCovers(mp, abs) {
			continue
		}
		if found && len(mp) <= len(best.mount) {
			continue
		}
		best = mountEntry{
			mount:   mp,
			options: left[5],
			fstype:  right[0],
			source:  right[1],
		}
		found = true
	}
	if !found {
		return mountEntry{}, fmt.Errorf("no mount covers %s", path)
	}
	return best, nil
}

// splitMountinfoLine splits a mountinfo line on the mandatory " - "
// separator into the left field list and the right field list.
func splitMountinfoLine(line string) (left, right []string, ok bool) {
	fields := strings.Fields(line)
	sep := -1
	for i, f := range fields {
		if f == "-" {
			sep = i
			break
		}
	}
	if sep < 0 || sep+1 >= len(fields) {
		return nil, nil, false
	}
	return fields[:sep], fields[sep+1:], true
}

// pathCovers reports whether mount point mp is a path-prefix of abs.
func pathCovers(mp, abs string) bool {
	if mp == "/" {
		return true
	}
	return abs == mp || strings.HasPrefix(abs, mp+"/")
}

// hasMountOption reports whether a comma-separated option list
// contains want.
func hasMountOption(opts, want string) bool {
	for _, o := range strings.Split(opts, ",") {
		if strings.TrimSpace(o) == want {
			return true
		}
	}
	return false
}
