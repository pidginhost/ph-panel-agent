package control

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/shirou/gopsutil/v4/disk"
)

// WithStaticStorage enables filesystem samples only on dedicated static nodes.
// A blank releases path means history lives with the customer files.
func WithStaticStorage(homes, releases, uploads string) HostLoadReaderOption {
	return func(r *HostLoadReader) {
		r.staticPaths = []string{homes, releases, uploads}
	}
}

type storageUsage struct {
	Roles                     []string
	UsedBytes, AvailableBytes uint64
	UsedInodes, FreeInodes    uint64
	Unavailable               bool
}

type volumeReader func(context.Context, string) (string, storageUsage, error)

// A single filesystem can serve several roles. Keep the highest priority
// role first so starting an upload does not change the alert identity.
func sampleStorage(ctx context.Context, paths []string, read volumeReader) []storageUsage {
	roles := [...]string{"system", "homes", "releases", "uploads"}
	devices := make(map[string]int)
	var out []storageUsage
	for i, path := range paths {
		role := roles[i]
		if role == "releases" && path == "" {
			continue
		}
		device, u, err := read(ctx, path)
		// Staging is lazy. Until the first upload, report the filesystem
		// on which the directory would be created. Never do this for releases.
		for role == "uploads" && errors.Is(err, os.ErrNotExist) && filepath.IsAbs(path) && filepath.Dir(path) != path {
			path = filepath.Dir(path)
			device, u, err = read(ctx, path)
		}
		index, shared := devices[device]
		switch {
		case err != nil || (role == "releases" && shared):
			// A managed mount falling back to the home or system device is
			// an operator problem even when that device has ample space.
			u = storageUsage{Unavailable: true}
		case shared:
			out[index].Roles = append(out[index].Roles, role)
			continue
		default:
			devices[device] = len(out)
		}
		u.Roles = []string{role}
		out = append(out, u)
	}
	return out
}

func readStorage(ctx context.Context, path string) (string, storageUsage, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", storageUsage{}, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() {
		return "", storageUsage{}, errors.New("invalid storage directory")
	}
	du, err := disk.UsageWithContext(ctx, path)
	if err != nil {
		return "", storageUsage{}, err
	}
	if du.Used == 0 && du.Free == 0 {
		return "", storageUsage{}, errors.New("no usable storage capacity")
	}
	return fmt.Sprint(stat.Dev), storageUsage{UsedBytes: du.Used, AvailableBytes: du.Free, UsedInodes: du.InodesUsed, FreeInodes: du.InodesFree}, nil
}
