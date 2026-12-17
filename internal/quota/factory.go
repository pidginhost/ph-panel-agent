package quota

import (
	"context"
	"fmt"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
)

// HostBackend also exposes the enforced quota for account state queries.
type HostBackend interface {
	Backend
	DiskLimitMB(context.Context, string) (uint64, error)
}

// Select picks the quota Backend for the filesystem backing homeBase.
// A ZFS home base yields a dataset-per-tenant ZFSQuota; everything else
// yields the VFS-quota backend. When the filesystem cannot be detected
// (no mountinfo, unusual environment) it returns a usable VFSQuota
// together with a non-nil error so the caller can log the fallback
// instead of silently mis-detecting.
func Select(exec platform.Executor, homeBase string) (HostBackend, error) {
	return selectBackend(exec, homeBase, defaultMountinfoPath)
}

func selectBackend(exec platform.Executor, homeBase, mountinfoPath string) (HostBackend, error) {
	info, err := detectFilesystem(mountinfoPath, homeBase)
	if err != nil {
		return NewVFSQuota(exec, homeBase), fmt.Errorf("detect filesystem for %s (defaulting to vfsquota): %w", homeBase, err)
	}
	switch info.Kind {
	case KindZFS:
		return NewZFSQuota(exec, info.Source), nil
	default:
		return NewVFSQuota(exec, homeBase), nil
	}
}
