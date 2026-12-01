package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func TestAttachCgroupRejectsFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cgroup.procs")
	require.NoError(t, unix.Mkfifo(path, 0o600))
	// A read descriptor keeps the old writer from blocking on open. It must
	// still refuse the FIFO instead of mistaking a successful write for attach.
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	require.NoError(t, err)
	defer f.Close()
	require.Error(t, (osSystem{}).AttachCgroup(path, os.Getpid()))
}

func TestAttachCgroupRejectsPendingRemoval(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "tenant-alice")
	require.NoError(t, os.Mkdir(dir, 0o755))
	require.NoError(t, os.Mkdir(filepath.Join(base, ".removing-tenant-alice"), 0o700))
	err := (osSystem{}).AttachCgroup(filepath.Join(dir, "cgroup.procs"), os.Getpid())
	require.ErrorIs(t, err, provisioner.ErrCgroupRemoving)
}

func TestAttachCgroupLive(t *testing.T) {
	const helperEnv = "PHPANEL_CGEXEC_TEST_CGROUP"
	if dir := os.Getenv(helperEnv); dir != "" {
		require.NoError(t, (osSystem{}).AttachCgroup(filepath.Join(dir, "cgroup.procs"), os.Getpid()))
		membership, err := os.ReadFile("/proc/self/cgroup")
		require.NoError(t, err)
		assert.Contains(t, string(membership), "/"+filepath.Base(dir)+"\n")
		return
	}

	// Move only a helper process, never the test runner or another tenant.
	dir := filepath.Join("/sys/fs/cgroup", fmt.Sprintf("phpanel-cgexec-test-%d-%d", os.Getpid(), time.Now().UnixNano()))
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Skipf("requires writable cgroup v2: %v", err)
	}
	t.Cleanup(func() { assert.NoError(t, os.Remove(dir)) })
	executable, err := os.Executable()
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestAttachCgroupLive$")
	cmd.Env = append(os.Environ(), helperEnv+"="+dir)
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", output)
}
