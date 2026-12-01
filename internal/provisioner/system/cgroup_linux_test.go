package system_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/system"
)

// TestDeprovisionKillsCgroupProcessesBeforeTeardown runs a process in the
// tenant cgroup, as a cron job still running at terminate would be.
// Deprovision kills it, then removes the cgroup, firewall rule, quota
// container and account; nothing is released while the process lives.
func TestDeprovisionKillsCgroupProcessesBeforeTeardown(t *testing.T) {
	base := filepath.Join("/sys/fs/cgroup", fmt.Sprintf("phpanel-teardown-test-%d-%d", os.Getpid(), time.Now().UnixNano()))
	if err := os.Mkdir(base, 0o755); err != nil {
		t.Skipf("requires writable cgroup v2: %v", err)
	}
	t.Cleanup(func() { assert.NoError(t, os.Remove(base)) })
	dir := filepath.Join(base, "tenant-alice")
	require.NoError(t, os.Mkdir(dir, 0o755))
	t.Cleanup(func() {
		if err := os.Remove(dir); !os.IsNotExist(err) {
			assert.NoError(t, err)
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	job := exec.CommandContext(ctx, "/bin/sleep", "30")
	require.NoError(t, job.Start())
	reaped := false
	t.Cleanup(func() {
		if !reaped {
			if err := job.Process.Kill(); !errors.Is(err, os.ErrProcessDone) {
				assert.NoError(t, err)
			}
			var exitErr *exec.ExitError
			assert.ErrorAs(t, job.Wait(), &exitErr)
		}
	})
	require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(strconv.Itoa(job.Process.Pid)), 0o600))

	mock := &mockPlatform{exists: true, managed: true, nftRules: map[int]bool{1000: true}}
	q := &fakeQuota{}
	checkDrained := func() {
		assert.NoDirExists(t, dir, "remove the cgroup before releasing any resource")
		assert.NoError(t, ctx.Err(), "the teardown must kill the job before its timeout")
	}
	mock.beforeNftRemove = checkDrained
	q.beforeRemove = checkDrained
	mock.beforeDelete = checkDrained
	p := system.New(mock, "/home", q).WithCgroupBase(base)
	_, err := p.Deprovision(context.Background(), newTenant())
	require.NoError(t, err)

	waitErr := job.Wait()
	reaped = true
	require.NoError(t, ctx.Err(), "a timeout kill must not satisfy the teardown assertion")
	var exitErr *exec.ExitError
	require.ErrorAs(t, waitErr, &exitErr)
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	require.True(t, ok)
	assert.Equal(t, syscall.SIGKILL, status.Signal(), "the lingering process is killed, not left to finish")
	assert.NoDirExists(t, dir)
	assert.False(t, mock.nftRules[1000])
	assert.Equal(t, []string{"alice"}, q.removed)
	assert.Contains(t, mock.actions, "delete-user:alice")
}
