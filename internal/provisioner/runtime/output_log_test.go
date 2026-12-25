package runtime

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
)

func outputHome(t *testing.T) (home string, output *RuntimeOutput) {
	t.Helper()
	home = t.TempDir()
	logs := filepath.Join(home, "logs")
	require.NoError(t, os.Mkdir(logs, 0o750))
	owner := tenantcmd.Credential{UID: os.Geteuid(), GID: os.Getegid()}
	if owner.UID == 0 {
		// A root agent launches only as a tenant, who must reach the home.
		require.NoError(t, os.Chmod(filepath.Dir(home), 0o755)) // #nosec G302 -- test directory
		owner = tenantcmd.Credential{UID: 65534, GID: 65534}
		require.NoError(t, os.Chown(home, owner.UID, owner.GID))
		require.NoError(t, os.Chown(logs, owner.UID, owner.GID))
	}
	return home, &RuntimeOutput{HomeDir: home, Owner: owner}
}

func TestRuntimeOutputGoesToTenantLog(t *testing.T) {
	home, output := outputHome(t)
	for range 2 {
		proc, err := NewDirectLauncher().Start(t.Context(), LaunchRequest{
			Command: []string{"/bin/sh", "-c", "echo out; echo err >&2"}, Dir: home, Output: output,
			Tenant: &output.Owner,
		})
		require.NoError(t, err)
		require.NoError(t, proc.Wait())
	}
	got, err := os.ReadFile(provisioner.RuntimeLogPath(home))
	require.NoError(t, err)
	assert.Equal(t, "out\nerr\nout\nerr\n", string(got), "a restart appends")
	info, err := os.Stat(provisioner.RuntimeLogPath(home))
	require.NoError(t, err)
	assert.Zero(t, info.Mode().Perm()&0o007, "other accounts must not read the log")
	assert.EqualValues(t, output.Owner.UID, info.Sys().(*syscall.Stat_t).Uid, "the output counts against the tenant's quota")
}

// The tenant controls the log's name. Whatever it plants there, nothing
// outside the home is written, and the runtime still starts.
func TestRuntimeOutputNeverFollowsTenantLinks(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside")
	require.NoError(t, os.WriteFile(outside, []byte("keep"), 0o600))
	for name, plant := range map[string]func(t *testing.T, home string){
		"hard link": func(t *testing.T, home string) {
			require.NoError(t, os.Link(outside, provisioner.RuntimeLogPath(home)))
		},
		"linked file": func(t *testing.T, home string) {
			require.NoError(t, os.Symlink(outside, provisioner.RuntimeLogPath(home)))
		},
		"linked directory": func(t *testing.T, home string) {
			require.NoError(t, os.Remove(filepath.Join(home, "logs")))
			require.NoError(t, os.Symlink(filepath.Dir(outside), filepath.Join(home, "logs")))
		},
		"missing directory": func(t *testing.T, home string) {
			require.NoError(t, os.Remove(filepath.Join(home, "logs")))
		},
	} {
		t.Run(name, func(t *testing.T) {
			home, output := outputHome(t)
			plant(t, home)
			proc, err := NewDirectLauncher().Start(t.Context(), LaunchRequest{
				Command: []string{"/bin/sh", "-c", "echo out; touch ran"}, Dir: home, Output: output,
				Tenant: &output.Owner,
			})
			require.NoError(t, err)
			require.NoError(t, proc.Wait())
			assert.FileExists(t, filepath.Join(home, "ran"))
			got, err := os.ReadFile(outside)
			require.NoError(t, err)
			assert.Equal(t, "keep", string(got))
			assert.NoFileExists(t, filepath.Join(filepath.Dir(outside), filepath.Base(provisioner.RuntimeLogPath(home))))
		})
	}
}

// nsjail's own messages stay with the agent, so an operator still sees why a
// jail did not start.
func TestNsjailLogsApartFromRuntimeOutput(t *testing.T) {
	home, output := outputHome(t)
	args := filepath.Join(t.TempDir(), "args")
	nsjail := filepath.Join(t.TempDir(), "nsjail")
	require.NoError(t, os.WriteFile(nsjail, []byte("#!/bin/sh\necho \"$@\" > "+args+"\nreadlink /proc/self/fd/4 >> "+args+"\necho app\n"), 0o700)) // #nosec G306 -- test script
	listener, err := os.Open(os.DevNull)
	require.NoError(t, err)
	defer listener.Close()

	proc, err := (&NsjailLauncher{nsjailBinary: nsjail}).Start(t.Context(), LaunchRequest{
		Command: []string{"/jail.cfg", "/usr/bin/node", "app.js"}, Dir: home, Output: output,
		ExtraFiles: []*os.File{listener},
	})
	require.NoError(t, err)
	require.NoError(t, proc.Wait())
	got, err := os.ReadFile(provisioner.RuntimeLogPath(home))
	require.NoError(t, err)
	assert.Equal(t, "app\n", string(got))
	seen, err := os.ReadFile(args)
	require.NoError(t, err)
	agentLog, err := os.Readlink("/proc/self/fd/2")
	require.NoError(t, err)
	assert.Equal(t, "--config /jail.cfg --log_fd 4 -- /usr/bin/node app.js\n"+agentLog+"\n", string(seen))
}

func TestRuntimeLogKeepsAppendingThroughRotation(t *testing.T) {
	home, output := outputHome(t)
	f, err := output.open()
	require.NoError(t, err)
	defer f.Close()
	_, err = f.WriteString("before")
	require.NoError(t, err)
	path := provisioner.RuntimeLogPath(home)
	require.NoError(t, os.Truncate(path, 0))
	_, err = f.WriteString("after")
	require.NoError(t, err)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "after", string(got))
}

func TestRuntimeOutputIsPartOfLaunch(t *testing.T) {
	_, output := outputHome(t)
	req := LaunchRequest{Output: output}
	assert.False(t, launchRequestEqual(req, LaunchRequest{}))
	other := *output
	assert.True(t, launchRequestEqual(req, LaunchRequest{Output: &other}))
	other.HomeDir = t.TempDir()
	assert.False(t, launchRequestEqual(req, LaunchRequest{Output: &other}))
	other = *output
	other.Owner.UID++
	assert.False(t, launchRequestEqual(req, LaunchRequest{Output: &other}))
}
