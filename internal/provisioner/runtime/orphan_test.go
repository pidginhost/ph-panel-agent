//go:build linux

package runtime

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A helper process gives procfs the exact argv of the previous agent's
// launch. A shell wrapper would put -c and the script before --config.
func TestMain(m *testing.M) {
	if os.Getenv("PHPANEL_TEST_ORPHAN_CHILD") == "1" {
		child := exec.Command("/bin/sleep", "300")
		if err := child.Start(); err != nil {
			os.Exit(1)
		}
		if _, err := fmt.Fprintln(os.Stdout, child.Process.Pid); err != nil {
			os.Exit(1)
		}
		if err := child.Wait(); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func leftover(t *testing.T, argv0 string, args ...string) (*exec.Cmd, []int) {
	t.Helper()
	return leftoverWithFiles(t, nil, argv0, args...)
}

func leftoverWithFiles(t *testing.T, files []*os.File, argv0 string, args ...string) (*exec.Cmd, []int) {
	t.Helper()
	pidFile := filepath.Join(t.TempDir(), "child")
	out, err := os.Create(pidFile)
	require.NoError(t, err)
	defer out.Close()
	binary, err := os.Executable()
	require.NoError(t, err)
	cmd := &exec.Cmd{
		Path:       binary,
		Args:       append([]string{argv0}, args...),
		Env:        []string{"PHPANEL_TEST_ORPHAN_CHILD=1"},
		Stdout:     out,
		ExtraFiles: files,
		// The test may only ever signal processes it started.
		SysProcAttr: &syscall.SysProcAttr{Setpgid: true},
	}
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
	})
	var child int
	require.Eventually(t, func() bool {
		raw, err := os.ReadFile(pidFile)
		if err != nil {
			return false
		}
		child, err = strconv.Atoi(strings.TrimSpace(string(raw)))
		return err == nil
	}, 5*time.Second, 5*time.Millisecond)
	return cmd, []int{cmd.Process.Pid, child}
}

func alive(pid int) bool {
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	return err == nil && !strings.Contains(string(status), "State:\tZ")
}

// Only the previous copy of the pool being started may be killed: not another
// pool of the account, not its cron jobs, and nothing outside its cgroup.
func TestSupervisorReapsOnlyItsPreviousRuntime(t *testing.T) {
	user := fmt.Sprintf("orphan%d", os.Getpid())
	configDir := "/etc/phpanel/runtime/" + user
	jail := configDir + "/nsjail.cfg"

	_, runtimePIDs := leftover(t, "nsjail", "--config", jail, "--", "/usr/bin/node", "app.js")
	_, siblingPIDs := leftover(t, "nsjail", "--config", configDir+"/nsjail-php-8.4.cfg", "--", "/usr/sbin/php-fpm8.4")
	_, cronPIDs := leftover(t, "/bin/sh", "backup", "--config", jail, "--", "/usr/bin/node", "app.js")
	_, databasePIDs := leftover(t, "/usr/lib/postgresql/18/bin/postgres", "-c", "config_file=/etc/postgresql/18/main/"+user+".conf")
	_, outsidePIDs := leftover(t, "nsjail", "--config", jail, "--", "/usr/bin/node", "app.js")

	cgroup := t.TempDir()
	var procs strings.Builder
	for _, pids := range [][]int{runtimePIDs, siblingPIDs, cronPIDs} {
		for _, pid := range pids {
			fmt.Fprintln(&procs, pid)
		}
	}
	require.NoError(t, os.WriteFile(filepath.Join(cgroup, "cgroup.procs"), []byte(procs.String()), 0o600))

	launcher := NewFakeLauncher()
	launcher.SetSandboxed(true)
	sv := NewSupervisor(launcher, nil, "t1", user, "node", "22", LaunchRequest{
		Command:   []string{jail, "/usr/bin/node", "app.js"},
		CgroupDir: cgroup,
	})
	done := make(chan error, 1)
	go func() { done <- sv.Start(context.Background()) }()
	<-sv.Started()
	require.NoError(t, sv.Stop())
	require.NoError(t, <-done)

	assert.Eventually(t, func() bool { return !alive(runtimePIDs[0]) && !alive(runtimePIDs[1]) },
		5*time.Second, 5*time.Millisecond, "the previous runtime and its children must stop")
	for name, pids := range map[string][]int{
		"another pool of the account": siblingPIDs, "a cron job": cronPIDs,
		"the node's database": databasePIDs, "a process outside the account's cgroup": outsidePIDs,
	} {
		assert.True(t, alive(pids[0]) && alive(pids[1]), "%s must keep running", name)
	}
}

func TestLaunchedAs(t *testing.T) {
	const conf = "/etc/phpanel/runtime/alice/alice.conf"
	php := &Supervisor{
		launcher:     NewDirectLauncher(),
		req:          LaunchRequest{Command: []string{"/usr/sbin/php-fpm8.3", "--fpm-config", conf}},
		orphanTitles: phpPoolTitles("alice", conf),
	}
	for argv, want := range map[string]bool{
		"php-fpm: master process (" + conf + ")":                             true,
		"php-fpm: pool alice|extra":                                          false,
		"php-fpm: pool alice":                                                true,
		"/usr/sbin/php-fpm8.3|--fpm-config|" + conf:                          true,
		"php-fpm: pool alice.php-8.4":                                        false,
		"php-fpm: pool alice2":                                               false,
		"php-fpm: master process (/etc/phpanel/runtime/alice/php-8.4.conf)":  false,
		"/usr/bin/php|" + conf:                                               false,
		"nsjail|--config|/etc/phpanel/runtime/alice/nsjail.cfg|--|/bin/true": false,
		"": false,
	} {
		assert.Equal(t, want, php.launchedAs(strings.Split(argv, "|")), argv)
	}
}

func TestJailLaunchMatchesOnlyThePool(t *testing.T) {
	const jail = "/etc/phpanel/runtime/alice/nsjail.cfg"
	sv := &Supervisor{launcher: NewNsjailLauncher(), req: LaunchRequest{Command: []string{jail, "/usr/bin/node", "app.js"}}}
	for cmd, want := range map[string]bool{
		"nsjail --config " + jail + " -- /usr/bin/node app.js":                     true,
		"/usr/bin/nsjail --config " + jail + " --log_fd 4 -- /usr/bin/node app.js": true,
		"other --config " + jail + " -- /usr/bin/node app.js":                      false,
		"nsjail --config " + jail + " -- /bin/other":                               false,
		"nsjail --config " + jail:                                                  false,
		"nsjail -- /bin/other --config " + jail:                                    false,
	} {
		assert.Equal(t, want, sv.launchedAs(strings.Fields(cmd)), cmd)
	}
}

func TestDirectOrphansFollowInheritedListener(t *testing.T) {
	base := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(base, "alice"), 0o710))
	path := filepath.Join(base, "alice", "alice.sock")
	bind := func() *os.File {
		listener, err := openPoolListener(base, "alice", path, os.Getegid())
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, listener.Close()) })
		return listener.file
	}
	old := bind()
	var procs strings.Builder
	var stale []int
	for _, title := range []string{"gunicorn: master [app]", "php-fpm: pool alice", "php-fpm: master process (/conf/alice.conf)", "node"} {
		_, pids := leftoverWithFiles(t, []*os.File{old}, title)
		stale = append(stale, pids...)
	}
	_, cron := leftover(t, "node", "app.js")
	for _, pid := range append(stale, cron...) {
		fmt.Fprintln(&procs, pid)
	}
	require.NoError(t, os.WriteFile(filepath.Join(base, "cgroup.procs"), []byte(procs.String()), 0o600))
	sv := NewSupervisor(NewDirectLauncher(), nil, "a", "alice", "node", "22", LaunchRequest{
		Command: []string{"node", "app.js"}, CgroupDir: base, ExtraFiles: []*os.File{bind()},
	})
	require.NoError(t, sv.killOrphans())
	assert.Eventually(t, func() bool {
		for _, pid := range stale {
			if alive(pid) {
				return false
			}
		}
		return true
	}, 2*time.Second, 5*time.Millisecond)
	assert.True(t, alive(cron[0]) && alive(cron[1]))
}

func TestSupervisorRefusesDuplicateWhenReapingFails(t *testing.T) {
	group := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(group, "cgroup.procs"), 0o700))
	launcher := NewFakeLauncher()
	sv := NewSupervisor(launcher, nil, "t", "alice", "node", "22", LaunchRequest{CgroupDir: group, Command: []string{"node", "app.js"}})
	done := make(chan error, 1)
	go func() { done <- sv.Start(t.Context()) }()
	<-sv.Started()
	require.NoError(t, sv.Stop())
	require.ErrorContains(t, <-done, "cgroup.procs")
	assert.Zero(t, launcher.Launches())
}
