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

// leftover starts a shell with argv0 and args as its command line, one child
// below it, and returns both pids.
func leftover(t *testing.T, argv0 string, args ...string) (*exec.Cmd, []int) {
	t.Helper()
	pidFile := filepath.Join(t.TempDir(), "child")
	cmd := &exec.Cmd{
		Path: "/bin/sh",
		Args: append([]string{argv0, "-c", "sleep 300 & echo $! > " + pidFile + "; wait"}, args...),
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
	_, cronPIDs := leftover(t, "/bin/sh", "/usr/bin/node", "app.js")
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
