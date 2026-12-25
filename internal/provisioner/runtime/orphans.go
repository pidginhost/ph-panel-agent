package runtime

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// killOrphans stops the copy of this runtime an earlier agent process left
// behind. Runtimes outlive the agent: their cgroup is not the unit's. Only
// members of the tenant's cgroup are considered, so no command line can point
// it at a host service or another account. The cgroup also holds the tenant's
// other pools and cron jobs, so of those members only this pool's own launch,
// or a process below it, is killed.
func (s *Supervisor) killOrphans() {
	if s.req.CgroupDir == "" {
		return
	}
	raw, err := os.ReadFile(filepath.Join(s.req.CgroupDir, "cgroup.procs")) // #nosec G304 -- control file of an agent-managed cgroup
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			slog.Warn("list leftover runtime processes", "tenant", s.username, "error", err)
		}
		return
	}

	type member struct {
		proc   *os.Process
		parent int
		orphan bool
	}
	members := make(map[int]*member)
	for _, field := range strings.Fields(string(raw)) {
		pid, err := strconv.Atoi(field)
		if err != nil || pid <= 1 {
			continue
		}
		// The handle comes before the command line: if the process exits in
		// between, the kill below cannot reach another one with its pid.
		proc, err := os.FindProcess(pid)
		if err != nil {
			continue
		}
		defer func() { _ = proc.Release() }()
		argv, parent, err := readProcess(pid)
		if err != nil {
			continue // it exited
		}
		members[pid] = &member{proc: proc, parent: parent, orphan: s.launchedAs(argv)}
	}
	for pid := range members {
		orphan := false
		for m := members[pid]; m != nil && !orphan; m = members[m.parent] {
			orphan = m.orphan
		}
		if !orphan {
			continue
		}
		slog.Info("stopping leftover runtime process", "tenant", s.username, "runtime", s.runtimeName, "pid", pid)
		if err := members[pid].proc.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			slog.Warn("stop leftover runtime process", "tenant", s.username, "pid", pid, "error", err)
		}
	}
}

// launchedAs reports whether argv is the command line of this pool's runtime:
// nsjail with the pool's jail config, the direct launch command, or one of the
// titles php-fpm gives its processes.
func (s *Supervisor) launchedAs(argv []string) bool {
	if len(argv) == 0 || len(s.req.Command) == 0 {
		return false
	}
	if slices.Contains(s.orphanTitles, argv[0]) {
		return true
	}
	if !s.launcher.Sandboxed() {
		return slices.Equal(argv, s.req.Command)
	}
	i := slices.Index(argv, "--config")
	return i >= 0 && i+1 < len(argv) && argv[i+1] == s.req.Command[0]
}

// readProcess returns a process's command line and parent pid.
func readProcess(pid int) (argv []string, parent int, err error) {
	dir := filepath.Join("/proc", strconv.Itoa(pid))
	cmdline, err := os.ReadFile(filepath.Join(dir, "cmdline")) // #nosec G304 -- procfs path built from a numeric pid
	if err != nil {
		return nil, 0, err
	}
	stat, err := os.ReadFile(filepath.Join(dir, "stat")) // #nosec G304 -- procfs path built from a numeric pid
	if err != nil {
		return nil, 0, err
	}
	// "pid (name) state ppid ...": the name may hold spaces and parentheses.
	_, after, found := strings.Cut(string(stat[max(0, strings.LastIndex(string(stat), ")")):]), " ")
	fields := strings.Fields(after)
	if !found || len(fields) < 2 {
		return nil, 0, errors.New("malformed process status")
	}
	if parent, err = strconv.Atoi(fields[1]); err != nil {
		return nil, 0, err
	}
	return strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00"), parent, nil
}

// phpPoolTitles returns the process titles of one php-fpm pool. A worker can
// outlive its master, and its title names only the pool.
func phpPoolTitles(poolName, confPath string) []string {
	return []string{
		"php-fpm: master process (" + confPath + ")",
		"php-fpm: pool " + poolName,
	}
}
