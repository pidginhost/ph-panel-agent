package runtime

import (
	"bufio"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// killOrphans stops the copy of this runtime an earlier agent process left
// behind. Runtimes outlive the agent: their cgroup is not the unit's. Only
// members of the tenant's cgroup are considered, so no command line can point
// it at a host service or another account. The cgroup also holds the tenant's
// other pools and cron jobs, so of those members only this pool's own launch,
// or a process below it, is killed.
func (s *Supervisor) killOrphans() error {
	if s.req.CgroupDir == "" {
		return nil
	}
	return s.reapMembers(filepath.Join(s.req.CgroupDir, "cgroup.procs"))
}

func readMembers(path string) (map[int]bool, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- control file of an agent-managed cgroup
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	pids := make(map[int]bool)
	for _, field := range strings.Fields(string(raw)) {
		if pid, err := strconv.Atoi(field); err == nil && pid > 1 && pid != os.Getpid() {
			pids[pid] = true
		}
	}
	return pids, nil
}

func (s *Supervisor) reapMembers(path string) (retErr error) {
	pids, err := readMembers(path)
	if err != nil || len(pids) == 0 {
		return err
	}
	// Node and gunicorn can change argv. A cron job can also have the
	// same command. Identify socket runtimes by the inherited listener.
	var sockets map[string]bool
	if len(s.req.ExtraFiles) > 0 {
		sockets, err = poolListeners(s.req.ExtraFiles[0].Name())
		if err != nil {
			return err
		}
	}
	type member struct {
		proc   *os.Process
		parent int
		orphan bool
	}
	members := make(map[int]member)
	for pid := range pids {
		proc, err := os.FindProcess(pid)
		if err != nil {
			return err
		}
		defer func() { retErr = errors.Join(retErr, proc.Release()) }()
		// FindProcess may fall back to numeric signals when pidfds are
		// unavailable. Never signal a PID that could have been reused.
		if err := proc.WithHandle(func(uintptr) {}); err != nil {
			if errors.Is(err, os.ErrProcessDone) {
				continue
			}
			return fmt.Errorf("pin process %d: %w", pid, err)
		}
		argv, parent, err := readProcess(pid)
		if processGone(err) {
			continue
		}
		if err != nil {
			return err
		}
		match, err := s.poolProcess(pid, argv, sockets)
		if processGone(err) {
			continue
		}
		if err != nil {
			return err
		}
		members[pid] = member{proc, parent, match}
	}
	// A pid may have been recycled between reading cgroup.procs and
	// opening its pidfd. Recheck membership with all the handles pinned.
	current, err := readMembers(path)
	if err != nil {
		return err
	}
	for pid, m := range members {
		ancestor := pid
		// Parent links are sampled at different times. Bound the walk
		// even if churn has produced an inconsistent graph.
		for range len(members) {
			a, ok := members[ancestor]
			if !ok || !current[ancestor] {
				break
			}
			if a.orphan {
				slog.Info("stopping leftover runtime process", "tenant", s.username, "runtime", s.runtimeName, "pid", pid)
				if err := m.proc.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
					return fmt.Errorf("stop leftover process %d: %w", pid, err)
				}
				break
			}
			ancestor = a.parent
		}
	}
	return nil
}

func processGone(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

func (s *Supervisor) poolProcess(pid int, argv []string, sockets map[string]bool) (bool, error) {
	if sockets == nil {
		return s.launchedAs(argv), nil
	}
	// A jail monitor can close its copy after passing the listener.
	// Only the agent's own uid launches that monitor.
	if s.launcher.Sandboxed() && s.jailLaunch(argv) {
		info, err := os.Stat(filepath.Join("/proc", strconv.Itoa(pid)))
		if err != nil {
			return false, err
		}
		uid, err := fileOwnerUID(info)
		if err != nil || uid == os.Geteuid() {
			return err == nil, err
		}
	}
	return holdsListener(pid, sockets)
}

// Linux retains the bind address after unlink. bindInDir uses a directory
// descriptor whose number varies across launches. Match the exact pool
// basename and only listening streams in the agent's network namespace.
func poolListeners(path string) (map[string]bool, error) {
	f, err := os.Open("/proc/net/unix")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sockets := make(map[string]bool)
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		fields := strings.Fields(scan.Text())
		if len(fields) != 8 || fields[3] != "00010000" || fields[4] != "0001" {
			continue
		}
		addr := fields[7]
		fd, ok := strings.CutPrefix(filepath.Dir(addr), "/proc/self/fd/")
		if !ok || filepath.Base(addr) != filepath.Base(path) {
			continue
		}
		if _, err := strconv.ParseUint(fd, 10, 32); err == nil {
			sockets["socket:["+fields[6]+"]"] = true
		}
	}
	return sockets, scan.Err()
}

func holdsListener(pid int, sockets map[string]bool) (bool, error) {
	dir := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		target, err := os.Readlink(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		if !sockets[target] {
			continue
		}
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		// A descriptor can be reused between Readlink and Stat. Verify
		// both ownership and the socket inode from the same observation.
		st, ok := info.Sys().(*syscall.Stat_t)
		if ok && info.Mode().Type() == os.ModeSocket && int(st.Uid) == os.Geteuid() && sockets[fmt.Sprintf("socket:[%d]", st.Ino)] {
			return true, nil
		}
	}
	return false, nil
}

// launchedAs reports whether argv is the command line of this pool's runtime:
// nsjail with the pool's jail config, the direct launch command, or one of the
// titles php-fpm gives its processes.
func (s *Supervisor) launchedAs(argv []string) bool {
	if len(argv) == 0 || len(s.req.Command) == 0 {
		return false
	}
	if len(argv) == 1 && slices.Contains(s.orphanTitles, strings.TrimRight(argv[0], " ")) {
		return true
	}
	if !s.launcher.Sandboxed() {
		return slices.Equal(argv, s.req.Command)
	}
	return s.jailLaunch(argv)
}

func (s *Supervisor) jailLaunch(argv []string) bool {
	if len(argv) < 5 || len(s.req.Command) < 2 || filepath.Base(argv[0]) != "nsjail" || argv[1] != "--config" || argv[2] != s.req.Command[0] {
		return false
	}
	args := argv[3:]
	// The previous launcher had no separate journal descriptor.
	if len(args) >= 2 && args[0] == "--log_fd" && args[1] == "4" {
		args = args[2:]
	}
	return len(args) > 0 && args[0] == "--" && slices.Equal(args[1:], s.req.Command[1:])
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
