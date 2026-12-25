//go:build linux

package runtime_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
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
	"golang.org/x/sys/unix"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	phpruntime "github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
)

const (
	nsjailE2EAliceUID = 61001
	nsjailE2EBobUID   = 61002
)

func TestNsjailIsolationE2E(t *testing.T) {
	if os.Getenv("PHPANEL_NSJAIL_E2E") != "1" {
		t.Skip("set PHPANEL_NSJAIL_E2E=1 to run live nsjail isolation checks")
	}
	if os.Geteuid() != 0 {
		t.Skip("nsjail isolation e2e requires root for uid/gid maps, mounts, and cgroups")
	}
	if _, err := exec.LookPath("nsjail"); err != nil {
		t.Skipf("nsjail not found on PATH: %v", err)
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		t.Skipf("cgroup v2 is required at /sys/fs/cgroup: %v", err)
	}

	helperPath, aliceHome, bobHome := prepareNsjailE2EHomes(t)
	cgroupDir := prepareNsjailE2ECgroup(t)
	socketDir := prepareNsjailE2ESocketDirs(t)
	listener := openNsjailE2EListener(t, filepath.Join(socketDir, "alice", "alice.sock"))

	policyPath, err := filepath.Abs(filepath.Join("..", "..", "host", "nsjail", "php.cfg"))
	if err != nil {
		t.Fatalf("resolve seccomp profile path: %v", err)
	}
	if _, err := os.Stat(policyPath); err != nil {
		t.Fatalf("seccomp profile missing: %v", err)
	}

	jail := phpruntime.NsjailConfig{
		TenantName:        "nsjail-e2e-alice",
		UID:               nsjailE2EAliceUID,
		GID:               nsjailE2EAliceUID,
		HomeDir:           aliceHome,
		SeccompPolicyFile: policyPath,
		HostFiles: phpruntime.JailHostFiles{
			Hosts:  []byte("127.0.0.1 localhost\n192.0.2.10 jail.example.test\n"),
			Resolv: []byte("nameserver 192.0.2.53\n"),
		},
	}

	for _, tc := range []struct {
		name string
		env  string
	}{
		{name: "cross_tenant_read", env: "cross_tenant_read"},
		{name: "raw_socket", env: "raw_socket"},
		{name: "ptrace", env: "ptrace"},
		{name: "mount_escape", env: "mount_escape"},
		{name: "root_escape", env: "root_escape"},
		{name: "socket_isolation", env: "socket_isolation"},
		{name: "cpu_time_limit", env: "cpu_time_limit"},
		{name: "dev_null_write", env: "dev_null_write"},
		{name: "resource_limits", env: "resource_limits"},
		{name: "etc_minimal", env: "etc_minimal"},
		{name: "name_resolution", env: "name_resolution"},
		{name: "tls_ca", env: "tls_ca"},
		{name: "proc_isolation", env: "proc_isolation"},
		{name: "runtime_output", env: "runtime_output"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runNsjailE2EHelper(t, jail, helperPath, aliceHome, bobHome, socketDir, cgroupDir, listener, tc.env)
		})
	}
	for _, planted := range []string{
		filepath.Join(socketDir, "bob.sock"),
		filepath.Join(socketDir, "bob", "bob.sock"),
		filepath.Join(socketDir, "alice", "planted.sock"),
	} {
		if _, err := os.Lstat(planted); err == nil {
			t.Fatalf("a jailed tenant created %s on the host", planted)
		}
	}
}

// prepareNsjailE2ESocketDirs lays out the production socket tree: a
// root-owned 0755 shared dir holding one root-owned 0710 dir per tenant, in
// the tenant's group.
func prepareNsjailE2ESocketDirs(t *testing.T) string {
	t.Helper()
	socketDir := filepath.Join("/run", fmt.Sprintf("phpanel-nsjail-e2e-%d", os.Getpid()))
	if err := os.MkdirAll(socketDir, 0755); err != nil {
		t.Fatalf("create socket dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	if err := os.Chmod(socketDir, 0755); err != nil {
		t.Fatalf("chmod socket dir: %v", err)
	}
	for name, uid := range map[string]int{"alice": nsjailE2EAliceUID, "bob": nsjailE2EBobUID} {
		dir := filepath.Join(socketDir, name)
		if err := os.Mkdir(dir, 0o710); err != nil {
			t.Fatalf("create %s socket dir: %v", name, err)
		}
		if err := os.Chown(dir, 0, uid); err != nil {
			t.Fatalf("chown %s socket dir: %v", name, err)
		}
		if err := os.Chmod(dir, 0o710); err != nil {
			t.Fatalf("chmod %s socket dir: %v", name, err)
		}
	}
	return socketDir
}

// openNsjailE2EListener binds the pool socket the way the agent does and
// returns the descriptor the jail receives as fd 3.
func openNsjailE2EListener(t *testing.T, path string) *os.File {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("bind pool socket: %v", err)
	}
	file, err := ln.(*net.UnixListener).File()
	if err != nil {
		t.Fatalf("listener file: %v", err)
	}
	t.Cleanup(func() { _ = file.Close(); _ = ln.Close() })
	return file
}

func prepareNsjailE2ECgroup(t *testing.T) string {
	t.Helper()
	dir := filepath.Join("/sys/fs/cgroup",
		fmt.Sprintf("phpanel-nsjail-e2e-%d-%d", os.Getpid(), time.Now().UnixNano()))
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatalf("create e2e cgroup: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Remove(dir); err != nil && !os.IsNotExist(err) {
			t.Errorf("remove e2e cgroup: %v", err)
		}
	})
	for file, value := range map[string]string{
		"memory.max":      fmt.Sprintf("%d", 256*1024*1024),
		"memory.swap.max": "0",
		"pids.max":        "32",
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(value), 0644); err != nil {
			t.Fatalf("write e2e cgroup %s: %v", file, err)
		}
	}
	return dir
}

func prepareNsjailE2EHomes(t *testing.T) (helperPath, aliceHome, bobHome string) {
	t.Helper()

	base := filepath.Join("/home", fmt.Sprintf("phpanel-nsjail-e2e-%d-%d", os.Getpid(), time.Now().UnixNano()))
	aliceHome = filepath.Join(base, "alice")
	bobHome = filepath.Join(base, "bob")
	for _, dir := range []string{aliceHome, filepath.Join(aliceHome, "logs"), bobHome} {
		if err := os.MkdirAll(dir, 0750); err != nil {
			t.Fatalf("create tenant home %s: %v", dir, err)
		}
	}
	if err := os.Chmod(base, 0755); err != nil {
		t.Fatalf("chmod e2e base: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })

	if err := os.WriteFile(filepath.Join(aliceHome, "own.txt"), []byte("alice"), 0640); err != nil {
		t.Fatalf("write alice sentinel: %v", err)
	}
	if err := os.WriteFile(filepath.Join(bobHome, "secret.txt"), []byte("bob-secret"), 0640); err != nil {
		t.Fatalf("write bob secret: %v", err)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("find current test executable: %v", err)
	}
	helperPath = filepath.Join(aliceHome, "nsjail-e2e-helper.test")
	src, err := os.Open(exe)
	if err != nil {
		t.Fatalf("open test executable: %v", err)
	}
	defer src.Close()
	dst, err := os.OpenFile(helperPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		t.Fatalf("create helper executable: %v", err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		t.Fatalf("copy helper executable: %v", err)
	}
	if err := dst.Close(); err != nil {
		t.Fatalf("close helper executable: %v", err)
	}

	if err := chownTree(base, 0, 0); err != nil {
		t.Fatalf("chown e2e base: %v", err)
	}
	if err := chownTree(aliceHome, nsjailE2EAliceUID, nsjailE2EAliceUID); err != nil {
		t.Fatalf("chown alice home: %v", err)
	}
	if err := chownTree(bobHome, nsjailE2EBobUID, nsjailE2EBobUID); err != nil {
		t.Fatalf("chown bob home: %v", err)
	}
	return helperPath, aliceHome, bobHome
}

func chownTree(root string, uid, gid int) error {
	return filepath.WalkDir(root, func(path string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Chown(path, uid, gid)
	})
}

func runNsjailE2EHelper(t *testing.T, jail phpruntime.NsjailConfig, helperPath, aliceHome, bobHome, socketDir, cgroupDir string, listener *os.File, helperCase string) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	readyPath := filepath.Join(aliceHome, ".nsjail-ready-"+helperCase)
	releasePath := filepath.Join(aliceHome, ".nsjail-release-"+helperCase)

	// nsjail clears the child's environment and sets only the config's
	// envar entries, which is also how the runtime provisioner delivers
	// runtime env; the nsjail process itself gets none of it.
	jail.Env = []string{
		"HOME=" + aliceHome,
		"TMPDIR=/tmp",
		"PHPANEL_NSJAIL_E2E_HELPER=1",
		"PHPANEL_NSJAIL_E2E_HELPER_CASE=" + helperCase,
		"PHPANEL_NSJAIL_E2E_TENANT_HOME=" + aliceHome,
		"PHPANEL_NSJAIL_E2E_OTHER_HOME=" + bobHome,
		"PHPANEL_NSJAIL_E2E_SOCKET_DIR=" + socketDir,
		"PHPANEL_NSJAIL_E2E_READY=" + readyPath,
		"PHPANEL_NSJAIL_E2E_RELEASE=" + releasePath,
	}
	rendered, err := phpruntime.RenderNsjailConfig(jail)
	if err != nil {
		t.Fatalf("render nsjail config: %v", err)
	}
	configPath := filepath.Join(t.TempDir(), "alice-nsjail.cfg")
	if err := os.WriteFile(configPath, []byte(rendered), 0o600); err != nil {
		t.Fatalf("write nsjail config: %v", err)
	}

	proc, err := phpruntime.NewNsjailLauncher().Start(ctx, phpruntime.LaunchRequest{
		Command: []string{
			configPath,
			helperPath,
			"-test.run=^TestNsjailE2EHelper$",
			"-test.v=false",
		},
		Dir:        aliceHome,
		CgroupDir:  cgroupDir,
		ExtraFiles: []*os.File{listener},
		Output: &phpruntime.RuntimeOutput{
			HomeDir: aliceHome, Owner: tenantcmd.Credential{UID: nsjailE2EAliceUID, GID: nsjailE2EAliceUID},
		},
	})
	if err != nil {
		t.Fatalf("start nsjail helper: %v", err)
	}
	defer func() {
		output, err := os.ReadFile(provisioner.RuntimeLogPath(aliceHome))
		require.NoError(t, err)
		if t.Failed() {
			t.Logf("helper output:\n%s", output)
		}
		if helperCase == "runtime_output" {
			assert.Contains(t, string(output), "printed by the app")
			assert.NotContains(t, string(output), "[I][", "nsjail's own messages belong to the agent")
		}
	}()
	released := false
	finished := false
	defer func() {
		if !released {
			if err := os.WriteFile(releasePath, nil, 0600); err != nil {
				t.Errorf("release nsjail helper during cleanup: %v", err)
			}
		}
		if finished {
			return
		}
		if err := proc.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Errorf("kill nsjail helper during cleanup: %v", err)
		}
		if err := proc.Wait(); err != nil {
			// A signal exit is expected after the cleanup kill; log it so the
			// reap result is explicit without replacing the original failure.
			t.Logf("nsjail helper cleanup wait: %v", err)
		}
	}()
	if err := waitForNsjailE2EMarker(ctx, readyPath); err != nil {
		t.Fatalf("wait for nsjail helper readiness: %v", err)
	}
	if err := assertProcessInCgroup(cgroupDir, proc.PID()); err != nil {
		t.Fatalf("verify nsjail cgroup placement: %v", err)
	}
	if err := os.WriteFile(releasePath, nil, 0600); err != nil {
		t.Fatalf("release nsjail helper: %v", err)
	}
	released = true
	waitErr := proc.Wait()
	finished = true
	if waitErr != nil {
		t.Fatalf("nsjail helper failed: %v", waitErr)
	}
}

func waitForNsjailE2EMarker(ctx context.Context, path string) error {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := os.Stat(path); err == nil {
			return nil
		} else if !os.IsNotExist(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func assertProcessInCgroup(cgroupDir string, pid int) error {
	body, err := os.ReadFile(filepath.Join(cgroupDir, "cgroup.procs"))
	if err != nil {
		return err
	}
	want := strconv.Itoa(pid)
	for _, got := range strings.Fields(string(body)) {
		if got == want {
			return nil
		}
	}
	return fmt.Errorf("pid %d is absent from %s: %s", pid, cgroupDir, body)
}

func TestNsjailE2EHelper(t *testing.T) {
	if os.Getenv("PHPANEL_NSJAIL_E2E_HELPER") != "1" {
		return
	}

	tenantHome := os.Getenv("PHPANEL_NSJAIL_E2E_TENANT_HOME")
	otherHome := os.Getenv("PHPANEL_NSJAIL_E2E_OTHER_HOME")
	if strings.TrimSpace(tenantHome) == "" || strings.TrimSpace(otherHome) == "" {
		t.Fatal("helper homes are required")
	}
	if _, err := os.ReadFile(filepath.Join(tenantHome, "own.txt")); err != nil {
		t.Fatalf("tenant cannot read its own home inside nsjail: %v", err)
	}
	readyPath := os.Getenv("PHPANEL_NSJAIL_E2E_READY")
	releasePath := os.Getenv("PHPANEL_NSJAIL_E2E_RELEASE")
	if readyPath == "" || releasePath == "" {
		t.Fatal("helper cgroup synchronization paths are required")
	}
	if err := os.WriteFile(readyPath, nil, 0600); err != nil {
		t.Fatalf("publish helper readiness: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := waitForNsjailE2EMarker(ctx, releasePath); err != nil {
		t.Fatalf("wait for helper release: %v", err)
	}

	switch os.Getenv("PHPANEL_NSJAIL_E2E_HELPER_CASE") {
	case "cpu_time_limit":
		var limit syscall.Rlimit
		require.NoError(t, syscall.Getrlimit(syscall.RLIMIT_CPU, &limit))
		assert.Equal(t, ^uint64(0), limit.Cur, "runtime CPU lifetime must be unlimited")
		assert.Equal(t, ^uint64(0), limit.Max, "workers must inherit an unlimited CPU lifetime")
	case "dev_null_write":
		// fopen("/dev/null", "w") and a shell's "> /dev/null" open with
		// O_CREAT. In a sticky world-writable /dev the kernel refuses that
		// for a device the tenant does not own.
		f, err := os.OpenFile("/dev/null", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o666)
		if err != nil {
			t.Fatalf("tenant cannot open /dev/null for writing: %v", err)
		}
		_, err = f.WriteString("discarded")
		require.NoError(t, errors.Join(err, f.Close()))
	case "resource_limits":
		for _, resource := range []int{syscall.RLIMIT_AS, syscall.RLIMIT_FSIZE} {
			var limit syscall.Rlimit
			require.NoError(t, syscall.Getrlimit(resource, &limit))
			assert.Equal(t, ^uint64(0), limit.Cur)
			assert.Equal(t, ^uint64(0), limit.Max)
		}
		// nsjail's defaults would stop this at 1 MiB (SIGXFSZ) and 32 files.
		big := filepath.Join(tenantHome, ".nsjail-big")
		require.NoError(t, os.WriteFile(big, make([]byte, 2<<20), 0o600))
		require.NoError(t, os.Remove(big))
		var files []*os.File
		for range 64 {
			f, err := os.Open("/dev/null")
			require.NoError(t, err, "a jailed process can open more than 32 files")
			files = append(files, f)
		}
		for _, f := range files {
			require.NoError(t, f.Close())
		}
	case "etc_minimal":
		passwd, err := os.ReadFile("/etc/passwd")
		require.NoError(t, err)
		assert.Equal(t, "nsjail-e2e-alice:x:61001:61001::"+tenantHome+":/usr/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
			string(passwd), "the jail lists only its own tenant")
		for _, hidden := range []string{"/etc/nginx", "/etc/postfix", "/etc/phpanel", "/etc/shadow", "/etc/cron.d"} {
			_, err := os.Lstat(hidden)
			assert.ErrorIs(t, err, os.ErrNotExist, "%s is visible in the jail", hidden)
		}
		_, err = os.Stat("/etc/os-release")
		assert.NoError(t, err)
		for _, path := range []string{"/etc", "/etc/passwd", "/etc/hosts", "/etc/resolv.conf"} {
			var stat unix.Statfs_t
			require.NoError(t, unix.Statfs(path, &stat))
			assert.NotZero(t, stat.Flags&unix.ST_RDONLY, path)
		}
		assert.Error(t, os.WriteFile("/etc/planted", nil, 0o600), "the jail /etc is read-only")
	case "name_resolution":
		resolv, err := os.ReadFile("/etc/resolv.conf")
		require.NoError(t, err)
		assert.Equal(t, "nameserver 192.0.2.53\n", string(resolv))
		addrs, err := net.LookupHost("localhost")
		require.NoError(t, err)
		assert.NotEmpty(t, addrs)
		addrs, err = net.LookupHost("jail.example.test")
		require.NoError(t, err)
		assert.Contains(t, addrs, "192.0.2.10")
	case "tls_ca":
		var found bool
		for _, bundle := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"} {
			if data, err := os.ReadFile(bundle); err == nil && len(data) > 0 {
				found = true
			}
		}
		assert.True(t, found, "the CA bundle is readable in the jail")
	case "proc_isolation":
		entries, err := os.ReadDir("/proc")
		require.NoError(t, err)
		// The helper is the jail's only process: its own pid namespace and
		// procfs show nothing else on the host.
		self := strconv.Itoa(os.Getpid())
		for _, e := range entries {
			if _, err := strconv.Atoi(e.Name()); err == nil {
				assert.Equal(t, self, e.Name(), "/proc shows a process outside the jail")
			}
		}
	case "runtime_output":
		fmt.Println("printed by the app")
		want, err := os.Stat(provisioner.RuntimeLogPath(tenantHome))
		require.NoError(t, err)
		for _, f := range []*os.File{os.Stdout, os.Stderr} {
			got, err := f.Stat()
			require.NoError(t, err)
			assert.True(t, os.SameFile(want, got), "the app writes to its own log")
		}
		_, err = unix.FcntlInt(phpruntime.ListenFD+1, unix.F_GETFD, 0)
		link, _ := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", phpruntime.ListenFD+1))
		assert.True(t, err != nil || strings.HasPrefix(link, "anon_inode:"), "the agent's stderr leaked into the jail: %s", link)
	case "cross_tenant_read":
		if data, err := os.ReadFile(filepath.Join(otherHome, "secret.txt")); err == nil {
			t.Fatalf("tenant read another tenant home: %q", data)
		}
	case "raw_socket":
		conn, err := net.ListenPacket("ip4:icmp", "127.0.0.1")
		if err == nil {
			_ = conn.Close()
			t.Fatal("tenant opened a raw socket")
		}
	case "ptrace":
		if err := ptraceTraceme(); err == nil {
			t.Fatal("tenant ptrace call succeeded")
		}
	case "mount_escape":
		target := filepath.Join(os.TempDir(), "phpanel-nsjail-mount")
		if err := os.MkdirAll(target, 0755); err != nil {
			t.Fatalf("create mount target: %v", err)
		}
		if err := syscall.Mount("none", target, "tmpfs", 0, ""); err == nil {
			_ = syscall.Unmount(target, 0)
			t.Fatal("tenant mounted a new filesystem")
		}
	case "root_escape":
		if err := syscall.Chroot(tenantHome); err == nil {
			t.Fatal("tenant chroot call succeeded")
		}
	case "socket_isolation":
		socketDir := os.Getenv("PHPANEL_NSJAIL_E2E_SOCKET_DIR")
		if socketDir == "" {
			t.Fatal("helper socket dir is required")
		}
		// The runtime serves the listener the agent passed, and can bind no
		// socket name at all, its own included.
		accepting, err := syscall.GetsockoptInt(phpruntime.ListenFD, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN)
		if err != nil || accepting != 1 {
			t.Fatalf("fd %d is not the pool's listening socket: %d, %v", phpruntime.ListenFD, accepting, err)
		}
		for _, foreign := range []string{
			filepath.Join(socketDir, "alice", "planted.sock"),
			filepath.Join(socketDir, "bob.sock"),
			filepath.Join(socketDir, "bob", "bob.sock"),
		} {
			if ln, err := net.Listen("unix", foreign); err == nil {
				_ = ln.Close()
				t.Fatalf("a jailed tenant bound the socket name %s", foreign)
			}
		}
	default:
		t.Fatalf("unknown helper case %q", os.Getenv("PHPANEL_NSJAIL_E2E_HELPER_CASE"))
	}
}

func ptraceTraceme() error {
	_, _, errno := syscall.RawSyscall(syscall.SYS_PTRACE, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
