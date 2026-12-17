package files

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Re-execute the actual worker dispatch with a diagnostic on stderr, so the
// process transport is tested separately from the JSON result on stdout.
// PHPANEL_FILE_WORKER_PIDFILE makes the worker record its pid, so a test can
// check that the process was reaped. PHPANEL_FILE_WORKER_STDERR_BYTES floods
// stderr before the operation runs. PHPANEL_FILE_WORKER_READY names a FIFO
// the worker announces itself on, and PHPANEL_FILE_WORKER_STALL keeps it from
// ever starting the operation. PHPANEL_FILE_WORKER_ORPHAN_PIDFILE makes it
// leave behind a child that holds its stdout and stderr, and record the
// child's pid there. PHPANEL_FILE_WORKER_REPLY_FILE names a file the
// worker writes to stdout instead of running the operation, to stand in for a
// worker that answers anything at all. PHPANEL_FILE_WORKER_PEAK_FILE receives
// the worker's peak memory in bytes once the operation ended.
func TestMain(m *testing.M) {
	// The worker starts with a fixed environment; let these test switches
	// through to it.
	workerEnvKeys = append(workerEnvKeys, "PHPANEL_FILE_WORKER_TEST", "PHPANEL_FILE_WORKER_PIDFILE",
		"PHPANEL_FILE_WORKER_STDERR_BYTES", "PHPANEL_FILE_WORKER_READY", "PHPANEL_FILE_WORKER_STALL",
		"PHPANEL_FILE_WORKER_ORPHAN_PIDFILE", "PHPANEL_FILE_WORKER_REPLY_FILE", "PHPANEL_FILE_WORKER_PEAK_FILE")
	if os.Getenv("PHPANEL_FILE_WORKER_TEST") != "1" {
		os.Exit(m.Run())
	}
	flags := flag.NewFlagSet("file-worker-test", flag.ExitOnError)
	op := flags.String("file-op", "", "")
	base := flags.String("file-base-dir", "", "")
	path := flags.String("file-path", "", "")
	source := flags.String("file-source", "", "")
	dest := flags.String("file-destination", "", "")
	mode := flags.Uint("file-mode", 0, "")
	offset := flags.Int("file-offset", 0, "")
	limit := flags.Int("file-limit", 0, "")
	hideHidden := flags.String("file-hide-hidden", "false", "")
	if err := flags.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	hide, err := strconv.ParseBool(*hideHidden)
	if err != nil {
		os.Exit(2)
	}
	if pidFile := os.Getenv("PHPANEL_FILE_WORKER_PIDFILE"); pidFile != "" {
		if err := os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
			os.Exit(2)
		}
	}
	if flood := os.Getenv("PHPANEL_FILE_WORKER_STDERR_BYTES"); flood != "" {
		n, err := strconv.Atoi(flood)
		if err != nil {
			os.Exit(2)
		}
		if _, err := io.WriteString(os.Stderr, strings.Repeat("e", n)+"\n"); err != nil {
			os.Exit(2)
		}
	}
	if _, err := io.WriteString(os.Stderr, "worker diagnostic\n"); err != nil {
		os.Exit(2)
	}
	if orphan := os.Getenv("PHPANEL_FILE_WORKER_ORPHAN_PIDFILE"); orphan != "" {
		// A child that outlives the worker and keeps its stdout and stderr.
		child := exec.Command("sleep", "3600")
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		if err := child.Start(); err != nil {
			os.Exit(2)
		}
		if err := os.WriteFile(orphan, []byte(strconv.Itoa(child.Process.Pid)), 0o600); err != nil {
			os.Exit(2)
		}
	}
	if ready := os.Getenv("PHPANEL_FILE_WORKER_READY"); ready != "" {
		// A FIFO: the open blocks until the test is listening.
		if err := os.WriteFile(ready, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
			os.Exit(2)
		}
	}
	if os.Getenv("PHPANEL_FILE_WORKER_STALL") == "1" {
		// A worker that never reads its input and never exits by itself.
		time.Sleep(time.Hour)
	}
	if reply := os.Getenv("PHPANEL_FILE_WORKER_REPLY_FILE"); reply != "" {
		body, err := os.ReadFile(reply)
		if err != nil {
			os.Exit(2)
		}
		if _, err := os.Stdout.Write(body); err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}
	err = RunWorker(os.Stdin, os.Stdout, *op, *base, *path, *source, *dest, os.FileMode(*mode), "", "", *offset, *limit, hide)
	if peakFile := os.Getenv("PHPANEL_FILE_WORKER_PEAK_FILE"); peakFile != "" {
		peak, peakErr := peakMemory()
		if peakErr != nil || os.WriteFile(peakFile, []byte(strconv.FormatUint(peak, 10)), 0o600) != nil {
			os.Exit(2)
		}
	}
	if err != nil {
		if _, writeErr := io.WriteString(os.Stderr, err.Error()+"\n"); writeErr != nil {
			os.Exit(2)
		}
		os.Exit(1)
	}
	os.Exit(0)
}

// peakMemory returns the most memory this process had resident, in bytes.
func peakMemory() (uint64, error) {
	if runtime.GOOS != "linux" {
		var ru syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
			return 0, err
		}
		// Bytes on darwin.
		return uint64(ru.Maxrss), nil
	}
	// ru_maxrss of a process started by a larger one is the larger one's.
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, err
	}
	_, rest, ok := strings.Cut(string(status), "VmHWM:")
	if !ok {
		return 0, errors.New("no VmHWM in /proc/self/status")
	}
	kib, _, _ := strings.Cut(strings.TrimSpace(rest), " ")
	n, err := strconv.ParseUint(kib, 10, 64)
	return n << 10, err
}

func TestWorkerClientExtractCpanelDocroot(t *testing.T) {
	t.Setenv("PHPANEL_FILE_WORKER_TEST", "1")
	// A root test runner must let the dropped child traverse to its binary
	// and home; t.TempDir's parent is private to the test runner.
	base, err := os.MkdirTemp("", "phpanel-worker-test-*")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(base)) })
	require.NoError(t, os.Chmod(base, 0o755))
	executable, err := os.Executable()
	require.NoError(t, err)
	body, err := os.ReadFile(executable)
	require.NoError(t, err)
	worker := &WorkerClient{executable: filepath.Join(base, "worker")}
	require.NoError(t, os.WriteFile(worker.executable, body, 0o755))

	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "homedir/public_html/index.php", Mode: 0o400, Size: 2}))
	_, err = tw.Write([]byte("ok"))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())

	for _, tc := range []struct {
		name, prefix string
		wantError    bool
	}{
		{"success with stderr", "homedir/public_html", false},
		{"failure with stderr", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := filepath.Join(base, tc.name)
			require.NoError(t, os.Mkdir(home, 0o755))
			tenant := &TenantInfo{HomeDir: home, UID: os.Geteuid(), GID: os.Getegid()}
			if os.Geteuid() == 0 {
				tenant.UID, tenant.GID = 65534, 65534
				require.NoError(t, os.Chown(home, tenant.UID, tenant.GID))
			}
			for attempt := range 2 {
				n, err := worker.ExtractCpanelDocroot(t.Context(), tenant, bytes.NewReader(archive.Bytes()), tc.prefix, "public_html")
				if tc.wantError {
					require.Error(t, err)
					assert.Contains(t, err.Error(), "document root needs an archive prefix")
					assert.Contains(t, err.Error(), "worker diagnostic")
					break
				}
				require.NoError(t, err, "attempt %d must succeed, including a retry over a read-only file", attempt)
				assert.Equal(t, 1, n)
				got, err := os.ReadFile(filepath.Join(home, "public_html", "index.php"))
				require.NoError(t, err)
				assert.Equal(t, "ok", string(got))
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = worker.ExtractCpanelDocroot(ctx, &TenantInfo{HomeDir: base, UID: 65534, GID: 65534}, bytes.NewReader(archive.Bytes()), "homedir/public_html", "public_html")
	require.ErrorIs(t, err, context.Canceled)
}

// The worker runs as the tenant, whose own processes can read its
// environment, so it starts with a fixed environment rather than the agent's.
func TestWorkerCommandStartsWithMinimalEnvironment(t *testing.T) {
	t.Setenv("PHPANEL_TEST_AGENT_SECRET", "agent-only-value")
	t.Setenv("LANG", "C.UTF-8")
	tenant := &TenantInfo{HomeDir: t.TempDir(), UID: os.Geteuid(), GID: os.Getegid()}
	if os.Geteuid() == 0 {
		tenant.UID, tenant.GID = 65534, 65534
	}
	cmd, err := (&WorkerClient{executable: "/bin/true"}).command(t.Context(), tenant, "browse")
	require.NoError(t, err)
	require.NotNil(t, cmd.Env, "a nil environment inherits the agent's")
	assert.Contains(t, cmd.Env, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	assert.Contains(t, cmd.Env, "LANG=C.UTF-8")
	for _, kv := range cmd.Env {
		assert.NotContains(t, kv, "agent-only-value")
	}
}
