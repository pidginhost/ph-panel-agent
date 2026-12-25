package files

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// workerHangBound separates a call that returned from one stuck on a pipe
// nobody services, which never returns on its own. It is generous because a
// -race run on a loaded CI runner can take seconds for a whole worker run.
const workerHangBound = 30 * time.Second

// workerTestEnv drives FileService against real worker processes: the test
// binary re-executed through TestMain, dropped to nobody under a root runner.
type workerTestEnv struct {
	service  *Service
	worker   *WorkerClient
	home     string
	tenantID string
	pidFile  string
}

func newWorkerTestEnv(t *testing.T) *workerTestEnv {
	t.Helper()
	t.Setenv("PHPANEL_FILE_WORKER_TEST", "1")
	// A root runner's dropped worker must traverse to its binary and home;
	// t.TempDir's parent is private to the test runner.
	base, err := os.MkdirTemp("", "phpanel-worker-lifecycle-*")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(base)) })
	require.NoError(t, os.Chmod(base, 0o755))

	executable, err := os.Executable()
	require.NoError(t, err)
	body, err := os.ReadFile(executable)
	require.NoError(t, err)
	worker := &WorkerClient{executable: filepath.Join(base, "worker")}
	require.NoError(t, os.WriteFile(worker.executable, body, 0o755))

	pidDir := filepath.Join(base, "pids")
	require.NoError(t, os.Mkdir(pidDir, 0o755))
	require.NoError(t, os.Chmod(pidDir, 0o777))
	pidFile := filepath.Join(pidDir, "worker.pid")
	t.Setenv("PHPANEL_FILE_WORKER_PIDFILE", pidFile)

	// The tenant account is fixed rather than looked up: the resolver's own
	// tests cover the lookup, and a root test runner has no tenant account
	// to resolve. Under root the worker drops to the nobody uid, which is
	// above the tenant id floor.
	tenant := &TenantInfo{Username: "tenant", UID: os.Getuid(), GID: os.Getgid()}
	if os.Geteuid() == 0 {
		tenant.UID, tenant.GID = 65534, 65534
	}
	tenant.HomeDir = filepath.Join(base, tenant.Username)
	require.NoError(t, os.Mkdir(tenant.HomeDir, 0o755))
	if os.Geteuid() == 0 {
		require.NoError(t, os.Chown(tenant.HomeDir, tenant.UID, tenant.GID))
	}

	const tenantID = "tenant-1"
	return &workerTestEnv{
		service:  &Service{resolver: fixedTenant{id: tenantID, info: tenant}, worker: worker},
		worker:   worker,
		home:     tenant.HomeDir,
		tenantID: tenantID,
		pidFile:  pidFile,
	}
}

// fixedTenant resolves one tenant ID to a fixed account.
type fixedTenant struct {
	id   string
	info *TenantInfo
}

func (f fixedTenant) Resolve(tenantID string) (*TenantInfo, error) {
	if tenantID != f.id {
		return nil, fmt.Errorf("tenant %q not found", tenantID)
	}
	info := *f.info
	return &info, nil
}

// writeHomeFile creates a file the dropped worker can read.
func (e *workerTestEnv) writeHomeFile(t *testing.T, name string, body []byte) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(e.home, name), body, 0o644))
}

// lastWorkerPID returns the pid the most recent worker recorded at start.
func (e *workerTestEnv) lastWorkerPID(t *testing.T) int {
	t.Helper()
	raw, err := os.ReadFile(e.pidFile)
	require.NoError(t, err)
	pid, err := strconv.Atoi(string(raw))
	require.NoError(t, err)
	return pid
}

// readyFIFO makes the next worker announce its pid through a FIFO. The
// returned function blocks until the worker has started and returns the pid,
// a handshake that needs no polling.
func (e *workerTestEnv) readyFIFO(t *testing.T) func() int {
	t.Helper()
	path := filepath.Join(filepath.Dir(e.pidFile), "ready")
	require.NoError(t, syscall.Mkfifo(path, 0o600))
	require.NoError(t, os.Chmod(path, 0o666))
	t.Setenv("PHPANEL_FILE_WORKER_READY", path)
	return func() int {
		raw, err := os.ReadFile(path)
		if err != nil {
			return -1
		}
		pid, err := strconv.Atoi(string(raw))
		if err != nil {
			return -1
		}
		return pid
	}
}

// requireReaped fails unless the worker has already been waited for. A
// zombie would be reaped here instead, and a live worker reports 0.
func requireReaped(t *testing.T, pid int) {
	t.Helper()
	var status syscall.WaitStatus
	got, err := syscall.Wait4(pid, &status, syscall.WNOHANG, nil)
	require.ErrorIs(t, err, syscall.ECHILD, "worker %d was not reaped by the agent (wait4 returned %d)", pid, got)
}

// openFDCount counts this process's open descriptors.
func openFDCount(t *testing.T) int {
	t.Helper()
	dir := "/dev/fd"
	if runtime.GOOS == "linux" {
		dir = "/proc/self/fd"
	}
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	return len(entries)
}

// withinHangBound runs call and fails the test if it does not return, which
// is how a stalled pipe shows up.
func withinHangBound(t *testing.T, what string, call func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- call() }()
	select {
	case err := <-done:
		return err
	case <-time.After(workerHangBound):
		t.Fatalf("%s did not return", what)
		return nil
	}
}

// requireGoroutinesSettle waits until no os/exec context watcher is left and
// the goroutine count is back to base. It polls in the test goroutine, since
// a helper goroutine would count itself.
func requireGoroutinesSettle(t *testing.T, base int) {
	t.Helper()
	deadline := time.Now().Add(workerHangBound)
	for goroutinesIn("os/exec.(*Cmd).watchCtx") || runtime.NumGoroutine() > base {
		if time.Now().After(deadline) {
			t.Fatalf("goroutines did not settle: %d running, baseline %d", runtime.NumGoroutine(), base)
		}
		time.Sleep(time.Millisecond)
	}
}

// goroutinesIn reports whether any goroutine is currently running function.
func goroutinesIn(function string) bool {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			return bytes.Contains(buf[:n], []byte(function))
		}
		buf = make([]byte, 2*len(buf))
	}
}

type readStream struct {
	grpc.ServerStream
	ctx     context.Context
	sendErr error
	got     bytes.Buffer
}

func (s *readStream) Context() context.Context { return s.ctx }

func (s *readStream) Send(chunk *agentv1.FileChunk) error {
	if s.sendErr != nil {
		return s.sendErr
	}
	s.got.Write(chunk.GetData())
	return nil
}

// endlessWriteStream uploads chunks until the handler stops receiving.
type endlessWriteStream struct {
	grpc.ServerStream
	ctx      context.Context
	tenantID string
	path     string
}

func (s *endlessWriteStream) Context() context.Context { return s.ctx }

func (s *endlessWriteStream) Recv() (*agentv1.FileChunk, error) {
	return &agentv1.FileChunk{TenantId: s.tenantID, Path: s.path, Data: bytes.Repeat([]byte("w"), chunkSize)}, nil
}

func (s *endlessWriteStream) SendAndClose(*agentv1.FileWriteResponse) error {
	return errors.New("an upload to a failed worker must not succeed")
}

// TestServiceReadReapsWorkerWhenSendFails aborts a download while the
// worker is still writing. Every exit path of Read must stop and reap the
// worker; otherwise each aborted download leaves a zombie process, an
// os/exec goroutine blocked forever and open pipes in the root agent.
func TestServiceReadReapsWorkerWhenSendFails(t *testing.T) {
	env := newWorkerTestEnv(t)
	// Far larger than a pipe buffer, so the worker is still writing when
	// the download is abandoned.
	env.writeHomeFile(t, "big.bin", bytes.Repeat([]byte("x"), 4<<20))
	env.writeHomeFile(t, "small.txt", []byte("warm"))

	// A first download settles the runtime's lazily created descriptors and
	// goroutines, so the baseline only moves if this path leaks.
	warm := &readStream{ctx: t.Context()}
	require.NoError(t, withinHangBound(t, "warm-up download", func() error {
		return env.service.Read(&agentv1.FileReadRequest{TenantId: env.tenantID, Path: "small.txt"}, warm)
	}))
	require.Equal(t, "warm", warm.got.String())
	baseGoroutines := runtime.NumGoroutine()
	baseFDs := openFDCount(t)

	ctx, cancel := context.WithCancel(t.Context())
	stream := &readStream{ctx: ctx, sendErr: errors.New("client went away")}
	err := withinHangBound(t, "aborted download", func() error {
		return env.service.Read(&agentv1.FileReadRequest{TenantId: env.tenantID, Path: "big.bin"}, stream)
	})
	require.ErrorContains(t, err, "client went away")
	// gRPC cancels the stream context once the handler returns.
	cancel()

	requireReaped(t, env.lastWorkerPID(t))
	assert.Equal(t, baseFDs, openFDCount(t), "the aborted download left descriptors open")
	// The os/exec context watcher exits right after Wait hands it the
	// result; a leaked one blocks forever, so this only has to converge.
	requireGoroutinesSettle(t, baseGoroutines)
}

// TestWorkerReadReapsOnEveryExit covers the exits Service.Read does not
// take: a consumer that stops early without an error, and one that panics.
func TestWorkerReadReapsOnEveryExit(t *testing.T) {
	env := newWorkerTestEnv(t)
	env.writeHomeFile(t, "big.bin", bytes.Repeat([]byte("x"), 4<<20))
	info, err := env.service.resolve(env.tenantID)
	require.NoError(t, err)

	t.Run("consumer stops before the end", func(t *testing.T) {
		err := withinHangBound(t, "abandoned read", func() error {
			return env.worker.Read(t.Context(), info, "big.bin", func(r io.Reader) error {
				// Prove this worker has started before abandoning it, so
				// the PID file identifies the process we are checking.
				var first [1]byte
				_, err := io.ReadFull(r, first[:])
				return err
			})
		})
		require.ErrorContains(t, err, "not read to the end")
		requireReaped(t, env.lastWorkerPID(t))
	})

	t.Run("consumer panics", func(t *testing.T) {
		var recovered any
		err := withinHangBound(t, "panicking read", func() error {
			defer func() { recovered = recover() }()
			return env.worker.Read(t.Context(), info, "big.bin", func(r io.Reader) error {
				var first [1]byte
				if _, err := io.ReadFull(r, first[:]); err != nil {
					return err
				}
				panic("consumer bug")
			})
		})
		require.NoError(t, err)
		assert.Equal(t, "consumer bug", recovered, "the panic must reach the caller")
		requireReaped(t, env.lastWorkerPID(t))
	})
}

// TestServiceReadReportsWorkerDiagnostics requires the worker's stderr in the
// error of a failed download. Reading stderr only after Wait loses it: Wait
// closes the pipe first.
func TestServiceReadReportsWorkerDiagnostics(t *testing.T) {
	env := newWorkerTestEnv(t)
	stream := &readStream{ctx: t.Context()}
	err := withinHangBound(t, "failed download", func() error {
		return env.service.Read(&agentv1.FileReadRequest{TenantId: env.tenantID, Path: "missing.txt"}, stream)
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no such file or directory")
	requireReaped(t, env.lastWorkerPID(t))
}

// TestServiceReadDrainsWorkerStderr floods stderr past a pipe buffer before
// the worker writes any data. An undrained stderr pipe blocks the worker
// while the agent waits for stdout, so the download never finishes.
func TestServiceReadDrainsWorkerStderr(t *testing.T) {
	env := newWorkerTestEnv(t)
	env.writeHomeFile(t, "small.txt", []byte("hello"))
	t.Setenv("PHPANEL_FILE_WORKER_STDERR_BYTES", strconv.Itoa(1<<20))

	stream := &readStream{ctx: t.Context()}
	require.NoError(t, withinHangBound(t, "download behind a flooded stderr", func() error {
		return env.service.Read(&agentv1.FileReadRequest{TenantId: env.tenantID, Path: "small.txt"}, stream)
	}))
	assert.Equal(t, "hello", stream.got.String())
	requireReaped(t, env.lastWorkerPID(t))
}

// TestWorkerStderrCaptureIsBounded keeps a flooding worker's diagnostics
// from growing an error message, and the agent's memory, without limit. The
// final error line survives the cut.
func TestWorkerStderrCaptureIsBounded(t *testing.T) {
	env := newWorkerTestEnv(t)
	t.Setenv("PHPANEL_FILE_WORKER_STDERR_BYTES", strconv.Itoa(1<<20))
	info, err := env.service.resolve(env.tenantID)
	require.NoError(t, err)

	err = withinHangBound(t, "stat with a flooded stderr", func() error {
		_, statErr := env.worker.Stat(t.Context(), info, "missing.txt")
		return statErr
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no such file or directory")
	assert.LessOrEqual(t, len(err.Error()), maxWorkerStderrBytes+512, "worker stderr must be capped")

	stream := &readStream{ctx: t.Context()}
	err = withinHangBound(t, "failed download with a flooded stderr", func() error {
		return env.service.Read(&agentv1.FileReadRequest{TenantId: env.tenantID, Path: "missing.txt"}, stream)
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no such file or directory")
	assert.LessOrEqual(t, len(err.Error()), maxWorkerStderrBytes+512, "worker stderr must be capped")
}

// TestServiceWriteStopsWhenWorkerFails keeps uploading after the worker has
// already failed. The handler must stop, reap the worker and report its
// error instead of blocking forever on input nobody reads.
func TestServiceWriteStopsWhenWorkerFails(t *testing.T) {
	env := newWorkerTestEnv(t)
	require.NoError(t, os.Mkdir(filepath.Join(env.home, "dir"), 0o755))

	stream := &endlessWriteStream{ctx: t.Context(), tenantID: env.tenantID, path: "dir"}
	err := withinHangBound(t, "upload to a failed worker", func() error { return env.service.Write(stream) })
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is a directory", "error must carry the worker diagnostic")
	requireReaped(t, env.lastWorkerPID(t))
}

// scriptedWriteStream replays chunks, then fails with err or, when err is
// nil, reports the client closing its side. cancelAfter, when set, cancels
// the stream context once that many chunks were received, and from then on
// the stream keeps delivering chunks the way a transport still draining its
// buffer would.
type scriptedWriteStream struct {
	grpc.ServerStream
	ctx         context.Context
	cancel      context.CancelFunc
	cancelAfter int
	chunks      []*agentv1.FileChunk
	err         error
	received    int
	response    *agentv1.FileWriteResponse
}

func (s *scriptedWriteStream) Context() context.Context { return s.ctx }

func (s *scriptedWriteStream) Recv() (*agentv1.FileChunk, error) {
	s.received++
	if s.cancelAfter > 0 && s.received > s.cancelAfter {
		s.cancel()
		return &agentv1.FileChunk{Data: bytes.Repeat([]byte("c"), chunkSize)}, nil
	}
	if len(s.chunks) == 0 {
		if s.err != nil {
			return nil, s.err
		}
		return nil, io.EOF
	}
	chunk := s.chunks[0]
	s.chunks = s.chunks[1:]
	return chunk, nil
}

func (s *scriptedWriteStream) SendAndClose(resp *agentv1.FileWriteResponse) error {
	s.response = resp
	return nil
}

func (e *workerTestEnv) chunk(path, data string, eof bool) *agentv1.FileChunk {
	return &agentv1.FileChunk{TenantId: e.tenantID, Path: path, Data: []byte(data), Eof: eof}
}

// requireOriginal checks that a failed upload left the file and its
// directory as they were: same content, same mode, no temporary file.
func (e *workerTestEnv) requireOriginal(t *testing.T, name, body string, mode os.FileMode) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(e.home, name))
	require.NoError(t, err)
	if string(got) != body {
		t.Errorf("an interrupted upload must not touch the original: got %d bytes starting %.32q", len(got), got)
	}
	info, err := os.Stat(filepath.Join(e.home, name))
	require.NoError(t, err)
	assert.Equal(t, mode, info.Mode().Perm())
	entries, err := os.ReadDir(e.home)
	require.NoError(t, err)
	require.Len(t, entries, 1, "the worker must remove its temporary file")
}

// writeOriginal creates the file an upload replaces, owned by the worker's
// user so a completed upload may replace it.
func (e *workerTestEnv) writeOriginal(t *testing.T, name, body string, mode os.FileMode) {
	t.Helper()
	path := filepath.Join(e.home, name)
	require.NoError(t, os.WriteFile(path, []byte(body), mode))
	require.NoError(t, os.Chmod(path, mode))
	if os.Geteuid() == 0 {
		info, err := os.Stat(e.home)
		require.NoError(t, err)
		owner := info.Sys().(*syscall.Stat_t)
		require.NoError(t, os.Chown(path, int(owner.Uid), int(owner.Gid)))
	}
}

// TestServiceWriteKeepsOriginalWhenUploadIsInterrupted drops the client after
// part of an upload. The worker's target must stay as it was, and the
// worker must clean up after itself.
func TestServiceWriteKeepsOriginalWhenUploadIsInterrupted(t *testing.T) {
	env := newWorkerTestEnv(t)
	env.writeOriginal(t, "index.php", "original", 0o640)

	stream := &scriptedWriteStream{
		ctx:    t.Context(),
		chunks: []*agentv1.FileChunk{env.chunk("index.php", "first half of a new ", false)},
		err:    errors.New("client went away"),
	}
	err := withinHangBound(t, "interrupted upload", func() error { return env.service.Write(stream) })
	require.ErrorContains(t, err, "client went away")
	assert.Nil(t, stream.response)

	requireReaped(t, env.lastWorkerPID(t))
	env.requireOriginal(t, "index.php", "original", 0o640)
}

// TestServiceWriteKeepsOriginalWhenContextIsCancelled cancels the call while
// the worker is part way through the upload: the handler has already pushed
// more than a pipe holds, so the worker has created its temporary file and
// is reading. Cancellation must end the worker's input instead of killing
// it, so it discards the upload and removes its temporary file.
func TestServiceWriteKeepsOriginalWhenContextIsCancelled(t *testing.T) {
	env := newWorkerTestEnv(t)
	env.writeOriginal(t, "index.php", "original", 0o640)

	ctx, cancel := context.WithCancel(t.Context())
	stream := &scriptedWriteStream{ctx: ctx, cancel: cancel}
	for range 16 {
		stream.chunks = append(stream.chunks, env.chunk("index.php", strings.Repeat("n", chunkSize), false))
	}
	stream.cancelAfter = len(stream.chunks)
	err := withinHangBound(t, "cancelled upload", func() error { return env.service.Write(stream) })
	require.Error(t, err)
	assert.Nil(t, stream.response)

	requireReaped(t, env.lastWorkerPID(t))
	env.requireOriginal(t, "index.php", "original", 0o640)
}

// TestServiceWriteBoundsStalledWorkerAfterCancel cancels an upload whose
// worker never reads its input. Closing the input does not stop such a
// worker, so the agent must kill it after a grace period instead of waiting
// for it forever.
func TestServiceWriteBoundsStalledWorkerAfterCancel(t *testing.T) {
	env := newWorkerTestEnv(t)
	env.worker.cancelGrace = 100 * time.Millisecond
	t.Setenv("PHPANEL_FILE_WORKER_STALL", "1")
	ready := env.readyFIFO(t)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stream := &endlessWriteStream{ctx: ctx, tenantID: env.tenantID, path: "index.php"}
	pids := make(chan int, 1)
	go func() {
		// Cancel only once the worker runs, so it is the grace period that
		// stops it and not an early kill.
		pids <- ready()
		cancel()
	}()
	err := withinHangBound(t, "upload to a stalled worker", func() error { return env.service.Write(stream) })
	require.Error(t, err)

	select {
	case pid := <-pids:
		require.Positive(t, pid, "the worker did not announce itself")
		requireReaped(t, pid)
	case <-time.After(workerHangBound):
		t.Fatal("the worker never started")
	}
}

func TestServiceWriteReplacesFile(t *testing.T) {
	for _, tc := range []struct {
		name   string
		chunks func(e *workerTestEnv) []*agentv1.FileChunk
	}{
		{"last chunk marked eof", func(e *workerTestEnv) []*agentv1.FileChunk {
			return []*agentv1.FileChunk{e.chunk("index.php", "new ", false), e.chunk("index.php", "content", true)}
		}},
		{"client closes its side", func(e *workerTestEnv) []*agentv1.FileChunk {
			return []*agentv1.FileChunk{e.chunk("index.php", "new ", false), e.chunk("index.php", "content", false)}
		}},
		{"empty eof chunk", func(e *workerTestEnv) []*agentv1.FileChunk {
			return []*agentv1.FileChunk{e.chunk("index.php", "new content", false), e.chunk("index.php", "", true)}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newWorkerTestEnv(t)
			env.writeOriginal(t, "index.php", "original", 0o640)

			stream := &scriptedWriteStream{ctx: t.Context(), chunks: tc.chunks(env)}
			require.NoError(t, withinHangBound(t, "upload", func() error { return env.service.Write(stream) }))
			require.NotNil(t, stream.response)
			assert.True(t, stream.response.GetSuccess())

			got, err := os.ReadFile(filepath.Join(env.home, "index.php"))
			require.NoError(t, err)
			assert.Equal(t, "new content", string(got))
			info, err := os.Stat(filepath.Join(env.home, "index.php"))
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())
			entries, err := os.ReadDir(env.home)
			require.NoError(t, err)
			assert.Len(t, entries, 1)
			requireReaped(t, env.lastWorkerPID(t))
		})
	}
}

// TestStderrBufferKeepsHeadAndTail pins what survives the cap: the start,
// where a panic names its cause, and the end, where the worker reports its
// final error.
func TestStderrBufferKeepsHeadAndTail(t *testing.T) {
	t.Run("short output is kept whole", func(t *testing.T) {
		var b stderrBuffer
		_, err := b.Write([]byte("worker diagnostic\n"))
		require.NoError(t, err)
		assert.Equal(t, "worker diagnostic", b.String())
	})

	t.Run("long output keeps both ends", func(t *testing.T) {
		var b stderrBuffer
		chunks := [][]byte{
			[]byte("panic: consumer bug\n"),
			bytes.Repeat([]byte("m"), 3*maxWorkerStderrBytes),
			[]byte("final error\n"),
		}
		written := 0
		for _, chunk := range chunks {
			n, err := b.Write(chunk)
			require.NoError(t, err)
			require.Equal(t, len(chunk), n, "writes must never be short")
			written += n
		}
		got := b.String()
		assert.True(t, strings.HasPrefix(got, "panic: consumer bug"), "head lost: %.40q", got)
		assert.True(t, strings.HasSuffix(got, "final error"), "tail lost")
		assert.Contains(t, got, "bytes of worker diagnostics omitted")
		assert.LessOrEqual(t, len(got), maxWorkerStderrBytes+64)
		assert.Equal(t, int64(written-maxWorkerStderrBytes), b.dropped)
	})
}

func TestManagedFileMutationWaitsForPublish(t *testing.T) {
	var locks state.TenantLocks
	svc := new(Service).WithMutationLocks(&locks)
	unlock, err := locks.Lock(t.Context(), "tenant")
	require.NoError(t, err)
	defer unlock()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = svc.Delete(ctx, &agentv1.DeleteRequest{TenantId: "tenant", Path: "x"})
	require.ErrorIs(t, err, context.Canceled)
}

func TestServiceBrowseShowsHiddenFilesUnlessAskedNotTo(t *testing.T) {
	env := newWorkerTestEnv(t)
	for _, name := range []string{".htaccess", "index.html"} {
		require.NoError(t, os.WriteFile(filepath.Join(env.home, name), nil, 0o644))
	}
	for hide, want := range map[bool][]string{false: {".htaccess", "index.html"}, true: {"index.html"}} {
		resp, err := env.service.Browse(t.Context(), &agentv1.BrowseRequest{TenantId: env.tenantID, HideHidden: hide})
		require.NoError(t, err)
		names := make([]string, 0, len(resp.Entries))
		for _, e := range resp.Entries {
			names = append(names, e.Name)
		}
		assert.ElementsMatch(t, want, names, "hide_hidden=%t", hide)
		assert.Len(t, want, int(resp.TotalEntries))
	}
}

// The tenant decides how much a worker answers; the agent reads a bounded
// part of it and stops the worker.
func TestWorkerAnswerIsBounded(t *testing.T) {
	env := newWorkerTestEnv(t)
	reply := filepath.Join(filepath.Dir(env.home), "reply")
	require.NoError(t, os.WriteFile(reply, append([]byte("[]"), bytes.Repeat([]byte(" "), maxWorkerReplyBytes)...), 0o644))
	t.Setenv("PHPANEL_FILE_WORKER_REPLY_FILE", reply)

	_, err := env.service.Browse(t.Context(), &agentv1.BrowseRequest{TenantId: env.tenantID})

	require.ErrorContains(t, err, "more than 16 MiB")
}
