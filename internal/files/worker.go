package files

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pidginhost/ph-panel-agent/internal/cpanelarchive"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/mail"
	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

// maxWorkerStderrBytes caps how much of a worker's stderr the agent keeps
// for an error message.
const maxWorkerStderrBytes = 32 << 10

// maxWorkerReplyBytes caps how much of a worker's answer the agent reads. The
// panel takes gRPC messages of up to 4 MiB, and the JSON of an answer that
// fits one is far below this.
const maxWorkerReplyBytes = 16 << 20

// writeCancelGrace is how long a write worker gets to discard its upload
// after the call is cancelled, before it is killed.
const writeCancelGrace = 10 * time.Second

type WorkerClient struct {
	executable string
	// cancelGrace overrides writeCancelGrace when positive.
	cancelGrace time.Duration
}

// waitDelay is the exec.Cmd.WaitDelay of a worker: how long after its
// context ends the worker gets before it is killed, and how long its pipes
// may then stay open, held by a child it left behind, before they are
// closed and the call returns.
func (w *WorkerClient) waitDelay() time.Duration {
	if w.cancelGrace > 0 {
		return w.cancelGrace
	}
	return writeCancelGrace
}

type BrowseResult struct {
	Entries []FileEntry `json:"entries"`
	Total   int         `json:"total"`
}

// ExtractResult is what the cPanel document-root worker reports back. A
// zero count is not an error: it means the archive holds nothing under the
// requested prefix, and only the caller knows whether that is a plan which
// does not describe this archive.
type ExtractResult struct {
	FilesWritten int `json:"files_written"`
}

func NewWorkerClient() (*WorkerClient, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("resolve current executable: %w", err)
	}
	return &WorkerClient{executable: executable}, nil
}

func (w *WorkerClient) Browse(ctx context.Context, tenant *TenantInfo, path string) ([]FileEntry, error) {
	entries, _, err := w.BrowsePage(ctx, tenant, path, BrowseOptions{})
	return entries, err
}

func (w *WorkerClient) BrowsePage(ctx context.Context, tenant *TenantInfo, path string, opts BrowseOptions) ([]FileEntry, int, error) {
	op := "browse"
	if opts.StaticProfile {
		op = "browse-static"
	}
	output, err := w.run(ctx, tenant, nil, op,
		"--file-path", path,
		"--file-offset", strconv.Itoa(opts.Offset),
		"--file-limit", strconv.Itoa(opts.Limit),
		// A bool flag takes its value only after "=".
		"--file-hide-hidden="+strconv.FormatBool(opts.HideHidden),
	)
	if err != nil {
		return nil, 0, err
	}
	var result BrowseResult
	if err := json.Unmarshal(output, &result); err != nil {
		return nil, 0, fmt.Errorf("decode browse output: %w", err)
	}
	return result.Entries, result.Total, nil
}

func (w *WorkerClient) Search(ctx context.Context, tenant *TenantInfo, path string, pattern string, maxResults int) ([]FileEntry, error) {
	output, err := w.run(ctx, tenant, nil, "search", "--file-path", path, "--file-pattern", pattern, "--file-limit", strconv.Itoa(maxResults))
	if err != nil {
		return nil, err
	}
	var entries []FileEntry
	if err := json.Unmarshal(output, &entries); err != nil {
		return nil, fmt.Errorf("decode search output: %w", err)
	}
	return entries, nil
}

// Read runs a read worker for path and hands its output to consume, which
// must read it to the end. The worker is stopped and reaped on every path
// out of Read: a consume error, a panic, or output consume left unread. A
// worker failure is reported only when consume succeeded.
func (w *WorkerClient) Read(ctx context.Context, tenant *TenantInfo, path string, consume func(io.Reader) error) (err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd, err := w.command(ctx, tenant, "read", "--file-path", path)
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("create stdout pipe: %w", err)
	}
	// os/exec copies stderr concurrently, so a worker that writes a lot of
	// diagnostics never blocks on a full stderr pipe.
	stderr := &stderrBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start file read worker: %w", err)
	}
	drained := false
	defer func() {
		if !drained {
			// Nobody reads the worker's output any more, so it may be blocked
			// on a full pipe. Stop it; otherwise Wait never returns.
			cancel()
		}
		if waitErr := cmd.Wait(); waitErr != nil && err == nil {
			err = workerFailure("read", stderr, waitErr)
		}
	}()
	output := &workerOutput{Reader: stdout}
	if err := consume(output); err != nil {
		return err
	}
	if !output.eof {
		return errors.New("file read worker output was not read to the end")
	}
	drained = true
	return nil
}

// workerOutput observes EOF while the consumer is reading. Probing the pipe
// after the consumer returns could block forever on a stalled worker.
type workerOutput struct {
	io.Reader
	eof bool
}

func (r *workerOutput) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.eof = r.eof || errors.Is(err, io.EOF)
	return n, err
}

// Write runs a write worker for path and feeds it the chunks next returns,
// framed so that the worker replaces the file only once the chunk marked
// last has arrived. An error from next aborts the upload and is returned as
// is; the worker then sees its input end early and discards what it wrote.
// Cancelling ctx does the same: it closes the worker's input instead of
// killing it, and a worker that has not exited writeCancelGrace later is
// killed. The worker's input is closed and the worker reaped on every path,
// and when the worker fails, its exit status and diagnostics are returned
// rather than the broken pipe they caused. next must stop when its context
// is cancelled and return context.Cause: worker exit cancels it even while
// the upload source is idle.
func (w *WorkerClient) Write(ctx context.Context, tenant *TenantInfo, path string, next func(context.Context) (data []byte, last bool, err error)) (err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd, err := w.command(ctx, tenant, "write", "--file-path", path)
	if err != nil {
		return err
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("create stdin pipe: %w", err)
	}
	// A killed worker cannot remove its temporary file; one whose input ends
	// without the end frame does.
	closeInput := sync.OnceValue(stdin.Close)
	cmd.Cancel = closeInput
	cmd.WaitDelay = w.waitDelay()
	stderr := &stderrBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start file write worker: %w", err)
	}
	nextCtx, cancelNext := context.WithCancelCause(ctx)
	defer cancelNext(context.Canceled)
	// Reap independently of the next chunk: a client need not send again
	// after the worker fails. Only this goroutine calls Wait.
	done := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		if waitErr != nil {
			cancelNext(workerFailure("write", stderr, waitErr))
		} else {
			cancelNext(errors.New("file write worker exited before upload completed"))
		}
		close(done)
	}()
	aborted := false
	finished := false
	defer func() {
		if !finished {
			// An error or panic must start the kill grace period too; gRPC
			// will not cancel the stream until this handler returns.
			cancel()
		}
		closeErr := closeInput()
		<-done
		switch {
		case aborted:
		case waitErr != nil:
			err = workerFailure("write", stderr, waitErr)
		case err == nil && closeErr != nil:
			err = fmt.Errorf("close file write worker input: %w", closeErr)
		}
	}()
	upload := uploadWriter{w: stdin}
	for {
		data, last, nextErr := next(nextCtx)
		if nextErr != nil {
			aborted = true
			return nextErr
		}
		if err := upload.WriteChunk(data); err != nil {
			return fmt.Errorf("send upload to file write worker: %w", err)
		}
		if last {
			if err := upload.Finish(); err != nil {
				return fmt.Errorf("finish upload to file write worker: %w", err)
			}
			finished = true
			return nil
		}
	}
}

func (w *WorkerClient) Delete(ctx context.Context, tenant *TenantInfo, path string) error {
	_, err := w.run(ctx, tenant, nil, "delete", "--file-path", path)
	return err
}

func (w *WorkerClient) Move(ctx context.Context, tenant *TenantInfo, source, destination string) error {
	_, err := w.run(ctx, tenant, nil, "move", "--file-source", source, "--file-destination", destination)
	return err
}

func (w *WorkerClient) Copy(ctx context.Context, tenant *TenantInfo, source, destination string) error {
	_, err := w.run(ctx, tenant, nil, "copy", "--file-source", source, "--file-destination", destination)
	return err
}

func (w *WorkerClient) Stat(ctx context.Context, tenant *TenantInfo, path string) (FileEntry, error) {
	output, err := w.run(ctx, tenant, nil, "stat", "--file-path", path)
	if err != nil {
		return FileEntry{}, err
	}
	var entry FileEntry
	if err := json.Unmarshal(output, &entry); err != nil {
		return FileEntry{}, fmt.Errorf("decode stat output: %w", err)
	}
	return entry, nil
}

func (w *WorkerClient) Mkdir(ctx context.Context, tenant *TenantInfo, path string, mode os.FileMode) error {
	_, err := w.run(ctx, tenant, nil, "mkdir", "--file-path", path, "--file-mode", strconv.FormatUint(uint64(mode), 10))
	return err
}

func (w *WorkerClient) Chmod(ctx context.Context, tenant *TenantInfo, path string, mode os.FileMode) error {
	_, err := w.run(ctx, tenant, nil, "chmod", "--file-path", path, "--file-mode", strconv.FormatUint(uint64(mode), 10))
	return err
}

func (w *WorkerClient) DirectoryUsage(ctx context.Context, tenant *TenantInfo, path string) ([]DirUsageEntry, error) {
	output, err := w.run(ctx, tenant, nil, "directory-usage", "--file-path", path)
	if err != nil {
		return nil, err
	}
	var entries []DirUsageEntry
	if err := json.Unmarshal(output, &entries); err != nil {
		return nil, fmt.Errorf("decode directory usage output: %w", err)
	}
	return entries, nil
}

func (w *WorkerClient) DiskUsage(ctx context.Context, tenant *TenantInfo) (uint64, error) {
	output, err := w.run(ctx, tenant, nil, "disk-usage")
	if err != nil {
		return 0, err
	}
	var response struct {
		UsedBytes uint64 `json:"used_bytes"`
	}
	if err := json.Unmarshal(output, &response); err != nil {
		return 0, fmt.Errorf("decode disk usage output: %w", err)
	}
	return response.UsedBytes, nil
}

func (w *WorkerClient) CreateArchive(ctx context.Context, tenant *TenantInfo, paths []string, destination string, format string) error {
	body, err := json.Marshal(paths)
	if err != nil {
		return fmt.Errorf("marshal archive paths: %w", err)
	}
	_, err = w.run(ctx, tenant, bytes.NewReader(body), "archive", "--file-destination", destination, "--file-format", format)
	return err
}

func (w *WorkerClient) ExtractArchive(ctx context.Context, tenant *TenantInfo, archivePath string, destination string) error {
	_, err := w.run(ctx, tenant, nil, "extract-archive", "--file-source", archivePath, "--file-destination", destination)
	return err
}

// ExtractCpanelDocroot extracts one document root out of a staged cPanel
// backup into the tenant's home, as the tenant. The archive is streamed on
// the worker's stdin rather than named by path: staging is root-owned 0700 and
// lives outside every tenant home, so the privilege-dropped worker cannot open
// it itself.
func (w *WorkerClient) ExtractCpanelDocroot(ctx context.Context, tenant *TenantInfo, archive io.Reader, prefix, destination string) (int, error) {
	output, err := w.run(ctx, tenant, archive, "extract-cpanel-docroot", "--file-source", prefix, "--file-destination", destination)
	if err != nil {
		return 0, err
	}
	var result ExtractResult
	if err := json.Unmarshal(output, &result); err != nil {
		return 0, fmt.Errorf("decode extract output: %w", err)
	}
	return result.FilesWritten, nil
}

// ImportMaildir extracts a mailbox archive into the open Maildir maildir as
// the mailbox owner, the mail.ArchiveWorker the mail provisioner uses. The
// worker gets the Maildir as its descriptor 3, so the archive lands in the
// directory the agent checked and no path is resolved again, and reads the
// limits from its first input line, then the archive. It writes as the
// owner, so the kernel charges every block and inode to the owner's quota.
func (w *WorkerClient) ImportMaildir(ctx context.Context, maildir *os.File, home string, uid, gid int, archive io.Reader, limits mail.ArchiveLimits) error {
	header, err := json.Marshal(limits)
	if err != nil {
		return fmt.Errorf("encode mailbox archive limits: %w", err)
	}
	cmd, err := w.command(ctx, &TenantInfo{HomeDir: home, UID: uid, GID: gid}, "import-maildir")
	if err != nil {
		return err
	}
	// The worker's input is a pipe this call feeds, not archive itself: os/exec
	// would wait for a copy blocked on a stream the caller has not closed even
	// after the worker has exited with an error.
	input, feed, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("create mailbox archive pipe: %w", err)
	}
	cmd.Stdin = input
	cmd.ExtraFiles = []*os.File{maildir}
	stderr := &stderrBuffer{}
	cmd.Stderr = stderr
	startErr := cmd.Start()
	closeErr := input.Close()
	if startErr != nil {
		return errors.Join(fmt.Errorf("start mailbox import worker: %w", startErr), feed.Close())
	}
	fed := make(chan error, 1)
	go func() {
		_, err := feed.Write(append(header, '\n'))
		if err == nil {
			_, err = io.Copy(feed, archive)
		}
		fed <- errors.Join(err, feed.Close())
	}()
	if err := cmd.Wait(); err != nil {
		// The feed ends when archive does or when its next write finds the
		// pipe closed.
		return workerFailure("import-maildir", stderr, err)
	}
	// A worker that succeeded read its input to the end, so the feed is done.
	if err := <-fed; err != nil {
		return fmt.Errorf("send mailbox archive to the import worker: %w", err)
	}
	return closeErr
}

func (w *WorkerClient) run(ctx context.Context, tenant *TenantInfo, stdin io.Reader, op string, args ...string) ([]byte, error) {
	cmd, err := w.command(ctx, tenant, op, args...)
	if err != nil {
		return nil, err
	}
	cmd.Stdin = stdin
	// stdout is the worker protocol. Diagnostics on stderr must not become
	// part of a successful JSON response.
	stderr := &stderrBuffer{}
	cmd.Stderr = stderr
	stdout := &replyBuffer{max: maxWorkerReplyBytes}
	cmd.Stdout = stdout
	err = cmd.Run()
	if stdout.overflow {
		return nil, workerFailure(op, stderr, fmt.Errorf("its answer is more than %d MiB", maxWorkerReplyBytes>>20))
	}
	if err != nil {
		return nil, workerFailure(op, stderr, err)
	}
	return stdout.Bytes(), nil
}

// replyBuffer keeps a worker's answer up to max bytes. A longer answer fails
// the write, which closes the pipe so the worker cannot keep the agent
// reading. The buffer is a field, not embedded: an embedded bytes.Buffer
// would lend its ReadFrom to io.Copy, which would then read past the limit.
type replyBuffer struct {
	max      int
	buf      bytes.Buffer
	overflow bool
}

func (b *replyBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > b.max {
		b.overflow = true
		return 0, errors.New("worker answer too long")
	}
	return b.buf.Write(p)
}

func (b *replyBuffer) Bytes() []byte { return b.buf.Bytes() }

// workerFailure describes a worker that exited with an error, with the
// diagnostics it wrote to stderr.
func workerFailure(op string, stderr *stderrBuffer, err error) error {
	return fmt.Errorf("file worker %s failed: %s: %w", op, stderr.String(), err)
}

// stderrBuffer keeps a bounded part of a worker's stderr for its error
// message: the beginning, where a panic names its cause, and the end, where
// the worker writes its final error. Everything in between is counted and
// dropped. Writes never fail, so the worker is never blocked or broken by
// a full buffer.
type stderrBuffer struct {
	head    []byte
	tail    []byte
	dropped int64
}

func (b *stderrBuffer) Write(p []byte) (int, error) {
	n := len(p)
	const half = maxWorkerStderrBytes / 2
	if room := half - len(b.head); room > 0 {
		keep := min(room, len(p))
		b.head = append(b.head, p[:keep]...)
		p = p[keep:]
	}
	if len(p) > 0 {
		b.tail = append(b.tail, p...)
		if excess := len(b.tail) - half; excess > 0 {
			b.dropped += int64(excess)
			b.tail = append(b.tail[:0], b.tail[excess:]...)
		}
	}
	return n, nil
}

// String returns the kept diagnostics, trimmed, noting any dropped middle.
func (b *stderrBuffer) String() string {
	out := string(b.head)
	if b.dropped > 0 {
		out += fmt.Sprintf("\n[%d bytes of worker diagnostics omitted]\n", b.dropped)
	}
	return strings.TrimSpace(out + string(b.tail))
}

func (w *WorkerClient) command(ctx context.Context, tenant *TenantInfo, op string, args ...string) (*exec.Cmd, error) {
	cred, err := workerCredential(tenant, os.Geteuid(), runtime.GOOS, platform.CheckTenantIDs)
	if err != nil {
		return nil, err
	}
	cmdArgs := []string{"--file-op", op, "--file-base-dir", tenant.HomeDir}
	cmdArgs = append(cmdArgs, args...)
	cmd := exec.CommandContext(ctx, w.executable, cmdArgs...) // #nosec G204 -- executable is the agent's own binary, cmdArgs is agent-assembled
	cmd.Env = workerEnv()
	if cred != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	}
	return cmd, nil
}

// workerPath is the worker's PATH. The worker runs no programs; this only
// keeps its environment well formed.
const workerPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// workerEnvKeys are the agent variables a worker keeps: locale, time zone
// and, as the worker is the agent binary, the Go runtime's own settings. The
// worker runs as the tenant, whose processes can read its environment, so
// nothing else of the agent's, where a configuration overlay may hold
// secrets, reaches it.
var workerEnvKeys = []string{
	"LANG", "LC_ALL", "TZ",
	"GODEBUG", "GOGC", "GOMEMLIMIT", "GOMAXPROCS", "GOTRACEBACK", "GORACE", "GOCOVERDIR",
}

func workerEnv() []string {
	env := []string{"PATH=" + workerPath}
	for _, key := range workerEnvKeys {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	return env
}

// workerCredential decides what the worker subprocess runs as. It is written
// against an explicit euid and GOOS rather than reading them itself so the
// decision is testable off a real node: on one, the only branch that ever
// runs is the first, and it is what keeps a root agent from writing into a
// tenant home as root.
//
// A root agent with no resolved uid is an error, not a fallback. Falling back
// would leave every file the worker writes owned by root, which for a cPanel
// migration means an account delivered with a document root its own php-fpm
// cannot write. checkIDs is the tenant floor (platform.CheckTenantIDs in
// production): a uid below UID_MIN belongs to a host service, and the worker
// must never write tenant-controlled paths as one.
func workerCredential(tenant *TenantInfo, euid int, goos string, checkIDs func(uid, gid int) error) (*syscall.Credential, error) {
	if euid != 0 {
		// Nothing to drop: the worker already runs unprivileged, and the
		// tenant's own uid is not ours to assume.
		if tenant == nil {
			return nil, fmt.Errorf("cannot run file worker without a resolved tenant")
		}
		return nil, nil
	}
	if tenant == nil || tenant.UID <= 0 || tenant.GID <= 0 {
		return nil, fmt.Errorf("cannot run file worker as root without resolved tenant uid/gid")
	}
	// The syscall fields are uint32. Larger ints can wrap to root or another
	// tenant; all-ones is the reserved Unix "no change" identity.
	if int64(tenant.UID) >= math.MaxUint32 || int64(tenant.GID) >= math.MaxUint32 {
		return nil, fmt.Errorf("cannot run file worker with out-of-range tenant uid/gid")
	}
	if err := checkIDs(tenant.UID, tenant.GID); err != nil {
		return nil, fmt.Errorf("cannot run file worker as a system account: %w", err)
	}
	if goos == "windows" {
		return nil, fmt.Errorf("cannot drop file worker privileges on %s", goos)
	}
	return &syscall.Credential{
		Uid: uint32(tenant.UID), // #nosec G115 -- checked above to be in [1, MaxUint32-1], so conversion cannot wrap
		Gid: uint32(tenant.GID), // #nosec G115 -- checked above to be in [1, MaxUint32-1], so conversion cannot wrap
	}, nil
}

func RunWorker(in io.Reader, out io.Writer, op, baseDir, path, source, destination string, mode os.FileMode, pattern, format string, offset, limit int, hideHidden bool) error {
	switch op {
	case "browse", "browse-static":
		entries, total, err := BrowsePage(baseDir, path, BrowseOptions{Offset: offset, Limit: limit, HideHidden: hideHidden, StaticProfile: op == "browse-static"})
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(BrowseResult{Entries: entries, Total: total})
	case "search":
		entries, err := Search(baseDir, path, pattern, limit)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(entries)
	case "read":
		reader, err := ReadFile(baseDir, path)
		if err != nil {
			return err
		}
		defer reader.Close()
		_, err = io.Copy(out, reader)
		return err
	case "write":
		return WriteFile(baseDir, path, newUploadReader(in))
	case "delete":
		return DeletePath(baseDir, path)
	case "move":
		return MovePath(baseDir, source, destination)
	case "copy":
		return CopyPath(baseDir, source, destination)
	case "chmod":
		return ChmodPath(baseDir, path, mode)
	case "stat":
		entry, err := StatPath(baseDir, path)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(entry)
	case "mkdir":
		return MkdirPath(baseDir, path, mode)
	case "disk-usage":
		used, err := DiskUsage(baseDir)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(struct {
			UsedBytes uint64 `json:"used_bytes"`
		}{UsedBytes: used})
	case "directory-usage":
		entries, err := DirectoryUsage(baseDir, path)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(entries)
	case "archive":
		var paths []string
		if err := json.NewDecoder(in).Decode(&paths); err != nil {
			return fmt.Errorf("decode archive paths: %w", err)
		}
		return CreateArchive(baseDir, paths, destination, format)
	case "extract-archive":
		return ExtractArchive(baseDir, source, destination)
	case "check-restore-home":
		return checkRestoreHome(baseDir)
	case "restore-home":
		return RestoreHome(baseDir, in)
	case "restore-paths":
		return RestorePaths(baseDir, destination, in)
	case "import-maildir":
		return importMaildir(in)
	case "site":
		return runSite(in, out, baseDir)
	case "extract-cpanel-docroot":
		// The tenant home is the trust anchor: the provisioner creates it and
		// the tenant cannot replace it, so it is the deepest point still safe
		// to name by path. Everything below it is tenant-writable and is
		// reached only through this handle.
		home, err := os.OpenRoot(baseDir)
		if err != nil {
			return fmt.Errorf("open tenant home: %w", err)
		}
		defer home.Close() //nolint:errcheck
		written, err := cpanelarchive.ExtractDocroot(home, in, source, destination)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(ExtractResult{FilesWritten: written})
	default:
		return fmt.Errorf("unknown file operation %q", op)
	}
}

// maildirArchiveFD is the descriptor ImportMaildir hands the worker its
// Maildir on: the first of exec.Cmd.ExtraFiles.
const maildirArchiveFD = 3

// importMaildir is the worker side of ImportMaildir. It runs as the mailbox
// owner and never names the Maildir by path.
func importMaildir(in io.Reader) error {
	input := bufio.NewReader(in)
	line, err := input.ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("read mailbox archive limits: %w", err)
	}
	var limits mail.ArchiveLimits
	if err := json.Unmarshal(line, &limits); err != nil {
		return fmt.Errorf("decode mailbox archive limits: %w", err)
	}
	handed := os.NewFile(maildirArchiveFD, "maildir")
	if handed == nil {
		return errors.New("mailbox import worker has no Maildir descriptor")
	}
	defer handed.Close() //nolint:errcheck
	maildir, err := tenantfs.FromFile(handed)
	if err != nil {
		return fmt.Errorf("open handed Maildir: %w", err)
	}
	defer maildir.Close() //nolint:errcheck
	return mail.ExtractMaildirArchive(context.Background(), maildir, os.Getuid(), os.Getgid(), input, limits)
}
