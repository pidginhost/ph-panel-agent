// Package restore wraps the restic CLI for the granular
// backup-snapshot RPCs (list / browse / restore-paths) the
// panel uses to drive Phase 6's per-tenant restore picker.
//
// The package is split from internal/backup (which already owns
// the whole-tenant Backup/Restore/Forget flow) so each surface
// can evolve independently: backup orchestration centres on
// stage dirs, manifests, and step-tagged failures; granular
// restore centres on JSON parsing, path validation, and a tiny
// in-memory job tracker.
//
// The Client interface is the only restic interaction surface;
// production wires it to a subprocess-based implementation
// (CLIClient) and tests substitute a fake that records calls.
package restore

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"

	"github.com/pidginhost/phpanel-server-agent/internal/backupcfg"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// Snapshot mirrors the subset of restic's snapshot record the
// granular restore RPCs need to surface to the panel. Carried as
// a package-local struct so the wire proto stays the
// translation boundary and the Client doesn't have to import
// gen/proto.
type Snapshot struct {
	ID string
	// FullID is the exact, repository-wide restic snapshot ID. Callers use
	// ID for display/requests but must execute snapshot operations with
	// FullID so a short prefix cannot resolve to a different snapshot.
	FullID string
	Time   time.Time
	Host   string
	Tags   []string
}

// Entry is one filesystem node inside a snapshot, returned by
// Browse. Mirrors restic's --json `node` line.
type Entry struct {
	Path  string
	Size  int64
	MTime time.Time
	IsDir bool
}

// RestoreSpec describes one restic restore invocation: the
// snapshot to restore from, the include patterns (in-snapshot
// paths), and the target directory to materialise them under.
type RestoreSpec struct {
	SnapshotID string
	Paths      []string
	Target     string
}

// Client wraps restic for the granular restore flow. Methods are
// invoked from the gRPC handler (List/Browse synchronously) and
// the job runner (Restore asynchronously inside a worker
// goroutine).
type Client interface {
	// ListSnapshots returns every snapshot tagged for the given tenant
	// (`tenant=<id>`). A tenant id is required so no caller can
	// accidentally turn an ownership lookup into a repository-wide list.
	// Errors surface restic's stderr so the handler can fold them into a
	// meaningful gRPC status.
	ListSnapshots(ctx context.Context, tenantID string) ([]Snapshot, error)

	// Browse returns the directory listing for `path` inside
	// `snapshotID`. Empty path = snapshot root. Path traversal
	// (`..`) is rejected by the caller before invocation; this
	// method does no validation of its own.
	Browse(ctx context.Context, snapshotID, path string) ([]Entry, error)

	// Restore materialises the spec's paths under spec.Target by
	// shelling out to `restic restore --include=...
	// --target=...`. Blocking; callers run it inside a worker
	// goroutine.
	Restore(ctx context.Context, spec RestoreSpec) error

	// Dump streams the whole snapshot as a tar archive to w by
	// shelling out to `restic dump --archive tar <snapshotID> /`.
	// Nothing is materialised on disk — the tar stream is forwarded
	// straight to w. Blocking; the caller streams w to its client.
	Dump(ctx context.Context, snapshotID string, w io.Writer) error
}

// CLIClient is the production Client. It reads restic credentials
// from a backupcfg.Store (same source the existing backup runner
// uses) and shells out via platform.EnvExecutor so the passphrase
// is passed in env rather than on the command line — restic reads
// RESTIC_PASSWORD from env and /proc/<pid>/cmdline cannot leak it.
type CLIClient struct {
	cfg    *backupcfg.Store
	exec   platform.Executor
	restic backupcfg.Restic
	// stageFree measures free space on the restore target's filesystem.
	stageFree func(dir string) (uint64, error)
}

// NewCLIClient builds a CLIClient. Both arguments are required:
// the cfg store carries the per-node passphrase + S3 creds, and
// the executor abstracts the subprocess call so tests can plug a
// mock in front of the same Client surface.
func NewCLIClient(cfg *backupcfg.Store, exec platform.Executor) *CLIClient {
	return &CLIClient{cfg: cfg, exec: exec, stageFree: backupcfg.FreeBytes}
}

// resticSnapshot is the slice of restic's `snapshots --json`
// record we parse. Restic emits more fields; ignoring the extras
// keeps the wrapper resilient to non-breaking upstream additions.
type resticSnapshot struct {
	ID       string    `json:"short_id"`
	LongID   string    `json:"id"`
	Time     time.Time `json:"time"`
	Hostname string    `json:"hostname"`
	Tags     []string  `json:"tags"`
}

// resticNode is the per-entry record `restic ls --json` emits.
// The first line is a snapshot summary (`struct_type=snapshot`)
// the parser skips; subsequent lines are nodes.
type resticNode struct {
	StructType string    `json:"struct_type"`
	Name       string    `json:"name"`
	Type       string    `json:"type"`
	Path       string    `json:"path"`
	Size       int64     `json:"size"`
	MTime      time.Time `json:"mtime"`
}

// ListSnapshots returns every snapshot tagged for the tenant. Restic applies
// `--tag tenant=<id>` server-side, and parseSnapshots repeats an exact local
// tag check as defense in depth so unknown tenants return an empty slice and
// older substring-matching behavior cannot widen the result.
func (c *CLIClient) ListSnapshots(ctx context.Context, tenantID string) ([]Snapshot, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return nil, errors.New("restore: tenant_id required")
	}
	args := []string{"snapshots", "--json", "--tag", "tenant=" + tenantID}
	out, err := c.runRestic(ctx, args...)
	if err != nil {
		return nil, err
	}
	return parseSnapshots(out, tenantID)
}

// parseSnapshots decodes restic's snapshots --json output into the
// package's Snapshot struct. Restic emits a JSON array. When the
// tenant tag filter is server-applied (--tag tenant=<id>) the
// array is already filtered; the local check is a defensive
// belt-and-braces measure because restic's filter behaviour
// across major versions has shifted (earlier versions matched
// substring tags).
func parseSnapshots(stdout, tenantID string) ([]Snapshot, error) {
	stdout = strings.TrimSpace(stdout)
	if stdout == "" {
		return nil, nil
	}
	var raw []resticSnapshot
	if err := json.Unmarshal([]byte(stdout), &raw); err != nil {
		return nil, fmt.Errorf("parse restic snapshots json: %w", err)
	}
	out := make([]Snapshot, 0, len(raw))
	for _, s := range raw {
		if tenantID != "" && !hasExclusiveTenantTag(s.Tags, tenantID) {
			continue
		}
		if s.LongID == "" {
			return nil, errors.New("parse restic snapshots json: full snapshot id missing")
		}
		id := s.ID
		if id == "" {
			id = s.LongID
		}
		out = append(out, Snapshot{
			ID:     id,
			FullID: s.LongID,
			Time:   s.Time,
			Host:   s.Hostname,
			Tags:   append([]string(nil), s.Tags...),
		})
	}
	return out, nil
}

func hasExclusiveTenantTag(tags []string, tenantID string) bool {
	want := "tenant=" + tenantID
	found := false
	for _, tag := range tags {
		if !strings.HasPrefix(tag, "tenant=") {
			continue
		}
		if found || tag != want {
			return false
		}
		found = true
	}
	return found
}

// Browse returns the directory listing for `path` inside
// `snapshotID`. Empty path = snapshot root; restic ls accepts
// that as omitting the trailing positional arg.
func (c *CLIClient) Browse(ctx context.Context, snapshotID, path string) ([]Entry, error) {
	if snapshotID == "" {
		return nil, errors.New("restore: snapshot_id required")
	}
	args := []string{"ls", "--json", snapshotID}
	if path != "" {
		args = append(args, path)
	}
	out, err := c.runRestic(ctx, args...)
	if err != nil {
		return nil, err
	}
	return parseLs(out, path)
}

// parseLs walks restic's --json ls stream and returns the direct
// children of `parent`. Empty parent returns the snapshot root.
//
// restic emits one JSON object per line: the first carries
// struct_type=snapshot (metadata), the rest carry struct_type=node
// for every file/dir in the snapshot under the requested path. The
// node stream is depth-first; the parser keeps only entries whose
// parent directory equals `parent` so callers see a flat
// `ls`-style listing instead of a recursive dump.
func parseLs(stdout, parent string) ([]Entry, error) {
	cleanParent := strings.TrimSuffix(parent, "/")
	out := make([]Entry, 0)
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var node resticNode
		if err := json.Unmarshal([]byte(line), &node); err != nil {
			// One malformed line should not poison the listing —
			// restic occasionally prepends a non-json banner on
			// older versions. Log via the caller; the parser
			// stays silent.
			continue
		}
		if node.StructType != "node" || node.Path == "" {
			continue
		}
		nodeDir, nodeBase := splitPath(node.Path)
		if nodeBase == "" {
			continue
		}
		// Direct-children filter: only nodes whose parent equals
		// `parent`. For the snapshot root (parent=""), restic's
		// node paths start with "/", so the immediate children
		// have nodeDir=="" (after TrimPrefix("/")) — handled by
		// the same equality test.
		if nodeDir != cleanParent {
			continue
		}
		out = append(out, Entry{
			Path:  node.Path,
			Size:  node.Size,
			MTime: node.MTime,
			IsDir: node.Type == "dir",
		})
	}
	return out, nil
}

// splitPath returns (dir, base) for an absolute path. dir is the
// parent directory without a trailing slash; for "/foo" it is "".
// The split is done by hand because filepath.Split keeps the
// trailing slash on dir, and using path.Split would still leave
// "/" for top-level entries which complicates the equality test
// in parseLs.
func splitPath(p string) (dir, base string) {
	if p == "" {
		return "", ""
	}
	// Strip a single trailing slash so "/foo/" and "/foo" agree.
	if len(p) > 1 && p[len(p)-1] == '/' {
		p = p[:len(p)-1]
	}
	idx := strings.LastIndex(p, "/")
	if idx < 0 {
		return "", p
	}
	return p[:idx], p[idx+1:]
}

// Restore materialises spec.Paths under spec.Target by invoking
// `restic restore <snapshot> --target=<target> --include=<path>`
// once per path. restic accepts repeated --include flags, so a
// single subprocess covers any number of paths. The paths are tenant
// content of any size, sparse or not: --sparse keeps holes as holes, and
// the restore is refused before restic writes anything when the selected
// files would not leave backupcfg.StageHeadroomBytes free on the target's
// filesystem.
func (c *CLIClient) Restore(ctx context.Context, spec RestoreSpec) error {
	if spec.SnapshotID == "" {
		return errors.New("restore: snapshot_id required")
	}
	if spec.Target == "" {
		return errors.New("restore: target required")
	}
	if len(spec.Paths) == 0 {
		return errors.New("restore: at least one path required")
	}
	args := []string{"restore", spec.SnapshotID, "--target", spec.Target}
	for _, p := range spec.Paths {
		if strings.TrimSpace(p) == "" {
			return errors.New("restore: empty path")
		}
		if strings.ContainsAny(p, `*?[]`) {
			return errors.New("restore: pattern metacharacter in path")
		}
		args = append(args, "--include", p)
	}
	need, err := c.restoreSize(ctx, spec)
	if err != nil {
		return err
	}
	return backupcfg.WithRestoreStage(ctx, func() error {
		if err := backupcfg.CheckStageSpace(spec.Target, need, c.stageFree); err != nil {
			return err
		}
		_, err := c.runRestic(ctx, append(args, "--sparse")...)
		return err
	})
}

// restoreSize streams the snapshot listing: its size depends on the entire
// tenant tree, even when the restore selects only one file. Closing the read
// end on a parse failure stops the subprocess through StreamExecutor.
func (c *CLIClient) restoreSize(ctx context.Context, spec RestoreSpec) (uint64, error) {
	if c.cfg == nil || !c.cfg.IsConfigured() {
		return 0, errors.New("restore: restic not configured (push SetBackupConfig first)")
	}
	exec, ok := c.exec.(platform.StreamExecutor)
	if !ok {
		return 0, errors.New("restore: executor does not support streaming commands")
	}
	reader, writer := io.Pipe()
	type sizeResult struct {
		size uint64
		err  error
	}
	parsed := make(chan sizeResult, 1)
	go func() {
		size, err := readIncludedSize(reader, spec.Paths)
		closeErr := reader.CloseWithError(err)
		parsed <- sizeResult{size, errors.Join(err, closeErr)}
	}()
	res, err := exec.RunEnvStream(ctx, resticEnv(c.cfg.Get()), writer, "restic",
		c.restic.Args(ctx, c.exec, "ls", "--json", spec.SnapshotID)...)
	if err == nil && res.ExitCode != 0 {
		err = fmt.Errorf("restic ls exit %d", res.ExitCode)
	}
	closeErr := writer.CloseWithError(err)
	result := <-parsed
	if err := errors.Join(err, closeErr, result.err); err != nil {
		return 0, fmt.Errorf("read restore size: %w", err)
	}
	return result.size, nil
}

// includedSize sums the logical sizes of the files in restic's `ls --json`
// listing that a restore of paths writes: each path itself and everything
// below it, as restic's --include selects them. A sparse file counts in
// full, an upper bound on what --sparse writes.
func includedSize(listing string, paths []string) (uint64, error) {
	return readIncludedSize(strings.NewReader(listing), paths)
}

func readIncludedSize(listing io.Reader, paths []string) (uint64, error) {
	var total uint64
	scanner := bufio.NewScanner(listing)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var node resticNode
		if err := json.Unmarshal([]byte(line), &node); err != nil {
			return 0, fmt.Errorf("parse restic ls json: %w", err)
		}
		if node.StructType != "node" || node.Type != "file" || !includedPath(node.Path, paths) {
			continue
		}
		if node.Size < 0 {
			return 0, fmt.Errorf("restic ls: negative size for %s", node.Path)
		}
		size := uint64(node.Size) // #nosec G115 -- checked non-negative above
		if total > math.MaxUint64-size {
			return math.MaxUint64, nil
		}
		total += size
	}
	if err := scanner.Err(); err != nil {
		return 0, fmt.Errorf("read restic ls json: %w", err)
	}
	return total, nil
}

func includedPath(p string, paths []string) bool {
	for _, include := range paths {
		if p == include || strings.HasPrefix(p, strings.TrimSuffix(include, "/")+"/") {
			return true
		}
	}
	return false
}

// Dump streams the entire snapshot as a tar archive to w. restic's
// `dump --archive tar <snapshot> /` walks the snapshot root and emits
// a tarball on stdout, which the streaming executor forwards to w
// without buffering it in full or staging it on agent disk. The
// passphrase rides in env, not argv.
func (c *CLIClient) Dump(ctx context.Context, snapshotID string, w io.Writer) error {
	snapshotID = strings.TrimSpace(snapshotID)
	if snapshotID == "" {
		return errors.New("restore: snapshot_id required")
	}
	if w == nil {
		return errors.New("restore: archive writer required")
	}
	if c.cfg == nil || !c.cfg.IsConfigured() {
		return errors.New("restore: restic not configured (push SetBackupConfig first)")
	}
	streamExec, ok := c.exec.(platform.StreamExecutor)
	if !ok {
		return errors.New("restore: executor does not support streaming commands")
	}
	env := resticEnv(c.cfg.Get())
	res, err := streamExec.RunEnvStream(ctx, env, w, "restic", c.restic.Args(ctx, c.exec, "dump", "--archive", "tar", snapshotID, "/")...)
	if err != nil {
		return fmt.Errorf("restic dump: %w (stderr: %s)", err, strings.TrimSpace(res.Stderr))
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("restic dump exit %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return nil
}

// runRestic is the shared subprocess helper. Mirrors the envelope
// the existing backup.Runner uses — read creds from
// backupcfg.Store, pass the passphrase in env (not argv), fold
// stderr into the error on non-zero exit. Duplicating the helper
// here (rather than exporting it from internal/backup) keeps the
// two packages decoupled; the production wire only feeds restic
// from one place even though both packages can independently
// invoke it.
func (c *CLIClient) runRestic(ctx context.Context, args ...string) (string, error) {
	if c.cfg == nil || !c.cfg.IsConfigured() {
		return "", errors.New("restore: restic not configured (push SetBackupConfig first)")
	}
	envExec, ok := c.exec.(platform.EnvExecutor)
	if !ok {
		return "", errors.New("restore: executor does not support env-injected commands")
	}
	env := resticEnv(c.cfg.Get())
	res, err := envExec.RunEnv(ctx, env, "restic", c.restic.Args(ctx, c.exec, args[0], args[1:]...)...)
	if err != nil {
		return res.Stdout, fmt.Errorf("restic %s: %w (stderr: %s)", args[0], err, strings.TrimSpace(res.Stderr))
	}
	if res.ExitCode != 0 {
		return res.Stdout, fmt.Errorf("restic %s exit %d: %s", args[0], res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return res.Stdout, nil
}

// resticEnv assembles the env-var slice every restic invocation
// receives. Matches internal/backup.Runner.resticEnv so a single
// node serves both whole-tenant and granular flows from the same
// credential set.
func resticEnv(cfg backupcfg.Settings) []string {
	env := []string{
		"RESTIC_REPOSITORY=" + cfg.RepoURL,
		"RESTIC_PASSWORD=" + cfg.RepoPassphrase,
		"AWS_ACCESS_KEY_ID=" + cfg.S3AccessKey,
		"AWS_SECRET_ACCESS_KEY=" + cfg.S3SecretKey,
	}
	if cfg.S3Region != "" {
		env = append(env, "AWS_DEFAULT_REGION="+cfg.S3Region)
	}
	if cfg.S3Endpoint != "" {
		env = append(env, "AWS_S3_ENDPOINT="+cfg.S3Endpoint)
	}
	return env
}
