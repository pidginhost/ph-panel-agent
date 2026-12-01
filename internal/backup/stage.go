package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DefaultStageRoot is the root-only parent directory under which
// per-tenant stage dirs land, and where granular restores unpack a
// snapshot before the tenant's file worker places it. Single root
// keeps janitor scripts simple ("nuke /var/lib/phpanel/backup-stage
// on agent restart") and lets the FS layout track tenant lifecycle
// without an extra index.
const DefaultStageRoot = "/var/lib/phpanel/backup-stage"

// tenantStageDir is the per-tenant stage path. Username is used
// (not tenant id) so a human reading the agent's working tree
// can match a stage dir to a posix account. Concurrent runs for
// the same tenant are serialised one level up by the per-tenant
// ApplyChange lock; same-username collision isn't a runtime
// concern here.
func (r *Runner) tenantStageDir(username string) string {
	return filepath.Join(r.stageRoot, username)
}

func (r *Runner) tenantRestoreRoot(username string) string {
	return filepath.Join(r.stageRoot, ".restore-"+username)
}

func (r *Runner) restoredStageDir(restoreRoot, username string) string {
	return restoredAbsolutePath(restoreRoot, r.tenantStageDir(username))
}

func restoredAbsolutePath(restoreRoot, absPath string) string {
	clean := filepath.Clean(absPath)
	return filepath.Join(restoreRoot, strings.TrimPrefix(clean, string(os.PathSeparator)))
}

// prepareStage wipes any prior stage contents (a leftover from a
// crashed run) and re-creates the dir 0700 owned by root. DB
// dumps and the manifest land here; restic backs up the whole
// directory in one snapshot pass.
func (r *Runner) prepareStage(username string) (string, error) {
	dir := r.tenantStageDir(username)
	if err := os.RemoveAll(dir); err != nil {
		return "", fmt.Errorf("clear stage: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create stage: %w", err)
	}
	return dir, nil
}

// cleanupStage removes the stage dir; called whether the run
// succeeded or failed so a crashed run does not leak DB dumps
// onto disk.
func (r *Runner) cleanupStage(username string) error {
	if err := os.RemoveAll(r.tenantStageDir(username)); err != nil {
		return fmt.Errorf("cleanup stage: %w", err)
	}
	return nil
}

func (r *Runner) prepareRestoreRoot(username string) (string, error) {
	dir := r.tenantRestoreRoot(username)
	if err := os.RemoveAll(dir); err != nil {
		return "", fmt.Errorf("clear restore root: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create restore root: %w", err)
	}
	return dir, nil
}

func (r *Runner) cleanupRestoreRoot(username string) error {
	if err := os.RemoveAll(r.tenantRestoreRoot(username)); err != nil {
		return fmt.Errorf("cleanup restore root: %w", err)
	}
	return nil
}

// manifestEntry describes one file in the stage dir for the
// per-snapshot manifest. The runner aggregates these into a
// single manifest.json that lands inside the snapshot, so a
// future restore can verify dump integrity before reload.
type manifestEntry struct {
	Filename  string `json:"filename"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

// writeManifest computes a sha256 of every dump file in the
// stage dir and writes manifest.json alongside them. Returns the
// sha256 of the manifest itself so the panel catalog row can
// store an integrity hash that doubles as a "did the snapshot
// match what we expected" check on restore.
func writeManifest(stageDir string) (string, error) {
	entries, err := os.ReadDir(stageDir)
	if err != nil {
		return "", fmt.Errorf("read stage: %w", err)
	}
	var rows []manifestEntry
	for _, e := range entries {
		if e.IsDir() || e.Name() == "manifest.json" {
			continue
		}
		path := filepath.Join(stageDir, e.Name())
		row, err := hashFile(path, e.Name())
		if err != nil {
			return "", err
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Filename < rows[j].Filename })

	body, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal manifest: %w", err)
	}
	manifestPath := filepath.Join(stageDir, "manifest.json")
	if err := os.WriteFile(manifestPath, body, 0o600); err != nil { // #nosec G306 -- 0600 is correct
		return "", fmt.Errorf("write manifest: %w", err)
	}

	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), nil
}

func verifyRestoreManifest(stageDir string, databases []DatabaseRef) error {
	manifestPath := filepath.Join(stageDir, "manifest.json")
	body, err := os.ReadFile(manifestPath) // #nosec G304 -- stageDir is controlled by runner restore staging
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	var rows []manifestEntry
	if err := json.Unmarshal(body, &rows); err != nil {
		return fmt.Errorf("parse manifest: %w", err)
	}
	byName := make(map[string]manifestEntry, len(rows))
	for _, row := range rows {
		byName[row.Filename] = row
	}
	for _, db := range databases {
		name := dumpFilename(db.Engine, db.Name)
		want, ok := byName[name]
		if !ok {
			return fmt.Errorf("manifest missing dump %s", name)
		}
		got, err := hashFile(filepath.Join(stageDir, name), name)
		if err != nil {
			return err
		}
		if got.SizeBytes != want.SizeBytes || got.SHA256 != want.SHA256 {
			return fmt.Errorf("manifest mismatch for %s", name)
		}
	}
	return nil
}

func hashFile(path, name string) (manifestEntry, error) {
	f, err := os.Open(path) // #nosec G304 -- path comes from filepath.Join under our stage dir
	if err != nil {
		return manifestEntry{}, fmt.Errorf("open %s: %w", name, err)
	}
	defer f.Close() //nolint:errcheck

	info, err := f.Stat()
	if err != nil {
		return manifestEntry{}, fmt.Errorf("stat %s: %w", name, err)
	}

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return manifestEntry{}, fmt.Errorf("hash %s: %w", name, err)
	}

	return manifestEntry{
		Filename:  name,
		SizeBytes: info.Size(),
		SHA256:    hex.EncodeToString(h.Sum(nil)),
	}, nil
}
