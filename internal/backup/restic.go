package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
)

// resticEnv assembles the env-var slice every restic invocation
// receives. restic reads RESTIC_REPOSITORY + RESTIC_PASSWORD plus
// AWS_* for S3 endpoints; passing through env keeps the
// passphrase off the command line (where /proc/<pid>/cmdline
// would otherwise leak it).
func (r *Runner) resticEnv() []string {
	cfg := r.cfg.Get()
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

// runRestic shells out to restic with the given args, env-injected
// from the active config. Returns stdout on success; stderr is
// folded into the error on failure so the panel can surface
// "wrong passphrase" / "bucket missing" without log scraping.
func (r *Runner) runRestic(ctx context.Context, args ...string) (string, error) {
	return r.runResticReading(ctx, "", args...)
}

// runResticReading is runRestic for a restic call that reads the tenant
// home: a root agent runs it inside the source view of home.
func (r *Runner) runResticReading(ctx context.Context, home string, args ...string) (string, error) {
	if !r.cfg.IsConfigured() {
		return "", errors.New("backup: restic not configured (push SetBackupConfig first)")
	}
	envExec, ok := r.exec.(platform.EnvExecutor)
	if !ok {
		return "", errors.New("backup: executor does not support env-injected commands")
	}
	command, cmdArgs := "restic", r.restic.Args(ctx, r.exec, args[0], args[1:]...)
	if home != "" && r.sourceView != "" {
		command, cmdArgs = r.sourceView, append([]string{SourceViewFlag, home, "--"}, cmdArgs...)
	}
	res, err := envExec.RunEnv(ctx, r.resticEnv(), command, cmdArgs...)
	if err != nil {
		return res.Stdout, fmt.Errorf("restic %s: %w (stderr: %s)", args[0], err, strings.TrimSpace(res.Stderr))
	}
	if res.ExitCode != 0 {
		return res.Stdout, fmt.Errorf("restic %s exit %d: %s", args[0], res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return res.Stdout, nil
}

// resticBackupSummary parses restic's JSON output (`--json`) for a
// single backup invocation. restic prints multiple JSON objects;
// the final summary line is the one we care about.
type resticBackupSummary struct {
	MessageType  string  `json:"message_type"`
	SnapshotID   string  `json:"snapshot_id"`
	TotalBytes   int64   `json:"total_bytes_processed"`
	DataAdded    int64   `json:"data_added"`
	FilesNew     int     `json:"files_new"`
	FilesChanged int     `json:"files_changed"`
	DurationSecs float64 `json:"total_duration"`
}

// parseBackupSummary scans restic's --json stdout for the final
// summary record. Restic streams progress lines too; we only need
// the line where message_type=="summary".
func parseBackupSummary(stdout string) (*resticBackupSummary, error) {
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var msg resticBackupSummary
		if err := json.Unmarshal([]byte(line), &msg); err != nil {
			continue
		}
		if msg.MessageType == "summary" {
			return &msg, nil
		}
	}
	return nil, errors.New("restic: no summary record in --json output")
}
