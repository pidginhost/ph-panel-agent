package update

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
)

const (
	binDir  = "/var/lib/phpanel/bin"
	binName = "phpanel-agent"
)

// Updater handles the hot-patch update flow.
type Updater struct {
	gpgKeyPath string
	profiled   func() (bool, error)
	enrolled   func() (bool, error) // DNS cluster enrollment; nil allows any version
}

func NewUpdater(gpgKeyPath string) *Updater {
	return &Updater{gpgKeyPath: gpgKeyPath}
}

// Apply downloads, verifies, tests, and replaces the agent binary.
func (u *Updater) Apply(ctx context.Context, version, downloadURL, sha256Checksum string, gpgSignature []byte) error {
	slog.Info("starting update", "version", version, "url", downloadURL)

	newPath := filepath.Join(binDir, binName+".new")
	currentPath := filepath.Join(binDir, binName)
	prevPath := filepath.Join(binDir, binName+".prev")

	// 1. Download
	if err := downloadFile(ctx, downloadURL, newPath); err != nil {
		return fmt.Errorf("download: %w", err)
	}

	// 2. Verify SHA-256
	if err := VerifySHA256(newPath, sha256Checksum); err != nil {
		os.Remove(newPath)
		return fmt.Errorf("checksum: %w", err)
	}

	// 3. Verify GPG signature
	if err := VerifyGPG(newPath, gpgSignature, u.gpgKeyPath); err != nil {
		os.Remove(newPath)
		return fmt.Errorf("gpg: %w", err)
	}

	// 4. The version the signed binary carries must pass the node
	// floor too; the requested version is only what the panel asked for.
	if err := checkBinaryFloor(newPath, u.enrolled, u.profiled); err != nil {
		os.Remove(newPath)
		return err
	}

	// 5. Self-test
	if err := os.Chmod(newPath, 0755); err != nil { // #nosec G302 -- new binary must be executable
		os.Remove(newPath)
		return err
	}
	cmd := exec.CommandContext(ctx, newPath, "--self-test") // #nosec G204 -- newPath is the freshly-downloaded agent binary being self-tested
	if output, err := cmd.CombinedOutput(); err != nil {
		os.Remove(newPath)
		return fmt.Errorf("self-test failed: %s: %w", string(output), err)
	}

	// 6. Backup current
	if err := copyFile(currentPath, prevPath); err != nil {
		slog.Warn("could not backup current binary", "error", err)
	}

	// 7. Replace (atomic rename)
	if err := os.Rename(newPath, currentPath); err != nil {
		os.Remove(newPath)
		return fmt.Errorf("replace binary: %w", err)
	}

	slog.Info("update applied, restarting", "version", version)

	// 8. Restart via systemd (fire-and-forget; the process will be replaced)
	if err := exec.Command("systemctl", "restart", "phpanel-agent").Start(); err != nil {
		slog.Warn("systemctl restart failed", "error", err)
	}
	return nil
}

func downloadFile(ctx context.Context, url, destPath string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download returned %d", resp.StatusCode)
	}
	out, err := os.Create(destPath) // #nosec G304 -- destPath is under the agent-controlled update directory
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, resp.Body)
	return err
}

func copyFile(src, dst string) error {
	in, err := os.Open(src) // #nosec G304 -- src is the agent's own current binary path
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst) // #nosec G304 -- dst is the agent-controlled backup path
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}
