package update

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
)

// VerifySHA256 checks that the file at filePath has the expected SHA-256 hex hash.
func VerifySHA256(filePath, expectedHex string) error {
	f, err := os.Open(filePath) // #nosec G304 -- filePath is the agent-controlled downloaded-binary path
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("hash: %w", err)
	}

	actual := hex.EncodeToString(h.Sum(nil))
	if actual != expectedHex {
		return fmt.Errorf("sha256 mismatch: expected %s, got %s", expectedHex, actual)
	}
	return nil
}

// VerifyGPG verifies a detached GPG signature against a keyring file.
// Shells out to gpg for reliability (Go openpgp libraries are deprecated/unmaintained).
func VerifyGPG(filePath string, signature []byte, keyringPath string) error {
	// Write signature to temp file
	sigFile, err := os.CreateTemp("", "phpanel-sig-*.gpg")
	if err != nil {
		return fmt.Errorf("create sig temp: %w", err)
	}
	defer os.Remove(sigFile.Name())
	if _, err := sigFile.Write(signature); err != nil {
		sigFile.Close()
		return err
	}
	sigFile.Close()

	cmd := exec.Command("gpg", "--no-default-keyring", "--keyring", keyringPath, // #nosec G204 -- args are agent-controlled: keyring from config, files from agent temp dir
		"--verify", sigFile.Name(), filePath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("gpg verification failed: %s: %w", string(output), err)
	}
	return nil
}
