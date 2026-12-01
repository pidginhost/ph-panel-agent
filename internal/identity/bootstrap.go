package identity

import (
	"os"
	"path/filepath"
)

// IsBootstrapped checks whether the agent has already been registered.
// All three regular files must exist. Finalize publishes agent-cert.pem last,
// after persisting the CA and agent ID, so incomplete attempts remain retryable.
func IsBootstrapped(certsDir string) bool {
	for _, name := range []string{"agent-key.pem", "agent-cert.pem", "ca-cert.pem"} {
		if info, err := os.Stat(filepath.Join(certsDir, name)); err != nil || !info.Mode().IsRegular() {
			return false
		}
	}
	return true
}
