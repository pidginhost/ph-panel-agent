package usage

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

const tenantCgroupPrefix = "tenant-"

// tenantCgroupFile resolves an agent-owned cgroup control file without letting
// untrusted desired-state usernames or file names escape the configured root.
func tenantCgroupFile(base, username, file string) (string, error) {
	if err := platform.ValidateUsername(username); err != nil {
		return "", fmt.Errorf("usage: invalid tenant username: %w", err)
	}
	if file == "" || file == "." || file == ".." || strings.ContainsAny(file, `/\`) {
		return "", fmt.Errorf("usage: invalid cgroup file %q", file)
	}
	return filepath.Join(base, tenantCgroupPrefix+username, file), nil
}
