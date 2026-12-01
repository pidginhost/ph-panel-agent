package mail

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

const pendingMailboxRemovalsFile = "pending-mailbox-removals"

// planMailboxRemovals retains unfinished deletions and detects removals from
// the last fragment even when a failed apply already saved the desired state.
// Only recorded addresses authorize deletion; never infer it from disk names.
func planMailboxRemovals(td string, tenant *provisioner.TenantInfo, provisioned map[string]struct{}) (map[string]struct{}, error) {
	body, err := os.ReadFile(filepath.Join(td, pendingMailboxRemovalsFile)) // #nosec G304 -- td is the agent-managed tenant fragment directory
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("read pending mailbox removals: %w", err)
	}
	pending := make(map[string]struct{})
	for _, line := range strings.Split(string(body), "\n") {
		if line == "" {
			continue
		}
		address, _, _, ok := splitAddress(line)
		if !ok || address != line {
			return nil, fmt.Errorf("invalid pending mailbox removal in %s", td)
		}
		pending[address] = struct{}{}
	}
	live := make(map[string]struct{}, len(tenant.Emails))
	for _, email := range tenant.Emails {
		address, _, _, err := parseMailboxAddress(email.Address)
		if err != nil {
			return nil, fmt.Errorf("validate live mailbox: %w", err)
		}
		live[address] = struct{}{}
	}
	for _, email := range tenant.RemovedEmails {
		address, _, _, ok := splitAddress(email.Address)
		if !ok {
			return nil, fmt.Errorf("invalid removed mailbox address %q", email.Address)
		}
		if _, exists := live[address]; !exists {
			pending[address] = struct{}{}
		}
	}
	for address := range provisioned {
		if _, exists := live[address]; !exists {
			pending[address] = struct{}{}
		}
	}
	return pending, nil
}

// saveMailboxRemovals makes cleanup intent durable before a fragment can
// forget an address. Clearing it is durable before a recreation can proceed.
func saveMailboxRemovals(td string, pending map[string]struct{}) error {
	path := filepath.Join(td, pendingMailboxRemovalsFile)
	if len(pending) == 0 {
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			return nil
		} else if err != nil {
			return fmt.Errorf("stat pending mailbox removals: %w", err)
		}
	}
	addresses := make([]string, 0, len(pending))
	for address := range pending {
		addresses = append(addresses, address)
	}
	sort.Strings(addresses)
	body := strings.Join(addresses, "\n")
	if body != "" {
		body += "\n"
	}
	if _, err := atomicWriteFile(path, []byte(body), 0600); err != nil {
		return fmt.Errorf("save pending mailbox removals: %w", err)
	}
	dir, err := os.Open(td) // #nosec G304 -- td is the agent-managed tenant fragment directory
	if err != nil {
		return fmt.Errorf("open pending mailbox removal directory: %w", err)
	}
	if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
		return fmt.Errorf("sync pending mailbox removals: %w", err)
	}
	return nil
}
