package mail

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// A mailbox row records storage, not permission to serve its domain.
// login_senders includes remote domains, forwarder-only domains and exact
// addresses grandfathered after a verified domain was removed.
func readSenderDomains(dir, username string) (map[string]struct{}, error) {
	body, err := os.ReadFile(filepath.Join(dir, loginSenderMapFile)) // #nosec G304 -- agent-managed mail map directory
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", loginSenderMapFile, err)
	}
	return senderDomains(string(body), username)
}

// An empty username selects the entire aggregate for DKIM.
func senderDomains(body, username string) (map[string]struct{}, error) {
	domains := make(map[string]struct{})
	for _, line := range strings.Split(body, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if len(fields) != 2 {
			return nil, fmt.Errorf("invalid %s row", loginSenderMapFile)
		}
		senders := strings.Split(fields[1], ",")
		if senders[0] != fields[0] {
			return nil, fmt.Errorf("invalid %s account", loginSenderMapFile)
		}
		if username != "" && fields[0] != username {
			continue
		}
		for _, sender := range senders[1:] {
			_, domain, err := parseForwarderSource(sender)
			if err != nil {
				return nil, fmt.Errorf("invalid %s sender: %w", loginSenderMapFile, err)
			}
			domains[domain] = struct{}{}
		}
	}
	return domains, nil
}

// Grandfather only permissions the tenant already had. Removing an
// unverified domain can leave its mailbox in desired state indefinitely.
func (p *Provisioner) verifiedForeignMailboxes(username string, foreign []foreignMailbox, unverified map[string]struct{}) ([]foreignMailbox, error) {
	if len(foreign) == 0 {
		return nil, nil
	}
	// A partial pass can leave either side ahead. Neither a grant
	// awaiting publication nor an unfinished withdrawal is authority.
	previous, err := readSenderDomains(p.tenantDir(username), username)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	published, err := readSenderDomains(p.dataDir, username)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	kept := foreign[:0]
	for _, m := range foreign {
		_, granted := previous[m.domain]
		_, live := published[m.domain]
		if !granted || !live {
			unverified[m.domain] = struct{}{}
		}
		if _, skip := unverified[m.domain]; !skip {
			kept = append(kept, m)
		}
	}
	return kept, nil
}

// Postfix resolves domains and mailbox addresses in separate node-wide
// maps. A second tenant making a domain local would activate every retained
// mailbox on it. Check both orders before publishing either contribution.
func (p *Provisioner) checkMailboxRouting(tenant *provisioner.TenantInfo, loginSenders string, unverified map[string]struct{}) error {
	active, err := senderDomains(loginSenders, tenant.Username)
	if err != nil {
		return err
	}
	held := make(map[string]struct{})
	for _, email := range tenant.Emails {
		_, domain, _, _ := splitAddress(email.Address)
		if _, skip := unverified[domain]; skip {
			held[domain] = struct{}{}
		}
	}
	if len(active)+len(held) == 0 {
		return nil
	}
	root := filepath.Join(p.dataDir, "tenants")
	entries, err := os.ReadDir(root)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read mail tenants: %w", err)
	}
	for _, e := range entries {
		if !e.IsDir() || e.Name() == tenant.Username {
			continue
		}
		dir := filepath.Join(root, e.Name())
		senders, err := readSenderDomains(dir, e.Name())
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if len(held) != 0 {
			// A failed withdrawal can leave a local route even after
			// the tenant's sender fragment has been cleared.
			body, err := os.ReadFile(filepath.Join(dir, "domains")) // #nosec G304 -- agent-managed mail fragment
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("read domains for tenant %q: %w", e.Name(), err)
			}
			local := postfixMapKeys(string(body))
			for domain := range held {
				_, routed := local[domain]
				_, authorized := senders[domain]
				if routed || authorized {
					return fmt.Errorf("unverified mailbox domain %q already served by tenant %q", domain, e.Name())
				}
			}
		}
		if len(active) == 0 {
			continue
		}
		mailboxes, err := provisionedMailboxes(dir)
		if err != nil {
			return err
		}
		for address := range mailboxes {
			_, domain, _, _ := splitAddress(address)
			_, allowed := senders[domain]
			if _, wanted := active[domain]; wanted && !allowed {
				return fmt.Errorf("domain %q has an unverified mailbox in tenant %q", domain, e.Name())
			}
		}
	}
	return nil
}
