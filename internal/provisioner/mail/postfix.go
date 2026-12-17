package mail

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

const (
	virtualMailboxMapFile = "virtual_mailbox_maps"
	virtualAliasMapFile   = "virtual_alias_maps"
	virtualUIDMapFile     = "virtual_uid_map"
	virtualGIDMapFile     = "virtual_gid_map"
)

// writeVirtualMailboxMap writes the Postfix virtual_mailbox_maps file.
// Each line has the format:
//
//	user@domain\t<tenant>/Maildir/<domain>/<local>/Maildir/
//
// Phase 6 prefixes the path with the owning tenant's username so the
// emitted entry resolves to /home/<tenant>/Maildir/<domain>/<local>/
// when concatenated with virtual_mailbox_base=/home in main.cf.
//
// Postfix main.cf must point virtual_mailbox_maps at the per-tenant
// file (e.g. hash:<dataDir>/<tenant>/virtual_mailbox_maps) for the
// map to take effect. This is operator-configured, not agent-managed.
func writeVirtualMailboxMap(dataDir string, emails []provisioner.EmailInfo, tenantUsername string) (bool, error) {
	if err := platform.ValidateUsername(tenantUsername); err != nil {
		return false, fmt.Errorf("write virtual_mailbox_maps: %w", err)
	}
	var sb strings.Builder
	for _, e := range emails {
		address, domain, local, err := parseMailboxAddress(e.Address)
		if err != nil {
			return false, fmt.Errorf("invalid email address %q: %w", e.Address, err)
		}
		fmt.Fprintf(&sb, "%s\t%s/Maildir/%s/%s/Maildir/\n", address, tenantUsername, domain, local)
	}

	dest := filepath.Join(dataDir, virtualMailboxMapFile)
	if err := os.MkdirAll(dataDir, 0755); err != nil { // #nosec G301 -- postfix reads this dir via its unprivileged user
		return false, fmt.Errorf("create mail data dir %s: %w", dataDir, err)
	}
	changed, err := atomicWriteFile(dest, []byte(sb.String()), 0644) // #nosec G306 -- postfix needs to read this map
	if err != nil {
		return false, fmt.Errorf("write virtual_mailbox_maps: %w", err)
	}
	return changed, nil
}

// writeVirtualUIDMap and writeVirtualGIDMap emit per-address hash
// files Postfix uses to set the LMTP delivery uid/gid for each
// mailbox. Phase 6 retires the legacy static:5000 (vmail) mapping in
// favour of the owning tenant's resolved uid/gid.
//
// Format per line: user@domain\t<numeric uid|gid>. Postfix's hash
// driver needs `postmap` to compile the .db, mirroring the existing
// mailboxes/domains/aliases handling.
func writeVirtualUIDMap(dataDir string, emails []provisioner.EmailInfo, ownerUID int) (bool, error) {
	return writeVirtualOwnerMap(dataDir, virtualUIDMapFile, emails, ownerUID)
}

func writeVirtualGIDMap(dataDir string, emails []provisioner.EmailInfo, ownerGID int) (bool, error) {
	return writeVirtualOwnerMap(dataDir, virtualGIDMapFile, emails, ownerGID)
}

func writeVirtualOwnerMap(dataDir, file string, emails []provisioner.EmailInfo, ownerID int) (bool, error) {
	if len(emails) > 0 && ownerID <= 0 {
		return false, fmt.Errorf("write %s: owner id must be positive (got %d)", file, ownerID)
	}
	var sb strings.Builder
	for _, e := range emails {
		address, _, _, err := parseMailboxAddress(e.Address)
		if err != nil {
			return false, fmt.Errorf("invalid email address %q: %w", e.Address, err)
		}
		fmt.Fprintf(&sb, "%s\t%d\n", address, ownerID)
	}
	dest := filepath.Join(dataDir, file)
	if err := os.MkdirAll(dataDir, 0755); err != nil { // #nosec G301 -- postfix reads this dir via its unprivileged user
		return false, fmt.Errorf("create mail data dir %s: %w", dataDir, err)
	}
	changed, err := atomicWriteFile(dest, []byte(sb.String()), 0644) // #nosec G306 -- postfix needs to read this map
	if err != nil {
		return false, fmt.Errorf("write %s: %w", file, err)
	}
	return changed, nil
}

// writeVirtualAliasMap writes the Postfix virtual_alias_maps file.
// Each line has the format: source\tdestination[,destination...]. Postfix reads the
// resulting hash map after postmap rebuilds it and forwards matching
// mail to the destination. Postfix main.cf must carry
//
//	virtual_alias_maps = hash:<dataDir>/<tenant>/virtual_alias_maps
//
// for the map to take effect — same precondition as the mailbox
// map. This is operator-configured, not agent-managed.
//
// Postfix looks every recipient up in the aggregate of all tenants'
// alias maps, so a row is a claim on mail for its source. Source must be
// a fully qualified address or a catch-all in the form @domain, on one of
// the tenant's own domains; destination must be a fully qualified
// address. A local-username-only entry would silently alter Postfix's
// lookup semantics, and whitespace or a line break in either field would
// add rows of the caller's choosing. Any invalid forwarder fails the
// write and leaves the previous map in place.
func writeVirtualAliasMap(dataDir string, forwarders []provisioner.EmailForwarderInfo, domains []provisioner.DomainInfo) (bool, error) {
	body, err := renderVirtualAliasMap(forwarders, domains)
	if err != nil {
		return false, err
	}

	dest := filepath.Join(dataDir, virtualAliasMapFile)
	if err := os.MkdirAll(dataDir, 0755); err != nil { // #nosec G301 -- postfix reads this dir via its unprivileged user
		return false, fmt.Errorf("create mail data dir %s: %w", dataDir, err)
	}
	changed, err := atomicWriteFile(dest, []byte(body), 0644) // #nosec G306 -- postfix needs to read this map
	if err != nil {
		return false, fmt.Errorf("write virtual_alias_maps: %w", err)
	}
	return changed, nil
}

const (
	senderLoginMapFile = "sender_logins"
	loginSenderMapFile = "login_senders"
	// srsExcludeMapFile lists the senders Postfix does not rewrite to an
	// SRS address (host bootstrap names it in sender_canonical_maps).
	srsExcludeMapFile = "srs_exclude"
)

// PrepareSRSExclusions restores the regexp table from the published sender
// policy at bootstrap, before the first tenant pass can rebuild aggregates.
func PrepareSRSExclusions(dir string) error {
	senders, err := os.ReadFile(filepath.Join(dir, loginSenderMapFile)) // #nosec G304 -- managed aggregate directory
	if err != nil {
		return fmt.Errorf("read sender policy: %w", err)
	}
	if _, err := atomicWriteFile(filepath.Join(dir, srsExcludeMapFile), []byte(renderSRSExclude(string(senders))), 0644); err != nil {
		return fmt.Errorf("publish SRS exclusions: %w", err)
	}
	return nil
}

// renderSRSExclude turns the aggregate login_senders map into a Postfix
// regexp table that returns every sender some tenant may use unchanged.
// The identity result ends the canonical lookup before postsrsd, so mail
// from a hosted sender keeps its envelope. A regexp table, not a hash
// map: Postfix tries the full address in every table before the @domain
// key, and postsrsd answers every full address. Bare usernames are not
// addresses.
func renderSRSExclude(loginSenders string) string {
	var senders []string
	for _, line := range strings.Split(loginSenders, "\n") {
		_, value, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		for _, sender := range strings.Split(value, ",") {
			if strings.Contains(sender, "@") {
				senders = append(senders, sender)
			}
		}
	}
	sort.Strings(senders)
	var sb strings.Builder
	for _, sender := range slices.Compact(senders) {
		pattern := regexp.QuoteMeta(sender)
		if strings.HasPrefix(sender, "@") {
			pattern = ".*" + pattern
		}
		fmt.Fprintf(&sb, "/^(%s)$/ $1\n", pattern)
	}
	return sb.String()
}

// Local sender domains are claims even without a mailbox login. Check
// them before publication, not during an unrelated aggregate rebuild.
func checkMailClaimKeys(text, mapName, tenantName string, seen map[string]string) error {
	if mapName != loginSenderMapFile {
		return checkPostfixMapKeys(text, mapName, tenantName, seen)
	}
	var domains strings.Builder
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if len(fields) != 2 || fields[0] != tenantName {
			return fmt.Errorf("invalid %s row for tenant %q", mapName, tenantName)
		}
		for _, sender := range strings.Split(fields[1], ",") {
			if !strings.HasPrefix(sender, "@") {
				continue
			}
			domain := strings.ToLower(strings.TrimPrefix(sender, "@"))
			if err := validateMailDomain(domain); err != nil {
				return fmt.Errorf("invalid %s domain for tenant %q: %w", mapName, tenantName, err)
			}
			fmt.Fprintf(&domains, "@%s\n", domain)
		}
	}
	return checkPostfixMapKeys(domains.String(), mapName, tenantName, seen)
}

// renderSenderMaps renders the tenant's rows of the two Postfix maps that
// decide who may use an envelope sender. smtpd_sender_login_maps rows give
// every domain the tenant owns, and each mailbox it keeps on a domain it no
// longer owns, to all of its mailbox logins, so any login of the tenant may
// send as any of the tenant's addresses on submission. The
// local_login_sender_maps row lets the tenant's Linux account give sendmail
// its bare username and the same addresses.
//
// An outgoing-suspended mailbox's address is owned by its own login alone,
// which suspended_logins refuses, so no login may send as it. Its exact row
// replaces the row a mailbox kept on a foreign domain would otherwise get.
//
// A tenant without mailboxes or forwarders contributes nothing: no login
// can own its domains, and its account is refused as an unknown local user.
// Domains that are not valid mail host names are left out, since no
// envelope sender on them can pass the address checks either. So are
// domains whose ownership the panel has not verified.
func renderSenderMaps(tenant *provisioner.TenantInfo, foreign []foreignMailbox, unverified map[string]struct{}) (senderLogins, loginSenders string, err error) {
	if len(tenant.Emails) == 0 && len(tenant.Forwarders) == 0 {
		return "", "", nil
	}
	if err := platform.ValidateUsername(tenant.Username); err != nil {
		return "", "", fmt.Errorf("render sender maps: %w", err)
	}
	logins := make([]string, 0, len(tenant.Emails))
	for _, e := range tenant.Emails {
		address, _, _, err := parseMailboxAddress(e.Address)
		if err != nil {
			return "", "", fmt.Errorf("render sender maps: invalid address %q: %w", e.Address, err)
		}
		logins = append(logins, address)
	}
	sort.Strings(logins)
	logins = slices.Compact(logins)

	var owned []string
	for domain := range tenantMailDomains(tenant.Domains) {
		if _, skip := unverified[domain]; skip {
			continue
		}
		if validateMailDomain(domain) == nil {
			owned = append(owned, "@"+domain)
		}
	}
	sort.Strings(owned)
	kept := make([]string, 0, len(foreign))
	for _, m := range foreign {
		kept = append(kept, m.address)
	}
	sort.Strings(kept)
	senders := slices.Concat(owned, kept)

	refused := suspendedMailboxes(tenant.Emails, outgoingSuspended)
	var sb strings.Builder
	if len(logins) > 0 {
		owners := strings.Join(logins, ",")
		for _, sender := range senders {
			if _, ok := refused[sender]; ok {
				continue
			}
			fmt.Fprintf(&sb, "%s\t%s\n", sender, owners)
		}
		for _, address := range logins {
			_, domain, _, _ := splitAddress(address)
			if _, skip := unverified[domain]; skip {
				continue
			}
			if _, ok := refused[address]; ok {
				fmt.Fprintf(&sb, "%s\t%s\n", address, address)
			}
		}
	}
	return sb.String(), fmt.Sprintf("%s\t%s\n", tenant.Username,
		strings.Join(append([]string{tenant.Username}, senders...), ",")), nil
}
