package mail

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// Size limits from RFC 5321 section 4.5.3.1.
const (
	maxMailLocalPartLength = 64
	maxMailAddressLength   = 254
)

// validateMailLocalPart accepts the dot-atom subset of RFC 5321 local parts
// the mail stack supports: dot-separated atoms of ASCII letters, digits,
// "_", "-", "+" and "=". Every other atext character means something in a
// file the address is rendered into: "%" and "!" are Postfix routing
// syntax, "#" starts a map comment, "/" separates the mailbox home path,
// "$", "{" and "}" are UCL and Dovecot variable syntax, and "'", "|", "&",
// "*", "?", "^", "~" and "`" are quoting, pipe, or wildcard syntax
// somewhere in the chain. Quoted local parts are not supported.
func validateMailLocalPart(local string) error {
	if local == "" {
		return errors.New("local part is empty")
	}
	if len(local) > maxMailLocalPartLength {
		return fmt.Errorf("local part is longer than %d characters", maxMailLocalPartLength)
	}
	for _, atom := range strings.Split(local, ".") {
		if atom == "" {
			return errors.New("local part starts or ends with a dot or has two dots in a row")
		}
		for i := 0; i < len(atom); i++ {
			if !mailLocalPartByte(atom[i]) {
				return fmt.Errorf("local part contains unsupported character %q", atom[i])
			}
		}
	}
	return nil
}

func mailLocalPartByte(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	default:
		return c == '_' || c == '-' || c == '+' || c == '='
	}
}

// validateMailDomain requires a lower-case host name of at least two
// labels. A single-label name such as "localhost" would route through
// Postfix's local delivery on the node instead of a hosted domain.
func validateMailDomain(domain string) error {
	if !validSenderDomain(domain) || !strings.Contains(domain, ".") {
		return fmt.Errorf("domain %q is not a valid host name", domain)
	}
	return nil
}

// parseMailboxAddress is the strict form of splitAddress for hosted
// mailboxes. It keeps splitAddress's canonical form (trimmed, lower-case)
// and additionally requires a supported local part and a host-name domain,
// because the address is rendered into Postfix maps, the Dovecot
// passwd-file, a filesystem path, and rspamd's UCL configuration.
func parseMailboxAddress(raw string) (address, domain, local string, err error) {
	address, domain, local, ok := splitAddress(raw)
	if !ok {
		return "", "", "", errors.New("not a local@domain address")
	}
	if err := validateMailLocalPart(local); err != nil {
		return "", "", "", err
	}
	if err := validateMailDomain(domain); err != nil {
		return "", "", "", err
	}
	if len(address) > maxMailAddressLength {
		return "", "", "", fmt.Errorf("address is longer than %d characters", maxMailAddressLength)
	}
	return address, domain, local, nil
}

// rejectForwarderFieldWhitespace refuses a forwarder field that carries
// whitespace or a control character anywhere. Forwarder fields are never
// trimmed: a line break or a tab in either field would add a row of the
// caller's choosing to a map Postfix consults for every tenant's mail.
func rejectForwarderFieldWhitespace(raw string) error {
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("contains whitespace or a control character")
		}
	}
	return nil
}

// parseForwarderSource validates a forwarder source, which is either a
// full address or "@domain" for a domain catch-all. It returns the
// canonical lower-case source and its domain.
func parseForwarderSource(raw string) (source, domain string, err error) {
	if err := rejectForwarderFieldWhitespace(raw); err != nil {
		return "", "", err
	}
	lower := strings.ToLower(raw)
	if strings.Count(lower, "@") != 1 {
		return "", "", errors.New("must contain exactly one @")
	}
	local, domain, _ := strings.Cut(lower, "@")
	if err := validateMailDomain(domain); err != nil {
		return "", "", err
	}
	if local == "" {
		return "@" + domain, domain, nil
	}
	if err := validateMailLocalPart(local); err != nil {
		return "", "", err
	}
	source = local + "@" + domain
	if len(source) > maxMailAddressLength {
		return "", "", fmt.Errorf("address is longer than %d characters", maxMailAddressLength)
	}
	return source, domain, nil
}

// parseForwarderDestination validates a forwarder destination, which must
// be a full address. The case of the address is kept: only the remote
// system decides whether its local parts are case-sensitive.
func parseForwarderDestination(raw string) (string, error) {
	if err := rejectForwarderFieldWhitespace(raw); err != nil {
		return "", err
	}
	if strings.Count(raw, "@") != 1 {
		return "", errors.New("must contain exactly one @")
	}
	local, domain, _ := strings.Cut(raw, "@")
	if local == "" {
		return "", errors.New("must be a full address, not a catch-all")
	}
	if err := validateMailLocalPart(local); err != nil {
		return "", err
	}
	if err := validateMailDomain(strings.ToLower(domain)); err != nil {
		return "", err
	}
	if len(raw) > maxMailAddressLength {
		return "", fmt.Errorf("address is longer than %d characters", maxMailAddressLength)
	}
	return raw, nil
}

// tenantMailDomains returns the tenant's own domains in canonical form.
// Forwarder sources must sit on one of them. Subdomains do not receive
// mail in the panel's model, and domain aliases carry no mail either.
func tenantMailDomains(domains []provisioner.DomainInfo) map[string]struct{} {
	owned := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		owned[strings.ToLower(strings.TrimSpace(d.Name))] = struct{}{}
	}
	return owned
}

// unverifiedMailDomains returns the tenant's domains, in canonical form,
// whose ownership the panel has not verified. They carry no local
// delivery, forwarders, sender permissions or DKIM signing.
func unverifiedMailDomains(domains []provisioner.DomainInfo) map[string]struct{} {
	unverified := make(map[string]struct{})
	for _, d := range domains {
		if d.MailUnverified {
			unverified[strings.ToLower(strings.TrimSpace(d.Name))] = struct{}{}
		}
	}
	return unverified
}

// foreignMailbox is a mailbox on a domain the tenant does not own.
type foreignMailbox struct {
	address string
	domain  string
}

// checkMailboxDomains refuses a mailbox that is not on one of the tenant's
// own domains. Postfix treats every domain in the node-wide
// virtual_mailbox_domains as local, so a mailbox on a foreign domain would
// bounce every other tenant's mail to that domain and claim its addresses.
//
// A mailbox in provisioned (the aggregate's published addresses for this
// tenant) is returned instead of refused. Agents before this check kept a deleted
// domain's mailboxes, and refusing those after an upgrade would stop the
// tenant's whole mail pass. They keep working until the panel removes them,
// and once removed cannot come back on that domain.
// Such a mailbox keeps its domain local on the node, as before
// the check; the panel deleting a domain's mailboxes is what clears it.
func checkMailboxDomains(emails []provisioner.EmailInfo, domains []provisioner.DomainInfo, provisioned map[string]struct{}) ([]foreignMailbox, error) {
	owned := tenantMailDomains(domains)
	var kept []foreignMailbox
	for _, e := range emails {
		address, domain, _, err := parseMailboxAddress(e.Address)
		if err != nil {
			return nil, fmt.Errorf("mailbox %q: %w", e.Address, err)
		}
		if _, ok := owned[domain]; ok {
			continue
		}
		if _, ok := provisioned[address]; !ok {
			return nil, fmt.Errorf("mailbox %q: domain %q is not one of the tenant's domains", address, domain)
		}
		kept = append(kept, foreignMailbox{address: address, domain: domain})
	}
	return kept, nil
}

// renderVirtualAliasMap validates every forwarder and renders the
// tenant's virtual_alias_maps fragment. Any invalid forwarder fails the
// whole render: rows are never dropped or repaired. postmap keeps only the
// first row of a key, so all destinations of one source share one row,
// sorted and comma-separated. Sources keep the order they first appear in.
// Valid forwarders on a domain whose ownership is not verified are left
// out: the aggregate map applies to every recipient on the node.
func renderVirtualAliasMap(forwarders []provisioner.EmailForwarderInfo, domains []provisioner.DomainInfo) (string, error) {
	owned := tenantMailDomains(domains)
	unverified := unverifiedMailDomains(domains)
	var sources []string
	destinations := make(map[string][]string, len(forwarders))
	for i, f := range forwarders {
		if f.Source == "" || f.Destination == "" {
			return "", fmt.Errorf("forwarder %d has empty source or destination", i+1)
		}
		if !strings.Contains(f.Source, "@") || !strings.Contains(f.Destination, "@") {
			return "", fmt.Errorf("forwarder %d source and destination must be fully qualified addresses (@)", i+1)
		}
		source, domain, err := parseForwarderSource(f.Source)
		if err != nil {
			return "", fmt.Errorf("forwarder source %q: %w", f.Source, err)
		}
		if _, ok := owned[domain]; !ok {
			return "", fmt.Errorf("forwarder source %q: domain %q is not one of the tenant's domains", f.Source, domain)
		}
		destination, err := parseForwarderDestination(f.Destination)
		if err != nil {
			return "", fmt.Errorf("forwarder destination %q: %w", f.Destination, err)
		}
		if _, skip := unverified[domain]; skip {
			continue
		}
		if _, seen := destinations[source]; !seen {
			sources = append(sources, source)
		}
		destinations[source] = append(destinations[source], destination)
	}
	var sb strings.Builder
	for _, source := range sources {
		dests := destinations[source]
		slices.Sort(dests)
		fmt.Fprintf(&sb, "%s\t%s\n", source, strings.Join(slices.Compact(dests), ","))
	}
	return sb.String(), nil
}
