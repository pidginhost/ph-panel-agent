package mail

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// Mailbox suspension. Each flag of provisioner.EmailInfo withdraws one part
// of a mailbox's service:
//
//   - LoginSuspended: the dovecot-users row carries nologin, and the login
//     gets a suspended_logins row, since Postfix SASL ignores nologin. Open
//     Dovecot sessions are kicked once the row is published.
//   - IncomingSuspended: the address gets a suspended_recipients row and
//     forwarders across the node stop delivering into the mailbox
//     (withdrawSuspendedForwarding). A suspended_transport row with the
//     error transport is the backstop: whatever path reaches the mailbox
//     at delivery, local sendmail and extension propagation included, is
//     refused; Postfix's smtpd refuses it at RCPT too.
//   - OutgoingSuspended: the login gets a suspended_logins row, only that
//     login owns the address in sender_logins, and the managed Sieve
//     scripts leave out the vacation reply and redirect filters.
//
// main.cf and master.cf consult the access maps on port 25, submission and
// smtps, and transport_maps on every delivery (internal/host). Mail the
// tenant's Linux account hands to sendmail skips smtpd, so it can still use
// an outgoing-suspended address as sender.
const (
	suspendedRecipientsMapFile = "suspended_recipients"
	suspendedTransportMapFile  = "suspended_transport"
	suspendedLoginsMapFile     = "suspended_logins"
	kickPendingFile            = ".kick-pending"

	refusedRecipientReply = "550 5.2.1 Mailbox is not accepting messages"
	refusedTransport      = "error:5.2.1 Mailbox is not accepting messages"
	// defaultTransport is a transport_maps result that keeps the address's
	// normal delivery and stops the lookup falling back to its base address.
	defaultTransport    = ":"
	refusedLoginReply   = "550 5.7.1 Login to this mailbox is suspended"
	refusedSendingReply = "550 5.7.1 Sending from this mailbox is suspended"

	// doveadm kick exits 68 (EX_NOUSER) on Dovecot 2.3 when no session was
	// open; 2.4 exits 0.
	doveadmKickNoUser = 68
)

// suspendedMailboxes returns the canonical addresses of the mailboxes whose
// flag is set. Addresses are validated by renderDovecotPasswd first.
func suspendedMailboxes(emails []provisioner.EmailInfo, flag func(provisioner.EmailInfo) bool) map[string]struct{} {
	set := make(map[string]struct{})
	for _, e := range emails {
		if !flag(e) {
			continue
		}
		if address, _, _, ok := splitAddress(e.Address); ok {
			set[address] = struct{}{}
		}
	}
	return set
}

func incomingSuspended(e provisioner.EmailInfo) bool { return e.IncomingSuspended }
func outgoingSuspended(e provisioner.EmailInfo) bool { return e.OutgoingSuspended }
func loginSuspended(e provisioner.EmailInfo) bool    { return e.LoginSuspended }

// renderSuspendedRecipients renders the tenant's check_recipient_access
// rows: its incoming-suspended mailboxes. The aggregate adds the forwarders
// that withdrawal leaves without a destination.
func renderSuspendedRecipients(withdrawn map[string]struct{}) string {
	keys := make([]string, 0, len(withdrawn))
	for address := range withdrawn {
		keys = append(keys, address)
	}
	slices.Sort(keys)
	var sb strings.Builder
	for _, key := range keys {
		fmt.Fprintf(&sb, "%s\t%s\n", key, refusedRecipientReply)
	}
	return sb.String()
}

// renderSuspendedTransport renders the tenant's transport_maps rows: the
// error transport for each incoming-suspended mailbox.
func renderSuspendedTransport(withdrawn map[string]struct{}) string {
	keys := make([]string, 0, len(withdrawn))
	for address := range withdrawn {
		keys = append(keys, address)
	}
	slices.Sort(keys)
	var sb strings.Builder
	for _, key := range keys {
		fmt.Fprintf(&sb, "%s\t%s\n", key, refusedTransport)
	}
	return sb.String()
}

// aliasRow is one virtual_alias_maps row of the aggregate.
type aliasRow struct {
	line    string // the row as published, kept for anything not parsed
	source  string
	dests   []string
	dropped bool
}

// withdrawSuspendedForwarding stops forwarding into incoming-suspended
// mailboxes across the node. Postfix checks only the original recipient
// at RCPT; virtual_alias_maps expansion and LMTP delivery come after, so a
// forwarder of any tenant, or a chain of them, would still deliver into the
// mailbox. aliases, refusals and mailboxes are the aggregate maps.
//
// A destination is withdrawn when it is refused (an incoming-suspended
// mailbox, or a forwarder already withdrawn), when it has no row of its own
// and Postfix would deliver it to a refused base address (delimiters are
// Postfix's address splitting: in+tag@ goes to in@), or when
// it would only have been taken by a catch-all this pass dropped. A forwarder left with no
// destination is refused at RCPT like the mailbox; a catch-all left with
// none is dropped, so its domain's unknown addresses are refused as
// unknown. This repeats until nothing changes, which settles chains, so
// mail is refused at RCPT and never accepted and bounced later.
func withdrawSuspendedForwarding(aliases, refusals, mailboxes string, split addressSplit) (aliasMap, refusalMap string) {
	refused := postfixMapKeys(refusals)
	if len(refused) == 0 {
		return aliases, refusals
	}
	local := postfixMapKeys(mailboxes)
	var rows []aliasRow
	live := make(map[string]struct{})
	for _, line := range strings.Split(aliases, "\n") {
		if line == "" {
			continue
		}
		source, value, ok := strings.Cut(line, "\t")
		if !ok || source == "" || value == "" {
			rows = append(rows, aliasRow{line: line})
			continue
		}
		rows = append(rows, aliasRow{line: line, source: source, dests: strings.Split(value, ",")})
		live[strings.ToLower(source)] = struct{}{}
	}
	deadCatchAll := make(map[string]struct{})
	// known reports whether Postfix finds address itself, as a mailbox or a
	// live forwarder, before trying any shorter form of it.
	known := func(address string) bool {
		_, mailbox := local[address]
		_, forwarded := live[address]
		return mailbox || forwarded
	}
	withdrawn := func(dest string) bool {
		address := strings.ToLower(dest)
		if _, ok := refused[address]; ok {
			return true
		}
		if known(address) {
			return false
		}
		if base, ok := split.base(address); ok {
			if _, ok := refused[base]; ok {
				return true
			}
			if known(base) {
				return false
			}
		}
		_, domain, _ := strings.Cut(address, "@")
		_, dead := deadCatchAll[domain]
		return dead
	}
	var added []string
	for changed := true; changed; {
		changed = false
		for i := range rows {
			row := &rows[i]
			if row.dropped || row.source == "" {
				continue
			}
			kept := slices.DeleteFunc(slices.Clone(row.dests), withdrawn)
			if len(kept) == len(row.dests) {
				continue
			}
			changed = true
			row.dests = kept
			if len(kept) > 0 {
				continue
			}
			row.dropped = true
			key := strings.ToLower(row.source)
			delete(live, key)
			if domain, catchAll := strings.CutPrefix(key, "@"); catchAll {
				deadCatchAll[domain] = struct{}{}
				continue
			}
			if _, ok := refused[key]; !ok {
				refused[key] = struct{}{}
				added = append(added, row.source)
			}
		}
	}
	var aliasOut, refusalOut strings.Builder
	for _, row := range rows {
		switch {
		case row.source == "":
			aliasOut.WriteString(row.line + "\n")
		case !row.dropped:
			fmt.Fprintf(&aliasOut, "%s\t%s\n", row.source, strings.Join(row.dests, ","))
		}
	}
	refusalOut.WriteString(refusals)
	for _, source := range added {
		fmt.Fprintf(&refusalOut, "%s\t%s\n", source, refusedRecipientReply)
	}
	return aliasOut.String(), refusalOut.String()
}

// keepSeparateTaggedAddresses stops Postfix's address extension fallback
// from reaching a suspended address. With a recipient delimiter, the
// recipient access and sender login lookups try in-own@ and then in@; an
// address with its own mailbox or forwarder is a separate address, not a
// tagged form of in@. It gets a DUNNO recipient row when in@ is refused,
// which ends the lookup without refusing, and its domain's sender row when
// in@ has an exact one, such as an outgoing-suspended address owned by its
// own refused login alone. A separate mailbox also gets a ':' transport row
// when in@ has the error transport, since transport_maps falls back too.
// check_sasl_access matches the login exactly, so suspended_logins needs no
// such rows. aliases is the map after withdrawal; senders is the aggregate
// sender_logins.
func keepSeparateTaggedAddresses(aliases, refusals, transports, mailboxes, senders string, split addressSplit) (refusalMap, transportMap, senderMap string) {
	if split.delimiters == "" {
		return refusals, transports, senders
	}
	mailboxKeys := postfixMapKeys(mailboxes)
	var own []string
	seen := make(map[string]struct{})
	for _, text := range []string{mailboxes, aliases} {
		for _, line := range strings.Split(text, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 || strings.HasPrefix(fields[0], "@") || strings.HasPrefix(fields[0], "#") {
				continue
			}
			address := strings.ToLower(fields[0])
			if _, dup := seen[address]; !dup {
				seen[address] = struct{}{}
				own = append(own, address)
			}
		}
	}
	refused := postfixMapKeys(refusals)
	transported := postfixMapKeys(transports)
	senderKeys := postfixMapKeys(senders)
	domainOwners := make(map[string]string)
	for _, line := range strings.Split(senders, "\n") {
		if fields := strings.Fields(line); len(fields) == 2 && strings.HasPrefix(fields[0], "@") {
			domainOwners[strings.ToLower(strings.TrimPrefix(fields[0], "@"))] = fields[1]
		}
	}
	var refusalOut, transportOut, senderOut strings.Builder
	refusalOut.WriteString(refusals)
	transportOut.WriteString(transports)
	senderOut.WriteString(senders)
	for _, address := range own {
		base, ok := split.base(address)
		if !ok {
			continue
		}
		if _, baseRefused := refused[base]; baseRefused {
			if _, self := refused[address]; !self {
				refused[address] = struct{}{}
				fmt.Fprintf(&refusalOut, "%s\tDUNNO\n", address)
			}
		}
		// Only a mailbox is a final recipient: a forwarder's source is
		// rewritten to its destinations before transport_maps is read.
		if _, baseError := transported[base]; baseError {
			_, mailbox := mailboxKeys[address]
			if _, self := transported[address]; mailbox && !self {
				transported[address] = struct{}{}
				fmt.Fprintf(&transportOut, "%s\t%s\n", address, defaultTransport)
			}
		}
		_, baseExact := senderKeys[base]
		_, self := senderKeys[address]
		_, domain, _ := strings.Cut(address, "@")
		if owners, owned := domainOwners[domain]; baseExact && !self && owned {
			senderKeys[address] = struct{}{}
			fmt.Fprintf(&senderOut, "%s\t%s\n", address, owners)
		}
	}
	return refusalOut.String(), transportOut.String(), senderOut.String()
}

// addressSplit is how the node's Postfix strips an address extension
// (split_addr in Postfix): at the first recipient_delimiter character of the
// local part, never for postmaster, MAILER-DAEMON or the double-bounce
// sender, and, with "-" among the delimiters and owner_request_special on,
// never for owner-* or *-request.
type addressSplit struct {
	delimiters          string
	ownerRequestSpecial bool
	doubleBounce        string
}

// base returns the address Postfix falls back to for address, if any.
func (s addressSplit) base(address string) (string, bool) {
	if s.delimiters == "" {
		return "", false
	}
	local, domain, ok := strings.Cut(address, "@")
	if !ok {
		return "", false
	}
	switch {
	case strings.EqualFold(local, "postmaster"), strings.EqualFold(local, "MAILER-DAEMON"),
		s.doubleBounce != "" && strings.EqualFold(local, s.doubleBounce):
		return "", false
	}
	if strings.Contains(s.delimiters, "-") && s.ownerRequestSpecial {
		lower := strings.ToLower(local)
		if strings.HasPrefix(lower, "owner-") || (len(lower) > len("-request") && strings.HasSuffix(lower, "-request")) {
			return "", false
		}
	}
	i := strings.IndexAny(local, s.delimiters)
	if i <= 0 {
		return "", false
	}
	return local[:i] + "@" + domain, true
}

// postfixMapKeys returns the lower-cased keys of a rendered Postfix map.
func postfixMapKeys(text string) map[string]struct{} {
	keys := make(map[string]struct{})
	for _, line := range strings.Split(text, "\n") {
		if fields := strings.Fields(line); len(fields) > 0 && !strings.HasPrefix(fields[0], "#") {
			keys[strings.ToLower(fields[0])] = struct{}{}
		}
	}
	return keys
}

// renderSuspendedLogins renders the check_sasl_access rows that refuse
// sending for a login: login- or outgoing-suspended mailboxes, one row each.
func renderSuspendedLogins(emails []provisioner.EmailInfo) string {
	replies := make(map[string]string)
	for _, e := range emails {
		address, _, _, ok := splitAddress(e.Address)
		if !ok {
			continue
		}
		switch {
		case e.OutgoingSuspended:
			replies[address] = refusedSendingReply
		case e.LoginSuspended:
			if _, set := replies[address]; !set {
				replies[address] = refusedLoginReply
			}
		}
	}
	logins := make([]string, 0, len(replies))
	for address := range replies {
		logins = append(logins, address)
	}
	slices.Sort(logins)
	var sb strings.Builder
	for _, address := range logins {
		fmt.Fprintf(&sb, "%s\t%s\n", address, replies[address])
	}
	return sb.String()
}

// recordPendingKicks persists the login-suspended mailboxes whose sessions
// must end, before the row that refuses them is published, so a failed
// kick is retried even after the files converge. When the rows change the
// record names every login-suspended mailbox, since kicking one without
// sessions is harmless. On every other pass it keeps only the kicks still
// owed: a mailbox whose login was restored, or never suspended because an
// earlier pass failed before publishing its row, is not kicked.
func recordPendingKicks(td string, emails []provisioner.EmailInfo, rowsChanged bool) error {
	path := filepath.Join(td, kickPendingFile)
	set := suspendedMailboxes(emails, loginSuspended)
	if !rowsChanged {
		pending, err := readPendingKicks(path)
		if err != nil {
			return err
		}
		for address := range set {
			if _, owed := pending[address]; !owed {
				delete(set, address)
			}
		}
		if len(set) == len(pending) {
			return nil
		}
	}
	if len(set) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("clear pending mailbox kicks: %w", err)
		}
		return nil
	}
	addresses := make([]string, 0, len(set))
	for address := range set {
		addresses = append(addresses, address)
	}
	slices.Sort(addresses)
	if _, err := atomicWriteFile(path, []byte(strings.Join(addresses, "\n")+"\n"), 0600); err != nil {
		return fmt.Errorf("record pending mailbox kicks: %w", err)
	}
	return nil
}

func readPendingKicks(path string) (map[string]struct{}, error) {
	body, err := os.ReadFile(path) // #nosec G304 -- path is in the agent-managed tenant fragment directory
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]struct{}{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read pending mailbox kicks: %w", err)
	}
	pending := make(map[string]struct{})
	for _, address := range strings.Fields(string(body)) {
		pending[address] = struct{}{}
	}
	return pending, nil
}

// addressSplitting reads how the node's Postfix splits address extensions.
// The suspension maps depend on it, so a pass that cannot learn it fails
// and is retried rather than publish maps built on a guess.
func (p *Provisioner) addressSplitting(ctx context.Context) (addressSplit, error) {
	res, err := p.exec.Run(ctx, "postconf", "-h", "recipient_delimiter", "owner_request_special", "double_bounce_sender")
	if err != nil {
		return addressSplit{}, fmt.Errorf("read postfix recipient_delimiter: %w", err)
	}
	if res.ExitCode != 0 {
		return addressSplit{}, fmt.Errorf("read postfix recipient_delimiter: postconf exited %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	lines := strings.Split(strings.TrimRight(res.Stdout, "\n"), "\n")
	if len(lines) != 3 {
		return addressSplit{}, fmt.Errorf("read postfix recipient_delimiter: postconf printed %d values, want 3", len(lines))
	}
	return addressSplit{
		delimiters:          strings.TrimSpace(lines[0]),
		ownerRequestSpecial: strings.EqualFold(strings.TrimSpace(lines[1]), "yes"),
		doubleBounce:        strings.TrimSpace(lines[2]),
	}, nil
}

// kickPendingSessions ends the Dovecot sessions recordPendingKicks named.
// The caller runs it after Dovecot reads the new rows: a kick before that
// lets the client log straight back in.
func (p *Provisioner) kickPendingSessions(ctx context.Context, td string) (bool, error) {
	path := filepath.Join(td, kickPendingFile)
	body, err := os.ReadFile(path) // #nosec G304 -- td is the agent-managed tenant fragment directory
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read pending mailbox kicks: %w", err)
	}
	for _, address := range strings.Fields(string(body)) {
		if _, _, _, ok := splitAddress(address); !ok {
			return false, fmt.Errorf("pending mailbox kick %q is not a mailbox address", address)
		}
		// A local part may start with a hyphen.
		res, err := p.exec.Run(ctx, "doveadm", "kick", "--", address)
		if err != nil {
			return false, fmt.Errorf("kick %s: %w", address, err)
		}
		if res.ExitCode != 0 && res.ExitCode != doveadmKickNoUser {
			return false, fmt.Errorf("kick %s exited %d: %s", address, res.ExitCode, res.Stderr)
		}
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("clear pending mailbox kicks: %w", err)
	}
	return true, nil
}

// dovecotRowsChanged reports whether publishing body replaces the tenant's
// dovecot-users fragment.
func dovecotRowsChanged(td, body string) (bool, error) {
	current, err := os.ReadFile(filepath.Join(td, dovecotPasswdFile)) // #nosec G304 -- td is the agent-managed tenant fragment directory
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("read %s: %w", dovecotPasswdFile, err)
	}
	return string(current) != body, nil
}
