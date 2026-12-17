package host

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/mail"
)

// vmailUID/vmailGID are the legacy static virtual-mail user/group.
// Phase 6 delivery uses per-mailbox tenant uid/gid maps and
// passwd-file rows, but bootstrap still keeps the old identity and
// root directory present for mixed-version rollback and legacy
// mailbox cleanup.
const (
	vmailUID   = 5000
	vmailGID   = 5000
	vmailHome  = "/var/mail/vhosts"
	vmailUser  = platform.VmailAccount
	vmailGroup = platform.VmailAccount

	// mailDataDir is where the mail provisioner aggregates the
	// hash-map source files Postfix and Dovecot read. main.cf and
	// dovecot.conf both reference paths under here so the bootstrap
	// only has to write the include snippets, never edit upstream
	// files in place.
	mailDataDir = "/etc/phpanel/mail"

	postfixIncludeFile = "/etc/postfix/main.cf"

	dovecotConfDir  = "/etc/dovecot/conf.d"
	dovecotConfFile = "/etc/dovecot/conf.d/99-phpanel.conf"

	// dovecotAuthSystemFile is Debian's snippet that enables PAM
	// authentication. We replace it with an empty file because
	// every account dovecot serves is a virtual mailbox (vmail,
	// uid 5000) — none of them are real Linux users, so PAM only
	// produces noisy "user unknown" entries on every login attempt
	// before the passwd-file passdb actually authenticates.
	dovecotAuthSystemFile = "/etc/dovecot/conf.d/auth-system.conf.ext"
)

// postfixSettings is the canonical key→value map the agent pushes
// to /etc/postfix/main.cf via `postconf -e`. Using postconf instead
// of a marker-fenced text snippet means Postfix doesn't accumulate
// duplicate-key warnings ("overriding earlier entry") on every
// reload — postconf -e replaces an existing line in place rather
// than appending. The settings here mirror what the older
// marker-block approach wrote, plus a correction: smtpd_tls_security_level=may
// replaces the obsolete smtpd_use_tls.
//
// Order matters only for human readability; postconf -e accepts
// them in any order. Bootstrap reapplies every entry on each start,
// so a hand edit of a listed key does not survive a restart.
//
// The milter chain is the same on every mail node: OpenDKIM (port
// 8891) verifies the signatures of inbound mail, then rspamd (port
// 11332) signs outbound mail and, with provisioners.mail.spam set to
// rspamd, scores and acts on mail in both directions. Without spam
// filtering rspamd takes no action on any score (rspamdActionsOff).
// 11332 is the proxy worker rspamd ships out of the box; it speaks the
// milter protocol, unlike the 11333/11334 HTTP workers.
//
// localLoginSenders adds local_login_sender_maps, which Postfix 3.6
// introduced; callers pass postfixSupportsLocalLoginSenderMaps for the
// installed version.
func postfixSettings(localLoginSenders bool) [][2]string {
	milters := fmt.Sprintf("inet:127.0.0.1:%d,inet:127.0.0.1:%d", platform.OpenDKIMMilterPort, platform.RspamdProxyPort)
	settings := [][2]string{
		{"mydestination", "$myhostname, localhost.$mydomain, localhost"},
		{"virtual_mailbox_domains", "hash:" + mailDataDir + "/domains"},
		{"virtual_mailbox_maps", "hash:" + mailDataDir + "/mailboxes"},
		{"virtual_alias_maps", "hash:" + mailDataDir + "/aliases"},
		// Phase 6: each mailbox lives in /home/<tenant>/Maildir/<domain>/<local>/Maildir.
		// virtual_mailbox_base is /home; the mailboxes map emits the
		// tenant-prefixed path. virtual_uid_maps and virtual_gid_maps
		// are per-address hash files so Postfix delivers as the owning
		// tenant uid/gid rather than the legacy static:5000 (vmail).
		{"virtual_mailbox_base", "/home"},
		{"virtual_uid_maps", "hash:" + mailDataDir + "/uid_map"},
		{"virtual_gid_maps", "hash:" + mailDataDir + "/gid_map"},
		{"virtual_transport", "lmtp:unix:private/dovecot-lmtp"},

		// TLS for the public listener. Self-signed certs ship in
		// /etc/phpanel/certs/host.{crt,key} — the panel's ACME
		// helper replaces them with proper LE certs once the
		// host's hostname resolves.
		{"smtpd_tls_cert_file", "/etc/phpanel/certs/host.crt"},
		{"smtpd_tls_key_file", "/etc/phpanel/certs/host.key"},
		{"smtpd_tls_security_level", "may"},
		// Tenant mail.<domain> certificates, chosen by SNI. Clients that
		// send no SNI get the host certificate above.
		{"tls_server_sni_maps", "hash:" + mailCerts.sniMap},
		{"smtpd_sasl_type", "dovecot"},
		{"smtpd_sasl_path", "private/auth"},
		{"smtpd_sasl_auth_enable", "yes"},
		// SASL is enabled on every listener, port 25 included. AUTH is
		// offered only after STARTTLS there, so a client cannot send a
		// password in clear text; submission and smtps already require
		// TLS for the whole session.
		{"smtpd_tls_auth_only", "yes"},

		// rate-limit any single inbound connection so a compromised
		// tenant can't fan-out spam. The numbers are intentionally
		// conservative; raise via main.cf.d/operator.cf if you need
		// higher throughput.
		{"smtpd_recipient_limit", "100"},
		{"anvil_rate_time_unit", "60s"},
		{"smtpd_client_message_rate_limit", "30"},

		// Milter chain: opendkim verifies inbound, rspamd signs
		// outbound (and filters spam when enabled). Both bind to
		// inet sockets on 127.0.0.1: postfix's smtpd chroots so
		// unix sockets in /var/run would be unreachable.
		// milter_default_action = accept is fail-open: if either
		// milter crashes, mail still flows. That's the right call
		// for availability — operators get alerted via the
		// systemd unit, but legitimate mail keeps moving.
		{"milter_default_action", "accept"},
		{"milter_protocol", "6"},
		{"smtpd_milters", milters},
		{"non_smtpd_milters", milters},

		// Sender ownership. The mail provisioner maps every hosted domain
		// to the mailbox logins of the tenant that owns it. Submission and
		// smtps reject any mismatch (ensurePostfixSubmission); here, on the
		// port 25 listener, only a SASL-authenticated session is checked,
		// so mail from other servers using hosted domains still arrives.
		{"smtpd_sender_login_maps", "hash:" + mailDataDir + "/" + senderLoginsMap},
		// Mailbox suspension (the mail provisioner's suspension maps). An
		// authenticated session of a login- or outgoing-suspended mailbox
		// may not send: Postfix SASL ignores Dovecot's nologin, so the login
		// is refused here. Unauthenticated sessions have no login to look up.
		{"smtpd_sender_restrictions", "check_sasl_access hash:" + mailDataDir + "/" + suspendedLoginsMap + ", reject_authenticated_sender_login_mismatch"},
		// Mail to an incoming-suspended address, or to a forwarder left
		// without a destination, is refused at RCPT with a permanent error.
		{"smtpd_recipient_restrictions", "check_recipient_access hash:" + mailDataDir + "/" + suspendedRecipientsMap},
		// Commands and files only from the root-owned aliases file. local(8)
		// runs a ~/.forward "|command" as the tenant but outside its cgroup
		// and jail, past the listener rule, limits and suspension.
		{"allow_mail_to_commands", "alias"},
		{"allow_mail_to_files", "alias"},
		// Mail from the domains of an account with a dedicated address
		// leaves through the mail provisioner's transport bound to it.
		{"sender_dependent_default_transport_maps", "hash:" + mailDataDir + "/" + senderTransportMap},
	}
	if localLoginSenders {
		settings = append(settings, [2]string{"local_login_sender_maps", postfixLocalLoginSenderMaps})
	}
	return settings
}

const (
	senderLoginsMap        = "sender_logins"
	loginSendersMap        = "login_senders"
	suspendedRecipientsMap = "suspended_recipients"
	suspendedTransportMap  = "suspended_transport"
	suspendedLoginsMap     = "suspended_logins"
	senderTransportMap     = "sender_transport"
)

// suspendedTransportTable holds the error transport of each
// incoming-suspended mailbox (the mail provisioner's suspension maps). It is
// the delivery backstop: every path that reaches such a mailbox, local
// sendmail and alias extension propagation included, is refused, and smtpd
// refuses the address at RCPT as well.
const suspendedTransportTable = "hash:" + mailDataDir + "/" + suspendedTransportMap

// transportMapsWithSuspension returns transport_maps with the agent's table
// first, so its error transport wins over an operator's tables, which are
// kept after it as they were. A value that already lists the table is left
// alone; reordered reports that an operator put it after their own tables.
func transportMapsWithSuspension(current string) (value string, reordered bool) {
	current = strings.TrimSpace(current)
	tables := postfixTableList(current)
	switch {
	case len(tables) == 0:
		return suspendedTransportTable, false
	case tables[0] == suspendedTransportTable:
		return current, false
	case slices.Contains(tables, suspendedTransportTable):
		return current, true
	}
	return suspendedTransportTable + ", " + current, false
}

// postfixTableList splits a Postfix table list at commas and whitespace,
// keeping a braced table such as inline:{ a = b, c = d } whole, so a table is
// recognised only as a complete entry.
func postfixTableList(value string) []string {
	var tables []string
	var current strings.Builder
	depth := 0
	flush := func() {
		if current.Len() > 0 {
			tables = append(tables, current.String())
			current.Reset()
		}
	}
	for _, r := range value {
		switch {
		case r == '{':
			depth++
		case r == '}' && depth > 0:
			depth--
		case depth == 0 && (r == ',' || unicode.IsSpace(r)):
			flush()
			continue
		}
		current.WriteRune(r)
	}
	flush()
	return tables
}

// applyTransportMaps puts the suspension table in front of the configured
// transport_maps. The current value is read first, since writing without it
// would drop the operator's tables.
func applyTransportMaps(ctx context.Context) error {
	out, err := hostCommandOutput(ctx, "postconf", "-h", "transport_maps")
	if err != nil {
		return fmt.Errorf("read transport_maps: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	value, reordered := transportMapsWithSuspension(string(out))
	if reordered {
		slog.Warn("host bootstrap: transport_maps lists the mailbox suspension table after other tables; a suspended mailbox may still receive mail they route",
			"transport_maps", value)
	}
	if out, err := hostCommandOutput(ctx, "postconf", "-e", "transport_maps="+value); err != nil {
		return fmt.Errorf("postconf -e transport_maps: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// postfixLocalLoginSenderMaps limits the envelope sender postdrop accepts
// from sendmail. root and postfix keep any sender for system mail. A tenant
// with mail on the node may use its bare username (cron output) and its own
// domains, from the provisioner's map. Any other account, tenants without
// mail included, finds no row and is refused. Local mail is DKIM-signed
// for its domain, so an open sendmail would let any local account send
// signed mail as every hosted domain.
const postfixLocalLoginSenderMaps = "inline:{ { root = * }, { postfix = * } }, hash:" + mailDataDir + "/" + loginSendersMap

// postfixSupportsLocalLoginSenderMaps reports whether `postconf -h
// mail_version` output names Postfix 3.6 or newer, the first release with
// local_login_sender_maps.
func postfixSupportsLocalLoginSenderMaps(version string) bool {
	parts := strings.SplitN(strings.TrimSpace(version), ".", 3)
	if len(parts) < 2 {
		return false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return false
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return false
	}
	return major > 3 || (major == 3 && minor >= 6)
}

// detectLocalLoginSenderMaps probes the installed Postfix. An older or
// unreadable version leaves local sendmail unrestricted, which is reported.
func detectLocalLoginSenderMaps(ctx context.Context) bool {
	out, err := hostCommandOutput(ctx, "postconf", "-h", "mail_version")
	if err != nil {
		slog.Warn("host bootstrap: postfix version probe failed; local sendmail sender policy not applied",
			"error", err, "output", strings.TrimSpace(string(out)))
		return false
	}
	if !postfixSupportsLocalLoginSenderMaps(string(out)) {
		slog.Warn("host bootstrap: postfix is older than 3.6; local sendmail may use any envelope sender",
			"version", strings.TrimSpace(string(out)))
		return false
	}
	return true
}

// postfixLegacyMarker / postfixLegacyEndMarker are the markers an
// older agent left around an inline text block in main.cf. The
// bootstrap strips that block so postconf -e can take over without
// the previous block fighting it on every reload. Removed once all
// hosts are bootstrapped at least once with the postconf path.
const (
	postfixLegacyMarker    = "# >>> phpanel agent >>>"
	postfixLegacyEndMarker = "# <<< phpanel agent <<<"
)

// dovecotSnippet wires Dovecot to the same passwd-file Postfix's
// SASL layer authenticates against and configures Maildir storage
// rooted at vmailHome.
//
// Targets dovecot 2.3 syntax (Ubuntu 24.04 ships 2.3.21 in the LTS
// archive). 2.4-only settings
// (`mail_driver`, `mail_path`, `mail_inbox_path`, the
// `%{user|domain}` template language, the inline `passdb
// passwd-file { ... }` block, `ssl_server_cert_file`) all fail to
// parse on 2.3 and the daemon refuses to start. The 2.4 variant is
// dovecotSnippetV24; dovecotConfSnippet picks between them from the
// detected Dovecot version.
const dovecotSnippetV23 = `# Managed by phpanel-agent. Re-applied on every agent start.
protocols = imap pop3 lmtp

# Phase 6: each mailbox runs under the owning tenant's uid/gid. Bounds
# guard against root logins (uid 0) and reserved system accounts. The
# upper bound matches the standard Debian/Ubuntu tenant uid ceiling.
first_valid_uid = 1000
last_valid_uid  = 65535

# 2.3 uses a single mail_location string. The per-mailbox home is
# supplied by the userdb passwd-file row; mail_location resolves
# against that home so each mailbox stores Maildir inside the
# owning tenant's home directory.
mail_location = maildir:~/Maildir
mail_plugins = $mail_plugins quota

# Authentication and user listing via the agent-managed passwd-file. Panel issues
# bcrypt hashes via golang.org/x/crypto/bcrypt (format $2a$10$...);
# dovecot calls that scheme BLF-CRYPT. Without this scheme matching
# the actual hash format dovecot tries SHA512-CRYPT against the
# bcrypt blob and every login fails AUTHENTICATIONFAILED — caught
# 2026-05-08 when newly-created mailboxes returned auth-failed even
# with the correct password.
#
# The userdb must also use passwd-file, not static. doveadm ... -A
# needs an iterable userdb to collect mailbox usage, and per-mailbox
# uid/gid/home plus quota rules now ride in the passwd-file row's
# explicit columns + extra_fields, replacing the legacy vmail
# default_fields that pinned every mailbox to uid 5000.
passdb {
  driver = passwd-file
  args   = scheme=BLF-CRYPT username_format=%u ` + mailDataDir + `/passwd
}
userdb {
  driver = passwd-file
  args   = username_format=%u ` + mailDataDir + `/passwd
}
auth_mechanisms = plain login

# SASL socket Postfix's smtpd connects to.
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode  = 0660
    user  = postfix
    group = postfix
  }
}

# LMTP socket Postfix's virtual_transport delivers through.
service lmtp {
  unix_listener /var/spool/postfix/private/dovecot-lmtp {
    mode  = 0600
    user  = postfix
    group = postfix
  }
}

ssl      = yes
ssl_cert = </etc/phpanel/certs/host.crt
ssl_key  = </etc/phpanel/certs/host.key

# LMTP recipient lookups must use the full address. %Lu lowercases
# the complete user@domain; %Ln is the dangerous variant that strips
# the domain. Keeping %Lu here means a Postfix LMTP "RCPT TO:
# <cc@example.com>" still looks up cc@example.com in the
# passwd-file. Overriding inside our protocol lmtp {} block is the
# only way to win against the conf.d include order.
protocol lmtp {
  auth_username_format = %Lu
  mail_plugins = $mail_plugins sieve
}

plugin {
  quota = maildir:User quota

  # The panel-managed autoresponder is a per-mailbox pre-script so
  # tenant filters can use the normal active Sieve script without being
  # overwritten by this integration.
  sieve_before = ~/.phpanel-autoresponder.sieve
  sieve = ~/.phpanel-filters.sieve

  # Sieve mail carries a From the original sender or the tenant's script
  # chose, and LMTP runs sendmail as root, so local_login_sender_maps does
  # not apply. rspamd signs local mail whose envelope and From domains
  # match. Redirects otherwise retain the sender; notifications can use
  # the script's :from. Vacation can also select the original recipient
  # (client-supplied ORCPT) or an inherited user email. Clear that address
  # so vacation cannot use a foreign sender.
  sieve_redirect_envelope_from = recipient
  sieve_vacation_send_from_recipient = yes
  sieve_notify_mailto_envelope_from = recipient
  sieve_vacation_use_original_recipient = no
  sieve_user_email =
}

# Same logic for IMAP and POP3 — clients log in with their full
# email address, the passwd-file is keyed on the full address, and
# stripping the domain breaks both auth and Maildir path expansion.
protocol imap {
  auth_username_format = %Lu

  # Dovecot's default of 10 is a per-(user, IP) cap, and every webmail
  # connection arrives from the panel host's single address, so the default
  # behaves as a per-mailbox limit. Webmail holds one pooled connection per
  # logged-in session plus a dedicated IMAP IDLE connection for each session
  # with an open tab, so a user signed in from a few devices would hit it and
  # start seeing mail calls fail. Direct IMAP clients connect from their own
  # addresses and keep their own budgets.
  mail_max_userip_connections = 50
}
protocol pop3 {
  auth_username_format = %Lu
}

# Namespace + auto-created special-use folders. Debian's stock
# 15-mailboxes.conf declares Drafts/Sent/Trash/Junk with
# special_use markers but no auto-create directive, which means
# the folders only appear after the client APPENDs to them
# (e.g. on first send). Webmail and most desktop clients render
# the sidebar from LIST output, so without auto = subscribe a
# fresh mailbox shows only INBOX and looks broken. We override
# the whole namespace block here so Debian's 15-mailboxes.conf
# wins-by-being-loaded-first becomes a no-op (we just set the
# same mailboxes again with auto = subscribe).
namespace inbox {
  inbox = yes
  separator = /
  mailbox Drafts {
    auto = subscribe
    special_use = \Drafts
  }
  mailbox Sent {
    auto = subscribe
    special_use = \Sent
  }
  mailbox Junk {
    auto = subscribe
    special_use = \Junk
  }
  mailbox Trash {
    auto = subscribe
    special_use = \Trash
  }
}
`

// dovecotSnippetV24 is the Dovecot 2.4 form of dovecotSnippetV23.
// Ubuntu 26.04 ships Dovecot 2.4.2, which drops several 2.3 settings:
// mail_location -> mail_driver + mail_path; the unnamed passdb/userdb
// `{ driver; args }` blocks -> named blocks with passwd_file_path +
// default_password_scheme; ssl_cert/ssl_key `<file` -> ssl_server_cert_file
// / ssl_server_key_file; mail_plugins string -> a mail_plugins {} block;
// sieve_before/sieve -> named sieve_script blocks; and the %Lu username
// template -> %{user | lower}. Validated with `doveconf -n` on a live
// Dovecot 2.4.2 host before being encoded here.
const dovecotSnippetV24 = `# Managed by phpanel-agent. Re-applied on every agent start.
protocols = imap pop3 lmtp

# Phase 6: each mailbox runs under the owning tenant's uid/gid. Bounds
# guard against root logins (uid 0) and reserved system accounts.
first_valid_uid = 1000
last_valid_uid  = 65535

# 2.4 splits the 2.3 mail-location string into a driver + path. The
# per-mailbox home is supplied by the userdb passwd-file row, so the
# Maildir stores inside the owning tenant's home directory. 2.4's %{home}
# template replaces 2.3's ~ (which no longer expands in mail_path).
mail_driver = maildir
mail_path = %{home}/Maildir
# INBOX is the Maildir root, as with 2.3's maildir:~/Maildir. Left
# empty, 2.4 stores INBOX in a .INBOX folder, so mail written by a 2.3
# host or imported from cPanel would not show in INBOX; the system spool
# default (/var/mail/%{user}) is root-owned, so a tenant uid cannot
# create INBOX there.
mail_inbox_path = %{home}/Maildir

# 2.4 replaces the mail_plugins string with a block.
mail_plugins {
  quota = yes
}

# Authentication and user listing via the agent-managed passwd-file.
# Panel issues bcrypt hashes (format $2a$10$...), which dovecot calls
# BLF-CRYPT. 2.4 uses named passdb/userdb blocks with passwd_file_path
# and default_password_scheme instead of the 2.3 args string.
passdb phpanel {
  driver = passwd-file
  passwd_file_path = ` + mailDataDir + `/passwd
  default_password_scheme = BLF-CRYPT
}
userdb phpanel {
  driver = passwd-file
  passwd_file_path = ` + mailDataDir + `/passwd
}
auth_mechanisms = plain login

# SASL socket Postfix's smtpd connects to.
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode  = 0660
    user  = postfix
    group = postfix
  }
}

# LMTP socket Postfix's virtual_transport delivers through.
service lmtp {
  unix_listener /var/spool/postfix/private/dovecot-lmtp {
    mode  = 0600
    user  = postfix
    group = postfix
  }
}

ssl = yes
ssl_server_cert_file = /etc/phpanel/certs/host.crt
ssl_server_key_file = /etc/phpanel/certs/host.key

# Per-user quota. Limits ride in the passwd-file userdb row so the
# panel drives them; the global default is unlimited.
quota user {
}

# LMTP/IMAP/POP3 recipient lookups must use the full address. 2.4's
# %{user | lower} lowercases the complete user@domain (the 2.3 %Lu),
# so a "RCPT TO: <cc@example.net>" still looks up cc@example.net in
# the passwd-file rather than stripping the domain.
protocol lmtp {
  auth_username_format = %{user | lower}
  mail_plugins {
    quota = yes
    sieve = yes
  }
}
protocol imap {
  auth_username_format = %{user | lower}
  mail_plugins {
    imap_quota = yes
  }

  # See the 2.3 snippet: webmail multiplexes every session through the panel
  # host's single address, so Dovecot's default per-(user, IP) cap of 10 acts
  # as a per-mailbox limit. Verified to parse on Dovecot 2.4.2.
  mail_max_userip_connections = 50
}
protocol pop3 {
  auth_username_format = %{user | lower}
}

# 2.4 replaces sieve_before/sieve with named sieve_script blocks. The
# panel-managed autoresponder runs before the tenant's own filters so
# the active user script is never overwritten by this integration.
sieve_script before {
  type = before
  path = ~/.phpanel-autoresponder.sieve
}
sieve_script personal {
  path = ~/.phpanel-filters.sieve
}

# Sieve redirects, vacation replies and notifications use the mailbox
# address as envelope sender, so rspamd cannot sign a forged From on them;
# see the 2.3 snippet. Empty user email clears inherited aliases without
# a login template, which 2.4 rejects at config parse time.
sieve_redirect_envelope_from = recipient
sieve_vacation_send_from_recipient = yes
sieve_notify_mailto_envelope_from = recipient
sieve_vacation_use_original_recipient = no
sieve_user_email =

# Namespace + auto-created special-use folders. Debian's stock
# 15-mailboxes.conf declares these without an auto-create directive, so
# a fresh mailbox would show only INBOX until the client APPENDs. We
# override with auto = subscribe so webmail renders the full sidebar.
namespace inbox {
  inbox = yes
  separator = /
  mailbox Drafts {
    auto = subscribe
    special_use = \Drafts
  }
  mailbox Sent {
    auto = subscribe
    special_use = \Sent
  }
  mailbox Junk {
    auto = subscribe
    special_use = \Junk
  }
  mailbox Trash {
    auto = subscribe
    special_use = \Trash
  }
}
`

// dovecotConfSnippet returns the Dovecot host config for the detected
// major version: the 2.4 form when useV24 is true, else the 2.3 form.
func dovecotConfSnippet(useV24 bool) string {
	if useV24 {
		return dovecotSnippetV24
	}
	return dovecotSnippetV23
}

// dovecotUsesV24Syntax reports whether `dovecot --version` output names
// Dovecot 2.4 or newer, which needs the modern config syntax. Anything
// 2.3.x or older (or unparseable) keeps the legacy syntax.
func dovecotUsesV24Syntax(versionOutput string) bool {
	fields := strings.Fields(strings.TrimSpace(versionOutput))
	if len(fields) == 0 {
		return false
	}
	parts := strings.SplitN(fields[0], ".", 3)
	if len(parts) < 2 {
		return false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return false
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return false
	}
	if major != 2 {
		return major > 2
	}
	return minor >= 4
}

// detectDovecotV24 runs `dovecot --version` and reports whether the host
// needs the 2.4 config syntax. A probe failure falls back to the legacy
// 2.3 syntax (false) — the conservative default for older LTS hosts.
func detectDovecotV24(ctx context.Context) bool {
	out, err := exec.CommandContext(ctx, "dovecot", "--version").Output()
	if err != nil {
		slog.Warn("host bootstrap: dovecot --version probe failed; assuming 2.3 config syntax", "error", err)
		return false
	}
	return dovecotUsesV24Syntax(string(out))
}

// opendkimSnippet runs OpenDKIM as a verify-only milter: it adds the
// Authentication-Results of inbound signatures. rspamd signs outbound
// mail (rspamdDKIMSigningConf). OpenDKIM's signing tables matched the
// header From alone, so it signed any hosted domain for every
// authenticated session and for anything from localhost.
var opendkimSnippet = fmt.Sprintf(`# Managed by phpanel-agent. Re-applied on every agent start.
Syslog                  yes
UMask                   002
Mode                    v
PidFile                 /var/run/opendkim/opendkim.pid
Socket                  %s
UserID                  opendkim:opendkim
`, opendkimSocket)

// opendkimSocket is OpenDKIM's milter listener, which the tenant firewall
// refuses to tenant uids by its port.
var opendkimSocket = fmt.Sprintf("inet:%d@127.0.0.1", platform.OpenDKIMMilterPort)

// retiredOpenDKIMTables are the signing tables OpenDKIM read before it
// became verify-only. Nothing reads them, so bootstrap removes them.
func retiredOpenDKIMTables() []string {
	return []string{"KeyTable", "SigningTable", "TrustedHosts"}
}

// ensureMailHostConfig is invoked from Bootstrap when mail
// provisioning is enabled. It writes the Postfix main.cf settings,
// drops a Dovecot 99-phpanel.conf override, lays down the OpenDKIM
// config, and creates the legacy vmail user + Maildir base. It does
// NOT enable services — that's done by the calling code so the
// operator can stage the agent without flipping mail on the host.
func ensureMailHostConfig(ctx context.Context, mailCfg config.MailProvisionerConfig, plat platform.Platform) error {
	smtp := strings.ToLower(strings.TrimSpace(mailCfg.SMTP))
	imap := strings.ToLower(strings.TrimSpace(mailCfg.IMAP))
	if smtp == "" && imap == "" {
		return nil
	}

	if err := ensureVmailUser(ctx); err != nil {
		return fmt.Errorf("vmail user: %w", err)
	}
	if err := os.MkdirAll(vmailHome, 0770); err != nil { // #nosec G301 -- 0770 vmail:vmail; postfix LMTP needs group-write to deliver
		return fmt.Errorf("mkdir %s: %w", vmailHome, err)
	}
	if err := os.Chown(vmailHome, vmailUID, vmailGID); err != nil {
		// Don't fail — chown can race with a concurrent agent restart
		// or with a vmail uid that the operator manually pinned to a
		// different number. The mail provisioner will surface a more
		// specific error if delivery actually breaks.
		slog.Warn("host bootstrap: chown vmail home failed", "path", vmailHome, "error", err)
	}

	// Aggregate hash-map sources the mail provisioner rewrites on
	// every Provision run. Created empty here so postfix/dovecot
	// don't barf the first time an operator starts them with no
	// tenant emails configured.
	if err := ensureMailMaps(ctx); err != nil {
		return fmt.Errorf("mail maps: %w", err)
	}

	// Whether local_login_sender_maps limits sendmail; rspamd signs local
	// mail only then.
	localSenderPolicy := false
	if smtp == "postfix" {
		if err := stripLegacyPostfixBlock(); err != nil {
			// Old marker block left behind from previous agent
			// versions. Removal failure is recoverable — postconf
			// -e below will overwrite the duplicate keys with the
			// right values, just leaves the cosmetic warnings on
			// reload. Warn so an operator notices on inspection.
			slog.Warn("host bootstrap: stripping legacy postfix marker block failed",
				"error", err)
		}
		if err := ensurePostfixMapDatabases(ctx, mailDataDir); err != nil {
			return fmt.Errorf("postfix maps: %w", err)
		}
		// main.cf names this map below; a missing one fails every smtpd.
		if err := prepareMailSNI(ctx, filepath.Join(mailDataDir, "domains"), mailSNIServices{postfix: true}, false); err != nil {
			return fmt.Errorf("postfix maps: %w", err)
		}
		localSenderPolicy = detectLocalLoginSenderMaps(ctx)
		if err := applyPostfixSettings(ctx, localSenderPolicy); err != nil {
			return fmt.Errorf("postfix main.cf: %w", err)
		}
		if err := applyTransportMaps(ctx); err != nil {
			return fmt.Errorf("postfix main.cf: %w", err)
		}
		// After ensureMailMaps, which creates the srs_exclude table.
		if err := ensureSRS(ctx); err != nil {
			return fmt.Errorf("postfix main.cf: %w", err)
		}
		if err := ensureSelfSignedHostCert(ctx); err != nil {
			slog.Warn("host bootstrap: host cert generation failed; postfix/dovecot TLS will not start",
				"error", err)
		}
		if err := ensurePostfixSubmission(ctx); err != nil {
			// Submission failure is recoverable — port 25 still
			// works for inbound, and the operator can run the
			// postconf invocations by hand. Warn and continue.
			slog.Warn("host bootstrap: postfix submission/smtps enable failed; clients won't be able to submit on 587/465",
				"error", err)
		}
	}
	if imap == "dovecot" {
		if err := os.MkdirAll(dovecotConfDir, 0755); err != nil { // #nosec G301 -- system config dir; dovecot daemon must traverse
			return fmt.Errorf("mkdir %s: %w", dovecotConfDir, err)
		}
		useV24 := detectDovecotV24(ctx)
		snippet := dovecotConfSnippet(useV24)
		if err := atomicWrite(dovecotConfFile, []byte(snippet), 0644); err != nil {
			return fmt.Errorf("write %s: %w", dovecotConfFile, err)
		}
		// Rewritten for the detected syntax, so a Dovecot upgrade gets
		// the right form. Without it clients get the host certificate.
		if err := prepareMailSNI(ctx, filepath.Join(mailDataDir, "domains"), mailSNIServices{dovecot: true}, useV24); err != nil {
			slog.Warn("host bootstrap: dovecot per-domain certificates not published", "error", err)
		}
		// Replace Debian's auth-system.conf.ext with an empty
		// override so the PAM passdb is no longer loaded. Every
		// account dovecot serves is a virtual mailbox; PAM only
		// produces noisy "user unknown" log entries before our
		// passwd-file passdb succeeds.
		if err := atomicWrite(dovecotAuthSystemFile,
			[]byte("# Replaced by phpanel-agent — virtual mailboxes only.\n"),
			0644); err != nil {
			return fmt.Errorf("disable %s: %w", dovecotAuthSystemFile, err)
		}
		// Full-text search via fts-flatcurve on Dovecot 2.4+. The
		// provisioner is version-aware and a no-op on 2.3, so a failure
		// only costs full-text search, never mail delivery. Services are
		// not running yet at bootstrap, so validate the rendered config
		// but leave the reload to the daemon start / bootstrap reload.
		ftsProv, err := mail.NewFTSProvisioner(platform.NewRealExecutor(), plat, mail.WithFTSSkipReload(true))
		if err != nil {
			slog.Warn("host bootstrap: dovecot FTS provisioner init failed; full-text search disabled", "error", err)
		} else if err := ftsProv.Ensure(ctx); err != nil && !errors.Is(err, mail.ErrDovecotUnavailable) {
			slog.Warn("host bootstrap: dovecot FTS provisioning failed; full-text search disabled", "error", err)
		}
	}

	// OpenDKIM is wired regardless of which engines are enabled —
	// it's harmless when no keys exist (it just doesn't sign).
	if err := writeOpenDKIMConfig(); err != nil {
		return fmt.Errorf("opendkim: %w", err)
	}

	// rspamd signs DKIM on every Postfix node and filters spam when
	// provisioners.mail.spam is rspamd. Write the local.d overrides and
	// ensure rspamd (+ the distro's Redis-compatible backend for spam
	// filtering) is running. The package install happens in
	// bootstrap.go alongside postfix/dovecot, so there's nothing to
	// apt-get here.
	if rspamdNeeded(mailCfg) {
		if _, err := writeRspamdConfig(rspamdConfDir, rspamdOverrideDir, mailCfg, localSenderPolicy); err != nil {
			return fmt.Errorf("rspamd: %w", err)
		}
		// Best-effort enable + start. ServiceStart failures don't
		// hard-fail bootstrap because milter_default_action=accept
		// in postfix means a missing rspamd yields unsigned and
		// unscored (but delivered) mail, better than blocking
		// provisioning over a single misconfigured daemon.
		if err := startRspamdServices(ctx, plat.ID(), spamFilteringEnabled(mailCfg)); err != nil {
			slog.Warn("host bootstrap: rspamd/redis service start failed; outbound mail will not be DKIM-signed",
				"error", err)
		}
	}
	return nil
}

// ensureVmailUser creates the legacy vmail user with the static
// uid/gid pair older mailbox trees used. We hard-fail if a
// pre-existing vmail entry has different numbers so mixed-version
// rollback and legacy cleanup do not silently point at the wrong
// account.
func ensureVmailUser(ctx context.Context) error {
	// Check group first. groupadd -g returns 9 ("name in use")
	// when the group name already exists at any gid, so we have
	// to ask `getent` for the actual gid.
	if line, err := exec.CommandContext(ctx, "getent", "group", vmailGroup).Output(); err == nil && len(line) > 0 {
		// `vmail:x:GID:`
		fields := strings.Split(strings.TrimSpace(string(line)), ":")
		if len(fields) >= 3 && fields[2] != "5000" {
			return fmt.Errorf("vmail group already exists at gid %s; expected 5000 (rename or delete and re-bootstrap)", fields[2])
		}
	} else {
		if err := exec.CommandContext(ctx, "groupadd", "-g", "5000", vmailGroup).Run(); err != nil {
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != 9 {
				return fmt.Errorf("groupadd vmail: %w", err)
			}
		}
	}

	if line, err := exec.CommandContext(ctx, "getent", "passwd", vmailUser).Output(); err == nil && len(line) > 0 {
		fields := strings.Split(strings.TrimSpace(string(line)), ":")
		if len(fields) >= 4 {
			if fields[2] != "5000" {
				return fmt.Errorf("vmail user already exists at uid %s; expected 5000", fields[2])
			}
			if fields[3] != "5000" {
				return fmt.Errorf("vmail user has gid %s; expected 5000", fields[3])
			}
		}
		return nil
	}

	useradd := exec.CommandContext(ctx,
		"useradd", "-r",
		"-u", "5000",
		"-g", vmailGroup,
		"-s", "/usr/sbin/nologin",
		"-d", vmailHome,
		"-M",
		vmailUser,
	)
	if err := useradd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 9 {
			return fmt.Errorf("useradd vmail: %w", err)
		}
	}
	return nil
}

// ensureMailMaps creates the aggregate map files the provisioner
// fills in on each Provision run. Empty hash maps are valid —
// postmap accepts them and postfix treats any address miss as
// "domain not local".
func ensureMailMaps(_ context.Context) error {
	if err := os.MkdirAll(mailDataDir, 0755); err != nil { // #nosec G301 -- world-traversable so dovecot/postfix/opendkim can reach map files; the files themselves carry tighter modes
		return err
	}
	// MkdirAll is no-op when the dir already exists, so it won't
	// fix perms or ownership that drifted on an upgrade. Force them
	// explicitly: 0755 root:root because rspamd (not in group
	// dovecot) must traverse the dir to reach the dkim key map and
	// keys, postdrop reads login_senders as the sending user, and
	// `passwd` and any other sensitive child files carry their own
	// tighter modes/groups already.
	if err := os.Chmod(mailDataDir, 0755); err != nil { // #nosec G302 -- explained above
		return fmt.Errorf("chmod %s: %w", mailDataDir, err)
	}
	if err := os.Chown(mailDataDir, 0, 0); err != nil {
		// chown can fail if the agent is running unprivileged or
		// the FS is read-only. Don't hard-fail — log and continue;
		// the mail daemons will surface the access error if it bites.
		slog.Warn("host bootstrap: chown mail data dir failed",
			"path", mailDataDir, "error", err)
	}
	// /etc/phpanel/mail/dkim must be world-traversable so the
	// rspamd daemon (user `_rspamd`, NOT in group `root`) can reach
	// the key map and the per-domain key directories. Those are 0750
	// and the keys 0640, both opendkim:_rspamd. The directory
	// permissions here only control listability, and the path is a
	// fixed convention the operator can audit.
	if err := os.MkdirAll(filepath.Join(mailDataDir, "dkim"), 0755); err != nil { // #nosec G301 -- rspamd daemon (not in root group) must traverse; key dirs are 0750 and keys 0640 opendkim:_rspamd
		return err
	}
	if err := os.Chmod(filepath.Join(mailDataDir, "dkim"), 0755); err != nil { // #nosec G302 -- traversal-only; key dirs are 0750 and keys 0640
		return fmt.Errorf("chmod %s/dkim: %w", mailDataDir, err)
	}
	for _, name := range mailMapSourceFiles() {
		path := filepath.Join(mailDataDir, name)
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			if err := atomicWrite(path, []byte{}, 0644); err != nil {
				return fmt.Errorf("create %s: %w", path, err)
			}
		}
	}
	// rspamd's path_map must exist before rspamd starts; the mail
	// provisioner fills it.
	if _, err := os.Stat(rspamdSigningKeyMap); errors.Is(err, os.ErrNotExist) {
		if err := atomicWrite(rspamdSigningKeyMap, []byte{}, 0644); err != nil {
			return err
		}
	}
	for _, name := range retiredOpenDKIMTables() {
		path := filepath.Join(mailDataDir, "dkim", name)
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove retired %s: %w", path, err)
		}
	}
	return errors.Join(syncDir(mailDataDir), syncDir(filepath.Dir(rspamdSigningKeyMap)))
}

func mailMapSourceFiles() []string {
	return append(postfixHashMaps(), srsExcludeMap, "passwd")
}

// postfixHashMaps are the aggregate maps main.cf reads as hash: tables.
func postfixHashMaps() []string {
	return []string{"domains", "mailboxes", "aliases", "uid_map", "gid_map", senderLoginsMap, loginSendersMap, suspendedRecipientsMap, suspendedTransportMap, suspendedLoginsMap, senderTransportMap}
}

// ensurePostfixMapDatabases compiles every hash map whose .db is missing.
// The mail provisioner compiles them on its first pass, which may come
// after Postfix starts; until then a missing table fails each lookup, and
// submission and postdrop consult the sender maps for every message.
func ensurePostfixMapDatabases(ctx context.Context, dir string) error {
	for _, name := range postfixHashMaps() {
		path := filepath.Join(dir, name)
		_, err := os.Lstat(path + ".db")
		if err == nil {
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat %s.db: %w", path, err)
		}
		if out, err := hostCommandOutput(ctx, "postmap", path); err != nil {
			return fmt.Errorf("postmap %s: %w (%s)", path, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// applyPostfixSettings pushes every entry from postfixSettings()
// into /etc/postfix/main.cf using `postconf -e key=value`. Postconf
// edits the file in place: an existing line for the same key is
// replaced rather than appended, so the historical "overriding
// earlier entry" warnings we used to log on every reload disappear
// after one bootstrap pass.
//
// Idempotent: re-running with no value drift is effectively a
// no-op (postconf still rewrites the file but the resulting bytes
// are identical, and postfix only reloads when explicitly told to).
func applyPostfixSettings(ctx context.Context, localLoginSenders bool) error {
	for _, kv := range postfixSettings(localLoginSenders) {
		// #nosec G204 -- key/value come from the static
		// postfixSettings() table, not operator input
		out, err := exec.CommandContext(ctx, "postconf", "-e", kv[0]+"="+kv[1]).CombinedOutput()
		if err != nil {
			return fmt.Errorf("postconf -e %s: %w (%s)", kv[0], err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// stripLegacyPostfixBlock removes the old marker-fenced agent block
// from main.cf if a previous agent version left one in place. The
// new postconf-based applyPostfixSettings overwrites every key it
// owns, so any leftover marker block is at best dead weight and at
// worst (when an operator edits it) silently overrides our values
// from below. Removed bytes are: the start marker through the end
// marker plus one trailing newline.
func stripLegacyPostfixBlock() error {
	existing, err := os.ReadFile(postfixIncludeFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	body := string(existing)
	startIdx := strings.Index(body, postfixLegacyMarker)
	endIdx := strings.Index(body, postfixLegacyEndMarker)
	if startIdx < 0 || endIdx <= startIdx {
		return syncDir(filepath.Dir(postfixIncludeFile))
	}
	end := endIdx + len(postfixLegacyEndMarker)
	if end < len(body) && body[end] == '\n' {
		end++
	}
	body = body[:startIdx] + body[end:]
	return atomicWrite(postfixIncludeFile, []byte(body), 0644)
}

// writeOpenDKIMConfig writes /etc/opendkim.conf and the static
// supporting files. The signing/key tables are populated by the
// mail provisioner per domain.
//
// Also rewrites /etc/default/opendkim — Debian's systemd unit
// passes -p $SOCKET on the command line, which overrides the
// Socket directive inside opendkim.conf. Without the matching
// SOCKET= here the daemon would still listen on the package's
// default unix path and our inet:8891 expectation in main.cf
// would dial a closed port.
func writeOpenDKIMConfig() error {
	if err := atomicWrite("/etc/opendkim.conf", []byte(opendkimSnippet), 0644); err != nil {
		return err
	}
	if err := atomicWrite("/etc/default/opendkim",
		[]byte("# Managed by phpanel-agent.\nSOCKET=\""+opendkimSocket+"\"\n"), 0644); err != nil {
		return err
	}
	if err := os.MkdirAll("/var/run/opendkim", 0755); err != nil { // #nosec G301 -- runtime dir for opendkim socket; daemon traverses as opendkim user
		return err
	}
	return nil
}

// ensurePostfixSubmission enables the submission (587) and smtps
// (465) services in master.cf via postconf -M. Debian's default
// master.cf has both commented out; mail clients can't submit on
// port 25 in any modern setup. Each service gets the same set of
// per-service overrides:
//
//   - smtpd_tls_security_level=encrypt — TLS is mandatory on
//     submission. Refusing the connection is correct: clients on
//     plain submission would leak passwords.
//   - smtpd_sasl_auth_enable=yes — SASL on submission is the whole
//     point. main.cf enables it for the port 25 listener too, where
//     smtpd_tls_auth_only hides AUTH until STARTTLS.
//   - smtpd_recipient_restrictions=check_recipient_access,...,
//     permit_sasl_authenticated,reject — once authenticated, any RCPT TO
//     is fine except an incoming-suspended address. Unauthenticated
//     submissions get 554.
//
// Idempotent: postconf -M with the same value is a no-op so the
// reload tail at the end is the only observable side effect on a
// re-run.
func ensurePostfixSubmission(ctx context.Context) error {
	type entry struct {
		name string
		def  string
	}
	services := []entry{
		// chroot=n on submission/smtps so the milter socket at
		// /var/run/opendkim/opendkim.sock — which lives outside
		// /var/spool/postfix — is reachable. Debian's stock
		// master.cf chroot=y on these services would bury the
		// socket lookup as ENOENT and outbound DKIM signing
		// would silently skip.
		{"submission/inet", "submission inet n - n - - smtpd"},
		{"smtps/inet", "smtps inet n - n - - smtpd"},
	}
	for _, s := range services {
		// #nosec G204 -- args are from the static `services` slice above; no operator input
		out, err := exec.CommandContext(ctx, "postconf", "-M", s.name+"="+s.def).CombinedOutput()
		if err != nil {
			return fmt.Errorf("postconf -M %s: %w (%s)", s.name, err, strings.TrimSpace(string(out)))
		}
	}

	// Per-service overrides applied via -P. Order doesn't matter;
	// the final state on disk is the union of all -P calls.
	for _, o := range postfixSubmissionOverrides() {
		// #nosec G204 -- args are from the static postfixSubmissionOverrides table; no operator input
		out, err := exec.CommandContext(ctx, "postconf", "-P", o[0]+"="+o[1]).CombinedOutput()
		if err != nil {
			return fmt.Errorf("postconf -P %s: %w (%s)", o[0], err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// postfixSubmissionOverrides are the master.cf -o settings of the
// submission and smtps services. reject_sender_login_mismatch refuses an
// envelope sender the SASL login does not own in smtpd_sender_login_maps,
// including one on a domain no tenant owns; check_sasl_access first refuses
// a login- or outgoing-suspended mailbox. -o values cannot hold spaces, so
// restriction lists are comma-separated.
func postfixSubmissionOverrides() [][2]string {
	recipients := "check_recipient_access,hash:" + mailDataDir + "/" + suspendedRecipientsMap + ",permit_sasl_authenticated,reject"
	senders := "check_sasl_access,hash:" + mailDataDir + "/" + suspendedLoginsMap + ",reject_sender_login_mismatch"
	return [][2]string{
		{"submission/inet/syslog_name", "postfix/submission"},
		{"submission/inet/smtpd_tls_security_level", "encrypt"},
		{"submission/inet/smtpd_sasl_auth_enable", "yes"},
		{"submission/inet/smtpd_relay_restrictions", "permit_sasl_authenticated,reject"},
		{"submission/inet/smtpd_recipient_restrictions", recipients},
		{"submission/inet/smtpd_sender_restrictions", senders},
		{"submission/inet/milter_macro_daemon_name", "ORIGINATING"},

		{"smtps/inet/syslog_name", "postfix/smtps"},
		{"smtps/inet/smtpd_tls_wrappermode", "yes"},
		{"smtps/inet/smtpd_sasl_auth_enable", "yes"},
		{"smtps/inet/smtpd_relay_restrictions", "permit_sasl_authenticated,reject"},
		{"smtps/inet/smtpd_recipient_restrictions", recipients},
		{"smtps/inet/smtpd_sender_restrictions", senders},
		{"smtps/inet/milter_macro_daemon_name", "ORIGINATING"},
	}
}

// ensureSelfSignedHostCert lays down a self-signed cert at
// /etc/phpanel/certs/host.{crt,key} so postfix and dovecot have
// SOMETHING to present until the panel issues a real LE cert via
// the host's external hostname. Idempotent: if the cert exists
// and is valid for >7 days we leave it alone.
func ensureSelfSignedHostCert(ctx context.Context) error {
	dir := "/etc/phpanel/certs"
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	crt := filepath.Join(dir, "host.crt")
	key := filepath.Join(dir, "host.key")
	if _, err := os.Stat(crt); err == nil {
		if _, err := os.Stat(key); err == nil {
			return nil
		}
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "localhost"
	}
	// #nosec G204 -- host comes from os.Hostname() (kernel-provided, not operator input); openssl flags are literals
	openssl := exec.CommandContext(ctx, "openssl", "req",
		"-x509", "-nodes", "-newkey", "rsa:2048",
		"-days", "3650",
		"-subj", "/CN="+host,
		"-keyout", key,
		"-out", crt,
	)
	if out, err := openssl.CombinedOutput(); err != nil {
		return fmt.Errorf("openssl: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	_ = os.Chmod(key, 0600)
	return nil
}

// atomicWrite syncs the data and mode before publishing the file. A
// directory sync error means the rename is visible but may not survive
// a crash. Callers must account for the published file on retry.
func atomicWrite(dest string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dest)
	tmp, err := os.CreateTemp(dir, ".phpanel-*")
	if err != nil {
		return err
	}
	if err = writeSyncClose(tmp, data, mode); err == nil {
		err = os.Rename(tmp.Name(), dest)
	}
	if err != nil {
		return errors.Join(err, os.Remove(tmp.Name()))
	}
	return syncDir(dir)
}

// rspamdConfDir is Debian's standard rspamd override directory.
// Files in `local.d/` are merged on top of the shipped defaults
// in `/etc/rspamd/`, so the agent only has to write the deltas
// it cares about — package upgrades that change the defaults
// don't require a rewrite of the agent's snippets. A key in
// `override.d/` replaces the default instead, which a list needs:
// merged, it would be appended to.
const (
	rspamdConfDir     = "/etc/rspamd/local.d"
	rspamdOverrideDir = "/etc/rspamd/override.d"
)

const (
	defaultOutboundRateLimitPerHour = 100
	defaultOutboundRateLimitBurst   = 200
)

// rspamdRedisConf points rspamd at a local Redis for Bayes
// classifier, fuzzy hashes, greylist state, and ratelimit
// counters. localhost:6379 is the redis-server package's default
// — no auth because Redis is bound to localhost only and the
// rspamd worker runs on the same host. If the operator runs
// Redis on a different host or with a password, hand-edit
// /etc/rspamd/local.d/redis.conf and the agent will leave the
// edits alone (the file is regenerated only if missing).
const rspamdRedisConf = `# Managed by phpanel-agent.
servers = "127.0.0.1:6379";
`

// rspamdMilterConf wires rspamd's proxy worker as a milter on
// 127.0.0.1:11332. The proxy worker is what postfix talks to;
// it forwards each message to a scanner worker and reassembles
// the response into the milter protocol. Don't expose this
// publicly — the milter protocol has no authentication.
var rspamdMilterConf = fmt.Sprintf(`# Managed by phpanel-agent.
bind_socket = "127.0.0.1:%d";
milter = yes;
timeout = 120s;
upstream "local" {
  default = yes;
  self_scan = yes;
}
`, platform.RspamdProxyPort)

// rspamdActionsConf sets the score thresholds at which rspamd
// rewrites or rejects messages. The defaults rspamd ships are
// reasonable but vary across versions; pinning them here keeps
// behaviour predictable across upgrades. greylist (4) and
// add_header (6) are conservative enough to avoid false rejects
// on legitimate mail; reject (15) only fires for unambiguous
// spam (DNSBL hits + bad SPF + high Bayes score).
const rspamdActionsConf = `# Managed by phpanel-agent.
greylist = 4;
add_header = 6;
rewrite_subject = 10;
reject = 15;
subject = "[SPAM] %s";
`

// rspamdDmarcConf turns on DMARC enforcement scoring. rspamd
// natively does the SPF + DKIM alignment checks DMARC requires
// — opendkim only verifies signatures, it doesn't check
// alignment, so without this we'd have DMARC TXT records
// published in DNS but no actual enforcement.
const rspamdDmarcConf = `# Managed by phpanel-agent.
enabled = true;
`

// rspamdLoggingConf sends rspamd's logs to syslog so they land
// in journald alongside postfix and dovecot. Default log level
// "notice" keeps volume manageable; bump to "info" or "debug"
// when troubleshooting a specific message score.
const rspamdLoggingConf = `# Managed by phpanel-agent.
type = "syslog";
facility = "mail";
level = "notice";
`

func rspamdRatelimitConf(mailCfg config.MailProvisionerConfig) string {
	perHour := mailCfg.OutboundRateLimitPerHour
	if perHour <= 0 {
		perHour = defaultOutboundRateLimitPerHour
	}
	burst := mailCfg.OutboundRateLimitBurst
	if burst <= 0 {
		burst = defaultOutboundRateLimitBurst
	}
	return fmt.Sprintf(`# Managed by phpanel-agent.
rates {
  authenticated_user = {
    selector = "user.lower";
    bucket = {
      burst = %d;
      rate = "%d / 1h";
      message = "Outbound rate limit exceeded; try again later.";
    }
  }
}
`, burst, perHour)
}

// rspamdSigningKeyMap is the dkim_signing path_map the mail provisioner
// fills with "<domain> <key path>" rows for the domains it may sign.
const rspamdSigningKeyMap = mailDataDir + "/dkim/signing_keys"

// rspamdDKIMSigningConf makes rspamd the outbound DKIM signer. It signs
// only mail from an authenticated session or from the host itself, and
// only when the header From domain matches the envelope sender domain and,
// for a session, the login's domain, so the Postfix sender policy bounds
// what it signs. A null envelope sender is never signed: it would skip the
// envelope comparison. Domains are compared exactly (use_esld off), and a
// domain without a key in the map is not signed.
//
// signLocal is whether local_login_sender_maps limits sendmail. Without it
// (Postfix before 3.6) any local account could pick a hosted domain as
// envelope and From, so local mail is not signed at all.
func rspamdDKIMSigningConf(signLocal bool) string {
	return fmt.Sprintf(`# Managed by phpanel-agent.
sign_authenticated = true;
sign_local = %t;
sign_inbound = false;
allow_username_mismatch = false;
allow_hdrfrom_mismatch = false;
allow_hdrfrom_mismatch_local = false;
allow_hdrfrom_mismatch_sign_networks = false;
allow_hdrfrom_multiple = false;
allow_envfrom_empty = false;
try_fallback = false;
use_domain = "header";
use_esld = false;
use_redis = false;
selector = "phpanel";
path_map = "%s";
`, signLocal, rspamdSigningKeyMap)
}

// rspamdLocalAddrsConf replaces rspamd's local_addrs, which by default
// includes the private networks, so only the host itself counts as local
// for sign_local. It goes in override.d: a local.d list is appended to the
// default one.
const rspamdLocalAddrsConf = `# Managed by phpanel-agent.
local_addrs = ["127.0.0.0/8", "::1"];
`

// rspamdActionsOff is actions.conf without spam filtering: rspamd only
// signs, so no score leads to rejection, greylisting or a rewrite.
const rspamdActionsOff = `# Managed by phpanel-agent. Spam filtering is off.
reject = null;
add_header = null;
rewrite_subject = null;
greylist = null;
`

// rspamdSpamFiles are the local.d files that exist only with spam
// filtering. settings.conf is written by the mail provisioner (tenant spam
// policies). Without spam filtering bootstrap removes them all, so a node
// that turned spam filtering off keeps no Redis-backed rate limits or
// per-tenant actions.
func rspamdSpamFiles() []string {
	return []string{"redis.conf", "ratelimit.conf", "settings.conf"}
}

// rspamdNetworkModules are the modules rspamd 3.8 enables by default that
// send message data off the host or fetch remote maps: DNS block and allow
// lists for client and HELO names, URLs and addresses in the body (rbl,
// hfilter), hash and phishing lookups at rspamd.com (fuzzy_check, phishing),
// the client IP to asn, sender and From domain lookups (spf, dmarc, arc), and
// client reverse DNS (once_received). It also disables remote maps
// (mid, mime_types, multimap, whitelist). The legacy emails module has no
// default rules; rbl does the address lookups.
// The dkim module stays: dkim_signing signs through it. Its verification of
// signatures on inbound mail repeats the lookups OpenDKIM already makes.
func rspamdNetworkModules() []string {
	return []string{"arc", "asn", "dmarc", "fuzzy_check", "hfilter", "mid",
		"mime_types", "multimap", "once_received", "phishing", "rbl", "spf", "whitelist"}
}

// rspamdModuleOff is the local.d/<module>.conf stub that disables one of
// rspamdNetworkModules without spam filtering. Bootstrap removes a file only
// while it holds exactly this text, so an operator's own module file
// survives turning spam filtering on.
const rspamdModuleOff = `# Managed by phpanel-agent. Spam filtering is off; rspamd only signs.
enabled = false;
`

func rspamdManagedFiles(mailCfg config.MailProvisionerConfig, signLocal bool) map[string]string {
	files := map[string]string{
		"milter.conf":       rspamdMilterConf,
		"logging.conf":      rspamdLoggingConf,
		"dkim_signing.conf": rspamdDKIMSigningConf(signLocal),
	}
	if !spamFilteringEnabled(mailCfg) {
		files["actions.conf"] = rspamdActionsOff
		for _, module := range rspamdNetworkModules() {
			files[module+".conf"] = rspamdModuleOff
		}
		return files
	}
	files["actions.conf"] = rspamdActionsConf
	files["redis.conf"] = rspamdRedisConf
	files["dmarc.conf"] = rspamdDmarcConf
	files["ratelimit.conf"] = rspamdRatelimitConf(mailCfg)
	return files
}

func rspamdOverrideFiles() map[string]string {
	return map[string]string{"options.inc": rspamdLocalAddrsConf}
}

// writeRspamdConfig drops the agent-managed files into rspamd's local.d
// and override.d directories and, without spam filtering, removes the
// spam-only ones. It reports file changes, not whether a running daemon
// has loaded them.
func writeRspamdConfig(localDir, overrideDir string, mailCfg config.MailProvisionerConfig, signLocal bool) (bool, error) {
	changed := false
	for dir, files := range map[string]map[string]string{
		localDir:    rspamdManagedFiles(mailCfg, signLocal),
		overrideDir: rspamdOverrideFiles(),
	} {
		if err := os.MkdirAll(dir, 0755); err != nil { // #nosec G301 -- system config dir; rspamd daemon traverses
			return changed, fmt.Errorf("mkdir %s: %w", dir, err)
		}
		for name, body := range files {
			wrote, err := provisioner.WriteFileIfChanged(filepath.Join(dir, name), []byte(body), 0644)
			if err != nil {
				return changed, fmt.Errorf("write %s: %w", name, err)
			}
			changed = changed || wrote
		}
	}
	if spamFilteringEnabled(mailCfg) {
		for _, module := range rspamdNetworkModules() {
			removed, err := removeRspamdModuleStub(filepath.Join(localDir, module+".conf"))
			if err != nil {
				return changed, err
			}
			changed = changed || removed
		}
		return changed, nil
	}
	for _, name := range rspamdSpamFiles() {
		err := os.Remove(filepath.Join(localDir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return changed, fmt.Errorf("remove %s: %w", name, err)
		}
		changed = true
	}
	return changed, nil
}

// removeRspamdModuleStub removes path when it holds rspamdModuleOff and
// leaves any other file alone. dmarc.conf has been rewritten with the
// spam-filtering text by then, so it never matches.
func removeRspamdModuleStub(path string) (bool, error) {
	body, err := os.ReadFile(path) // #nosec G304 -- path is a module file below rspamd's local.d
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read %s: %w", path, err)
	}
	if string(body) != rspamdModuleOff {
		return false, nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("remove %s: %w", path, err)
	}
	return true, nil
}

// ensureRedisRunning enables + starts the local Redis-compatible
// backend (redis-server on Debian, valkey on RHEL). Both rspamd (its
// stat/Bayes backend) and CSM (its rate/state store on
// 127.0.0.1:6379) depend on it. systemctl `enable --now` is
// idempotent — an already-running service produces no observable
// change.
func ensureRedisRunning(ctx context.Context, platformID string) error {
	unit, err := redisServiceUnit(platformID)
	if err != nil {
		return err
	}
	if out, err := hostCommandOutput(ctx, "systemctl", "enable", "--now", unit); err != nil {
		return fmt.Errorf("systemctl enable --now %s: %w (%s)", unit, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// startRspamdServices enables + starts rspamd, after Redis when spam
// filtering uses it: rspamd connects to Redis at startup for its
// stat/Bayes backend. Always reload at bootstrap: matching files do not
// prove a previous reload succeeded. Tenant passes gate their own reloads.
func startRspamdServices(ctx context.Context, platformID string, spamFiltering bool) error {
	if spamFiltering {
		if err := ensureRedisRunning(ctx, platformID); err != nil {
			return err
		}
	}
	if out, err := hostCommandOutput(ctx, "systemctl", "enable", "--now", "rspamd"); err != nil {
		return fmt.Errorf("systemctl enable --now rspamd: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := hostCommandOutput(ctx, "systemctl", "reload-or-restart", "rspamd"); err != nil {
		return fmt.Errorf("systemctl reload-or-restart rspamd: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func redisServiceUnit(platformID string) (string, error) {
	switch platformID {
	case "debian":
		return "redis-server", nil
	case "rhel":
		return "valkey", nil
	default:
		return "", fmt.Errorf("unsupported platform family %q for Redis service", platformID)
	}
}

func rspamdEnabled(cfg *config.Config) bool {
	return cfg != nil && spamFilteringEnabled(cfg.Provisioners.Mail)
}

func spamFilteringEnabled(mailCfg config.MailProvisionerConfig) bool {
	return strings.EqualFold(strings.TrimSpace(mailCfg.Spam), "rspamd")
}

// rspamdNeeded reports whether the node runs rspamd: it filters spam when
// provisioners.mail.spam asks for it and signs DKIM on every Postfix node.
func rspamdNeeded(mailCfg config.MailProvisionerConfig) bool {
	return spamFilteringEnabled(mailCfg) || strings.EqualFold(strings.TrimSpace(mailCfg.SMTP), "postfix")
}

func csmEnabled(cfg *config.Config) bool {
	return cfg != nil && cfg.Provisioners.Security.CSMEnabled()
}

func redisRequired(cfg *config.Config) bool {
	return rspamdEnabled(cfg) || csmEnabled(cfg)
}
