package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/config"
)

func TestRspamdManagedFilesIncludeOutboundRateLimit(t *testing.T) {
	files := rspamdManagedFiles(config.MailProvisionerConfig{
		Spam:                     "rspamd",
		OutboundRateLimitPerHour: 75,
		OutboundRateLimitBurst:   25,
	}, true)
	body := files["ratelimit.conf"]

	for _, want := range []string{
		`selector = "user.lower";`,
		`rate = "75 / 1h";`,
		`burst = 25;`,
		`message = "Outbound rate limit exceeded; try again later.";`,
	} {
		assert.Contains(t, body, want)
	}
	assert.NotContains(t, body, `symbol =`)
}

func TestRspamdOutboundRateLimitDefaults(t *testing.T) {
	files := rspamdManagedFiles(config.MailProvisionerConfig{Spam: "rspamd"}, true)
	body := files["ratelimit.conf"]

	assert.Contains(t, body, `rate = "100 / 1h";`)
	assert.Contains(t, body, `burst = 200;`)
	assert.NotContains(t, body, `rate = "0 / 1h";`)
	assert.False(t, strings.Contains(body, `burst = 0;`), body)
}

func TestRspamdActionsConfUsesLocalDFileShape(t *testing.T) {
	files := rspamdManagedFiles(config.MailProvisionerConfig{Spam: "rspamd"}, true)
	body := files["actions.conf"]

	for _, want := range []string{
		`greylist = 4;`,
		`add_header = 6;`,
		`rewrite_subject = 10;`,
		`reject = 15;`,
		`subject = "[SPAM] %s";`,
	} {
		assert.Contains(t, body, want)
	}
	assert.NotContains(t, body, `actions {`)
}

func TestDovecotSnippetEnablesSieveAutoresponderHook(t *testing.T) {
	assert.Contains(t, dovecotSnippetV23, `mail_plugins = $mail_plugins quota`)
	assert.Contains(t, dovecotSnippetV23, `quota = maildir:User quota`)
	assert.Contains(t, dovecotSnippetV23, `mail_plugins = $mail_plugins sieve`)
	assert.Contains(t, dovecotSnippetV23, `sieve_before = ~/.phpanel-autoresponder.sieve`)
	assert.Contains(t, dovecotSnippetV23, `sieve = ~/.phpanel-filters.sieve`)
}

func TestDovecotSnippetUsesIterablePasswdFileUserDB(t *testing.T) {
	assert.Contains(t, dovecotSnippetV23, "userdb {\n  driver = passwd-file\n  args   = username_format=%u /etc/phpanel/mail/passwd")
	assert.NotContains(t, dovecotSnippetV23, "userdb {\n  driver = static")
}

func TestDovecotSnippetKeepsFullAddressAuthUsernames(t *testing.T) {
	for _, want := range []string{
		"protocol lmtp {\n  auth_username_format = %Lu",
		"protocol imap {\n  auth_username_format = %Lu",
		"protocol pop3 {\n  auth_username_format = %Lu",
		"passdb {\n  driver = passwd-file\n  args   = scheme=BLF-CRYPT username_format=%u /etc/phpanel/mail/passwd",
		"userdb {\n  driver = passwd-file\n  args   = username_format=%u /etc/phpanel/mail/passwd",
	} {
		assert.Contains(t, dovecotSnippetV23, want)
	}
	assert.NotContains(t, dovecotSnippetV23, "auth_username_format = %Ln")
	assert.NotContains(t, dovecotSnippetV23, "username_format=%n")
}

func TestDovecotSnippetRemovesStaticVmailIdentity(t *testing.T) {
	// Phase 6: each mailbox runs under the owning tenant's uid/gid, so
	// the legacy default_fields pin must not reappear and the global
	// mail_uid / mail_gid / mail_privileged_group / mail_home settings
	// must be gone.
	assert.NotContains(t, dovecotSnippetV23, "default_fields = uid=")
	assert.NotContains(t, dovecotSnippetV23, "mail_uid")
	assert.NotContains(t, dovecotSnippetV23, "mail_gid")
	assert.NotContains(t, dovecotSnippetV23, "mail_privileged_group")
	assert.NotContains(t, dovecotSnippetV23, "mail_home")
}

func TestDovecotSnippetUsesPerMailboxMailLocation(t *testing.T) {
	// The passwd-file row supplies home=/home/<tenant>/Maildir/<domain>/<local>;
	// mail_location resolves the Maildir against that home.
	assert.Contains(t, dovecotSnippetV23, "mail_location = maildir:~/Maildir")
}

func TestDovecotSnippetWidensValidUIDBoundsAboveStaticVmail(t *testing.T) {
	assert.Contains(t, dovecotSnippetV23, "first_valid_uid = 1000")
	assert.Contains(t, dovecotSnippetV23, "last_valid_uid  = 65535")
	assert.NotContains(t, dovecotSnippetV23, "first_valid_uid = 5000")
	assert.NotContains(t, dovecotSnippetV23, "last_valid_uid  = 5000")
}

func TestPostfixSettingsRetireStaticVmailIdentity(t *testing.T) {
	got := map[string]string{}
	for _, kv := range postfixSettings(true) {
		got[kv[0]] = kv[1]
	}
	assert.Equal(t, "/home", got["virtual_mailbox_base"], "Phase 6: Maildir lives under /home/<tenant>")
	assert.Equal(t, "hash:/etc/phpanel/mail/uid_map", got["virtual_uid_maps"], "per-mailbox uid via hash map")
	assert.Equal(t, "hash:/etc/phpanel/mail/gid_map", got["virtual_gid_maps"], "per-mailbox gid via hash map")
	assert.NotContains(t, got["virtual_uid_maps"], "static:5000")
	assert.NotContains(t, got["virtual_gid_maps"], "static:5000")
	assert.NotEqual(t, "/var/mail/vhosts", got["virtual_mailbox_base"])
}

func TestMailMapSourcesIncludePostfixOwnerMaps(t *testing.T) {
	assert.ElementsMatch(t,
		[]string{"domains", "mailboxes", "aliases", "uid_map", "gid_map", "sender_logins", "login_senders",
			"suspended_recipients", "suspended_transport", "suspended_logins", "sender_transport", "srs_exclude", "passwd"},
		mailMapSourceFiles(),
	)
}

func TestDovecotSnippetV24UsesModernSyntax(t *testing.T) {
	// Ubuntu 26.04 ships Dovecot 2.4.2, which renamed mail_location ->
	// mail_driver/mail_path, requires named passdb/userdb blocks with
	// passwd_file_path, uses ssl_server_cert_file, and moved sieve to
	// named sieve_script blocks. Validated live against doveconf on a
	// 2.4.2 host.
	for _, want := range []string{
		"mail_driver = maildir",
		"mail_path = %{home}/Maildir",
		"mail_inbox_path = %{home}/Maildir",
		"passdb phpanel {",
		"passwd_file_path = /etc/phpanel/mail/passwd",
		"default_password_scheme = BLF-CRYPT",
		"userdb phpanel {",
		"ssl_server_cert_file = /etc/phpanel/certs/host.crt",
		"ssl_server_key_file = /etc/phpanel/certs/host.key",
		"sieve_script before {",
		"path = ~/.phpanel-autoresponder.sieve",
		"sieve_script personal {",
		"path = ~/.phpanel-filters.sieve",
		"auth_username_format = %{user | lower}",
	} {
		assert.Contains(t, dovecotSnippetV24, want)
	}
	// 2.3-only syntax must be gone: it fails to parse on 2.4 and the
	// daemon refuses to start.
	for _, banned := range []string{
		"mail_location",
		"ssl_cert = <",
		"ssl_key  = <",
		"args   =",
		"auth_username_format = %Lu",
	} {
		assert.NotContains(t, dovecotSnippetV24, banned)
	}
}

func TestDovecotConfSnippetSelectsByVersion(t *testing.T) {
	assert.Equal(t, dovecotSnippetV24, dovecotConfSnippet(true))
	assert.Equal(t, dovecotSnippetV23, dovecotConfSnippet(false))
}

func TestDovecotUsesV24Syntax(t *testing.T) {
	cases := []struct {
		version string
		want    bool
	}{
		{"2.4.2 (0962ed2104)", true},
		{"2.4.0", true},
		{"2.5.1 (abc)", true},
		{"3.0.0", true},
		{"2.3.21 (47349e2482)", false},
		{"2.3.0", false},
		{"2.2.36", false},
		{"", false},
		{"garbage", false},
	}
	for _, tc := range cases {
		assert.Equalf(t, tc.want, dovecotUsesV24Syntax(tc.version), "version %q", tc.version)
	}
}

// TestDovecotSnippetRaisesIMAPPerIPConnectionLimit pins the connection budget
// webmail needs. Dovecot caps concurrent IMAP connections per (user, IP) at 10
// by default, and every webmail connection reaches Dovecot from the panel
// host's single address, so that default is effectively a per-mailbox cap.
//
// Webmail holds one pooled connection per logged-in session plus a second
// dedicated IMAP IDLE connection for each session with an open tab, so a user
// signed in from a handful of devices reaches 10 and starts seeing mail calls
// fail. Direct IMAP clients are unaffected: they connect from their own
// addresses and keep their own budgets.
func TestDovecotSnippetRaisesIMAPPerIPConnectionLimit(t *testing.T) {
	for _, snippet := range []string{dovecotSnippetV23, dovecotSnippetV24} {
		assert.Contains(t, snippet, "mail_max_userip_connections = 50")
	}

	// The setting only takes effect inside the imap protocol block; at the
	// top level it would not apply to the imap service.
	for _, snippet := range []string{dovecotSnippetV23, dovecotSnippetV24} {
		_, afterHeader, found := strings.Cut(snippet, "protocol imap {")
		require.True(t, found, "snippet has no protocol imap block")
		imapBlock, _, found := strings.Cut(afterHeader, "\n}")
		require.True(t, found, "protocol imap block is not terminated")
		assert.Contains(t, imapBlock, "mail_max_userip_connections = 50",
			"the limit must sit inside protocol imap")
	}
}

func postfixSettingsMap(localLoginSenders bool) map[string]string {
	got := map[string]string{}
	for _, kv := range postfixSettings(localLoginSenders) {
		got[kv[0]] = kv[1]
	}
	return got
}

// Authenticated clients may use only envelope senders their login owns, on
// every listener. Port 25 checks authenticated sessions alone, so inbound
// mail from other servers is not affected.
func TestPostfixSettingsEnforceSenderOwnership(t *testing.T) {
	got := postfixSettingsMap(true)
	assert.Equal(t, "hash:/etc/phpanel/mail/sender_logins", got["smtpd_sender_login_maps"])
	assert.Equal(t,
		"check_sasl_access hash:/etc/phpanel/mail/suspended_logins, reject_authenticated_sender_login_mismatch",
		got["smtpd_sender_restrictions"])
	assert.Equal(t,
		"inline:{ { root = * }, { postfix = * } }, hash:/etc/phpanel/mail/login_senders",
		got["local_login_sender_maps"])
}

// Port 25 refuses mail to an incoming-suspended address, and an
// authenticated session of a login- or outgoing-suspended mailbox may not
// send. Unauthenticated sessions find no SASL login to look up.
func TestPostfixSettingsRefuseSuspendedMailboxes(t *testing.T) {
	got := postfixSettingsMap(true)
	assert.Equal(t, "check_recipient_access hash:/etc/phpanel/mail/suspended_recipients",
		got["smtpd_recipient_restrictions"])
	assert.True(t, strings.HasPrefix(got["smtpd_sender_restrictions"], "check_sasl_access hash:/etc/phpanel/mail/suspended_logins,"),
		"the login check precedes the sender ownership check")
}

// A tenant's ~/.forward must not run commands or write files: local(8)
// would run them as the tenant outside its cgroup and jail. The root-owned
// aliases file keeps both.
func TestPostfixSettingsRestrictCommandAndFileDeliveryToAliases(t *testing.T) {
	for _, localLoginSenders := range []bool{true, false} {
		got := postfixSettingsMap(localLoginSenders)
		assert.Equal(t, "alias", got["allow_mail_to_commands"])
		assert.Equal(t, "alias", got["allow_mail_to_files"])
		assert.Equal(t, "$myhostname, localhost.$mydomain, localhost", got["mydestination"])
		_, present := got["local_recipient_maps"]
		assert.False(t, present, "local recipient routing stays at the Postfix default")
	}
}

func TestPostfixSettingsOmitLocalLoginSenderMapsWhenUnsupported(t *testing.T) {
	got := postfixSettingsMap(false)
	_, present := got["local_login_sender_maps"]
	assert.False(t, present, "Postfix before 3.6 does not know local_login_sender_maps")
	assert.Equal(t, "hash:/etc/phpanel/mail/sender_logins", got["smtpd_sender_login_maps"])
}

func TestPostfixSupportsLocalLoginSenderMaps(t *testing.T) {
	cases := []struct {
		version string
		want    bool
	}{
		{"3.10.6\n", true},
		{"3.8.6", true},
		{"3.6.0", true},
		{"3.6", true},
		{"4.0.1", true},
		{"3.5.25", false},
		{"2.11.3", false},
		{"", false},
		{"garbage", false},
		{"3.x", false},
	}
	for _, tc := range cases {
		assert.Equalf(t, tc.want, postfixSupportsLocalLoginSenderMaps(tc.version), "version %q", tc.version)
	}
}

func TestPostfixSubmissionRejectsSenderLoginMismatch(t *testing.T) {
	got := map[string]string{}
	for _, o := range postfixSubmissionOverrides() {
		got[o[0]] = o[1]
	}
	for _, service := range []string{"submission/inet", "smtps/inet"} {
		assert.True(t, strings.HasSuffix(got[service+"/smtpd_sender_restrictions"], ",reject_sender_login_mismatch"), service)
		assert.Equal(t, "permit_sasl_authenticated,reject", got[service+"/smtpd_relay_restrictions"], service)
	}
}

// Submission and smtps check the suspension maps before the authenticated
// session is permitted. master.cf -o values cannot hold spaces, so each list
// is comma-separated.
func TestPostfixSubmissionRefusesSuspendedMailboxes(t *testing.T) {
	got := map[string]string{}
	for _, o := range postfixSubmissionOverrides() {
		got[o[0]] = o[1]
		assert.NotContains(t, o[1], " ", o[0])
	}
	for _, service := range []string{"submission/inet", "smtps/inet"} {
		assert.Equal(t, "check_recipient_access,hash:/etc/phpanel/mail/suspended_recipients,permit_sasl_authenticated,reject",
			got[service+"/smtpd_recipient_restrictions"], service)
		assert.Equal(t, "check_sasl_access,hash:/etc/phpanel/mail/suspended_logins,reject_sender_login_mismatch",
			got[service+"/smtpd_sender_restrictions"], service)
	}
}

// Postfix fails every lookup of a table whose database is missing, so the
// suspension maps are seeded and compiled with the others.
func TestPostfixHashMapsIncludeSuspensionMaps(t *testing.T) {
	assert.Contains(t, postfixHashMaps(), "suspended_recipients")
	assert.Contains(t, postfixHashMaps(), "suspended_transport")
	assert.Contains(t, postfixHashMaps(), "suspended_logins")
}

// The agent's transport table goes in front of the operator's, so an
// incoming-suspended mailbox's error transport wins on every delivery path;
// the operator's own tables are kept after it.
func TestTransportMapsPutTheSuspensionTableFirst(t *testing.T) {
	ours := "hash:/etc/phpanel/mail/suspended_transport"
	for _, tc := range []struct {
		current, want string
		reordered     bool
	}{
		{current: "", want: ours},
		{current: "  \n", want: ours},
		{current: "hash:/etc/postfix/transport", want: ours + ", hash:/etc/postfix/transport"},
		{current: "inline:{ a@x = smtp:[relay] }, hash:/etc/postfix/transport",
			want: ours + ", inline:{ a@x = smtp:[relay] }, hash:/etc/postfix/transport"},
		{current: ours, want: ours},
		{current: ours + ", hash:/etc/postfix/transport", want: ours + ", hash:/etc/postfix/transport"},
		{current: "hash:/etc/postfix/transport, " + ours, want: "hash:/etc/postfix/transport, " + ours, reordered: true},
		{current: "hash:/etc/postfix/transport " + ours, want: "hash:/etc/postfix/transport " + ours, reordered: true},
		// Only a whole entry is the suspension table.
		{current: ours + ".old", want: ours + ", " + ours + ".old"},
		{current: "hash:/etc/postfix/transport, " + ours + ".old", want: ours + ", hash:/etc/postfix/transport, " + ours + ".old"},
		{current: "inline:{ x=" + ours + " }", want: ours + ", inline:{ x=" + ours + " }"},
	} {
		got, reordered := transportMapsWithSuspension(tc.current)
		assert.Equal(t, tc.want, got, "current %q", tc.current)
		assert.Equal(t, tc.reordered, reordered, "current %q", tc.current)
	}
}

func TestApplyTransportMapsReadsAndPrependsTheOperatorValue(t *testing.T) {
	var calls [][]string
	orig := hostCommandOutput
	hostCommandOutput = func(_ context.Context, name string, args ...string) ([]byte, error) {
		require.Equal(t, "postconf", name)
		calls = append(calls, args)
		if args[0] == "-h" {
			return []byte("hash:/etc/postfix/transport\n"), nil
		}
		return nil, nil
	}
	t.Cleanup(func() { hostCommandOutput = orig })

	require.NoError(t, applyTransportMaps(context.Background()))
	assert.Equal(t, [][]string{
		{"-h", "transport_maps"},
		{"-e", "transport_maps=hash:/etc/phpanel/mail/suspended_transport, hash:/etc/postfix/transport"},
	}, calls)
}

// Without the current value the operator's tables would be overwritten, so
// a failed read stops instead.
func TestApplyTransportMapsStopsWhenItCannotRead(t *testing.T) {
	orig := hostCommandOutput
	hostCommandOutput = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		require.Equal(t, "-h", args[0], "nothing is written after a failed read")
		return []byte("postconf: fatal"), errors.New("exit status 1")
	}
	t.Cleanup(func() { hostCommandOutput = orig })
	require.ErrorContains(t, applyTransportMaps(context.Background()), "transport_maps")
}

// A fresh node has map sources but no compiled databases until the first
// mail pass. Bootstrap compiles the missing ones so the lookups Postfix and
// postdrop make from the start do not fail.
func TestEnsurePostfixMapDatabasesCompilesMissingOnly(t *testing.T) {
	dir := t.TempDir()
	for _, name := range postfixHashMaps() {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), nil, 0o644))
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "domains.db"), nil, 0o644))

	var compiled []string
	orig := hostCommandOutput
	hostCommandOutput = func(_ context.Context, name string, args ...string) ([]byte, error) {
		require.Equal(t, "postmap", name)
		require.Len(t, args, 1)
		compiled = append(compiled, filepath.Base(args[0]))
		return nil, nil
	}
	t.Cleanup(func() { hostCommandOutput = orig })

	require.NoError(t, ensurePostfixMapDatabases(context.Background(), dir))
	assert.Equal(t, []string{"mailboxes", "aliases", "uid_map", "gid_map", "sender_logins", "login_senders",
		"suspended_recipients", "suspended_transport", "suspended_logins", "sender_transport"}, compiled)
}

func TestPostfixRoutesDedicatedSendersByTransportMap(t *testing.T) {
	got := postfixSettingsMap(true)
	assert.Equal(t, "hash:"+mailDataDir+"/sender_transport", got["sender_dependent_default_transport_maps"])
	assert.Contains(t, postfixHashMaps(), "sender_transport", "bootstrap creates and compiles the empty map")
}

// rspamd signs outbound DKIM on every mail node, so it sits in the milter
// chain whether or not spam filtering is on. OpenDKIM only verifies.
func TestPostfixMilterChainIncludesRspamdSigner(t *testing.T) {
	got := postfixSettingsMap(true)
	assert.Equal(t, "inet:127.0.0.1:8891,inet:127.0.0.1:11332", got["smtpd_milters"])
	assert.Equal(t, "inet:127.0.0.1:8891,inet:127.0.0.1:11332", got["non_smtpd_milters"])
}

func TestOpenDKIMSnippetVerifiesOnly(t *testing.T) {
	settings := map[string]string{}
	for _, line := range strings.Split(opendkimSnippet, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && !strings.HasPrefix(fields[0], "#") {
			settings[fields[0]] = fields[1]
		}
	}
	assert.Equal(t, "v", settings["Mode"])
	assert.Equal(t, "inet:8891@127.0.0.1", settings["Socket"])
	for _, key := range []string{"KeyTable", "SigningTable", "InternalHosts", "ExternalIgnoreList"} {
		_, present := settings[key]
		assert.False(t, present, key)
	}
}

func TestRspamdDKIMSigningMatchesSenderAndLogin(t *testing.T) {
	for _, spam := range []string{"", "rspamd"} {
		body := rspamdManagedFiles(config.MailProvisionerConfig{Spam: spam}, true)["dkim_signing.conf"]
		for _, want := range []string{
			"sign_authenticated = true;",
			"sign_local = true;",
			"sign_inbound = false;",
			"allow_username_mismatch = false;",
			"allow_hdrfrom_mismatch = false;",
			"allow_hdrfrom_mismatch_local = false;",
			"allow_hdrfrom_mismatch_sign_networks = false;",
			"allow_hdrfrom_multiple = false;",
			"allow_envfrom_empty = false;",
			"try_fallback = false;",
			`use_domain = "header";`,
			"use_esld = false;",
			"use_redis = false;",
			`selector = "phpanel";`,
			`path_map = "/etc/phpanel/mail/dkim/signing_keys";`,
		} {
			assert.Contains(t, body, want, spam)
		}
	}
}

// rspamd treats private networks as local by default, and sign_local signs
// local mail without a login. Only loopback may count.
func TestRspamdLocalAddressesAreLoopbackOnly(t *testing.T) {
	body := rspamdOverrideFiles()["options.inc"]
	assert.Contains(t, body, `local_addrs = ["127.0.0.0/8", "::1"];`)
}

// Without provisioners.mail.spam rspamd only signs: no score leads to an
// action, and the Redis-backed and per-tenant spam files are absent.
func TestRspamdSpamOffRendersNoActions(t *testing.T) {
	files := rspamdManagedFiles(config.MailProvisionerConfig{}, true)
	for _, want := range []string{"reject = null;", "add_header = null;", "rewrite_subject = null;", "greylist = null;"} {
		assert.Contains(t, files["actions.conf"], want)
	}
	for _, name := range rspamdSpamFiles() {
		_, present := files[name]
		assert.False(t, present, name)
	}
	on := rspamdManagedFiles(config.MailProvisionerConfig{Spam: "rspamd"}, true)
	assert.Contains(t, on["actions.conf"], "reject = 15;")
	for _, name := range []string{"redis.conf", "ratelimit.conf", "dmarc.conf"} {
		assert.Contains(t, on, name)
	}
}

func TestWriteRspamdConfigRemovesSpamFilesWhenSpamOff(t *testing.T) {
	local := filepath.Join(t.TempDir(), "local.d")
	override := filepath.Join(t.TempDir(), "override.d")

	changed, err := writeRspamdConfig(local, override, config.MailProvisionerConfig{Spam: "rspamd"}, true)
	require.NoError(t, err)
	assert.True(t, changed)
	require.NoError(t, os.WriteFile(filepath.Join(local, "settings.conf"), []byte("tenant settings\n"), 0o644))

	changed, err = writeRspamdConfig(local, override, config.MailProvisionerConfig{Spam: "rspamd"}, true)
	require.NoError(t, err)
	assert.False(t, changed, "matching config files need no rewrite")

	changed, err = writeRspamdConfig(local, override, config.MailProvisionerConfig{}, true)
	require.NoError(t, err)
	assert.True(t, changed)
	for _, name := range rspamdSpamFiles() {
		assert.NoFileExists(t, filepath.Join(local, name))
	}
	actions, err := os.ReadFile(filepath.Join(local, "actions.conf"))
	require.NoError(t, err)
	assert.Contains(t, string(actions), "reject = null;")
	assert.FileExists(t, filepath.Join(local, "dkim_signing.conf"))
	assert.FileExists(t, filepath.Join(override, "options.inc"))

	changed, err = writeRspamdConfig(local, override, config.MailProvisionerConfig{}, true)
	require.NoError(t, err)
	assert.False(t, changed)
}

func TestRspamdNeededOnEveryMailNode(t *testing.T) {
	assert.True(t, rspamdNeeded(config.MailProvisionerConfig{SMTP: "postfix", IMAP: "dovecot"}))
	assert.True(t, rspamdNeeded(config.MailProvisionerConfig{SMTP: " Postfix ", IMAP: "dovecot", Spam: "rspamd"}))
	assert.True(t, rspamdNeeded(config.MailProvisionerConfig{Spam: "rspamd"}))
	assert.False(t, rspamdNeeded(config.MailProvisionerConfig{}))
}

// TestDovecotSnippetsPinSieveEnvelopeSendersToMailbox keeps the envelope
// sender of Sieve redirects, vacation replies and notifications on the
// mailbox address. rspamd signs local mail whose envelope and From domains
// match, and Dovecot's LMTP runs sendmail as root, so local_login_sender_maps
// does not apply: with the original sender as envelope, a redirected message
// with a forged From would be signed for the forged domain.
func TestDovecotSnippetsPinSieveEnvelopeSendersToMailbox(t *testing.T) {
	_, plugin, found := strings.Cut(dovecotSnippetV23, "\nplugin {")
	require.True(t, found, "2.3 snippet has no plugin block")
	plugin, _, found = strings.Cut(plugin, "\n}")
	require.True(t, found, "2.3 plugin block is not terminated")
	lines := strings.Split(plugin, "\n")
	assert.Contains(t, lines, "  sieve_redirect_envelope_from = recipient")
	assert.Contains(t, lines, "  sieve_vacation_send_from_recipient = yes")
	assert.Contains(t, lines, "  sieve_notify_mailto_envelope_from = recipient")
	assert.Contains(t, lines, "  sieve_vacation_use_original_recipient = no")
	assert.Contains(t, lines, "  sieve_user_email =")

	// 2.4 has no plugin block; the settings are top level.
	lines = strings.Split(dovecotSnippetV24, "\n")
	assert.Contains(t, lines, "sieve_redirect_envelope_from = recipient")
	assert.Contains(t, lines, "sieve_vacation_send_from_recipient = yes")
	assert.Contains(t, lines, "sieve_notify_mailto_envelope_from = recipient")
	assert.Contains(t, lines, "sieve_vacation_use_original_recipient = no")
	assert.Contains(t, lines, "sieve_user_email =")
	assert.NotContains(t, dovecotSnippetV24, "plugin {")

	// Dovecot 2.4 checks sieve_user_email as an address when it parses the
	// config, so a %{user} value makes the whole config invalid. Clear any
	// inherited address without introducing an unexpanded login template.
	for _, snippet := range []string{dovecotSnippetV23, dovecotSnippetV24} {
		assert.NotContains(t, snippet, "sieve_user_email = %")
	}
}

// Without local_login_sender_maps (Postfix before 3.6) any local account
// can pick a hosted domain as sendmail envelope and From, so rspamd must not
// sign local mail there.
func TestRspamdDKIMSigningSkipsLocalMailWithoutSendmailPolicy(t *testing.T) {
	body := rspamdManagedFiles(config.MailProvisionerConfig{}, false)["dkim_signing.conf"]
	assert.Contains(t, body, "sign_local = false;")
	assert.NotContains(t, body, "sign_local = true;")
	assert.Contains(t, body, "sign_authenticated = true;")
	assert.Contains(t, rspamdManagedFiles(config.MailProvisionerConfig{}, true)["dkim_signing.conf"], "sign_local = true;")
}

// main.cf enables SASL on every listener, the port 25 one included, so AUTH
// must wait for TLS there; submission and smtps already require it.
func TestPostfixSettingsOfferAuthOnlyOverTLS(t *testing.T) {
	got := postfixSettingsMap(true)
	assert.Equal(t, "yes", got["smtpd_sasl_auth_enable"])
	assert.Equal(t, "yes", got["smtpd_tls_auth_only"])
	for _, o := range postfixSubmissionOverrides() {
		assert.NotContains(t, o[0], "smtpd_tls_auth_only", "a service override would reopen AUTH before TLS")
	}
}

// Without spam filtering rspamd only signs: every default module that sends
// message data off the host (DNS lists, hash and phishing services, sender
// DNS lookups) or fetches remote maps is disabled. Spam filtering brings them
// back.
func TestRspamdSpamOffDisablesNetworkModules(t *testing.T) {
	want := []string{"arc", "asn", "dmarc", "fuzzy_check", "hfilter", "mid",
		"mime_types", "multimap", "once_received", "phishing", "rbl", "spf", "whitelist"}
	assert.ElementsMatch(t, want, rspamdNetworkModules())

	off := rspamdManagedFiles(config.MailProvisionerConfig{}, true)
	on := rspamdManagedFiles(config.MailProvisionerConfig{Spam: "rspamd"}, true)
	for _, module := range want {
		assert.Equal(t, rspamdModuleOff, off[module+".conf"], module)
		assert.NotEqual(t, rspamdModuleOff, on[module+".conf"], module)
	}
	assert.Contains(t, rspamdModuleOff, "enabled = false;")
	assert.Contains(t, on["dmarc.conf"], "enabled = true;")
	// dkim_signing calls into the dkim module, so it stays loaded.
	_, dkim := off["dkim.conf"]
	assert.False(t, dkim)
}

// Turning spam filtering on removes only the agent's disable stubs; a module
// file the operator wrote stays.
func TestWriteRspamdConfigRemovesOnlyItsModuleStubs(t *testing.T) {
	local := filepath.Join(t.TempDir(), "local.d")
	override := filepath.Join(t.TempDir(), "override.d")
	_, err := writeRspamdConfig(local, override, config.MailProvisionerConfig{}, true)
	require.NoError(t, err)
	for _, module := range rspamdNetworkModules() {
		body, err := os.ReadFile(filepath.Join(local, module+".conf"))
		require.NoError(t, err)
		assert.Equal(t, rspamdModuleOff, string(body), module)
	}
	operator := "# operator rbl tuning\nrbls { }\n"
	require.NoError(t, os.WriteFile(filepath.Join(local, "rbl.conf"), []byte(operator), 0o644))

	changed, err := writeRspamdConfig(local, override, config.MailProvisionerConfig{Spam: "rspamd"}, true)
	require.NoError(t, err)
	assert.True(t, changed)
	for _, module := range rspamdNetworkModules() {
		path := filepath.Join(local, module+".conf")
		switch module {
		case "rbl":
			body, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, operator, string(body))
		case "dmarc":
			body, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, rspamdDmarcConf, string(body))
		default:
			assert.NoFileExists(t, path, module)
		}
	}
	changed, err = writeRspamdConfig(local, override, config.MailProvisionerConfig{Spam: "rspamd"}, true)
	require.NoError(t, err)
	assert.False(t, changed)
}
