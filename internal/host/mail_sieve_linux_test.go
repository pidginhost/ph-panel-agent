//go:build linux

package host

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sieve-test executes Pigeonhole's actions but captures outgoing SMTP on stdout.
// Use the existing mail VM opt-in; no daemon config or mail queue is changed.
func TestSieveEnvelopeSendersLiveE2E(t *testing.T) {
	if os.Getenv("PHPANEL_MAIL_E2E") != "1" {
		t.Skip("set PHPANEL_MAIL_E2E=1 on the mail test VM")
	}
	sieveTest, err := exec.LookPath("sieve-test")
	require.NoError(t, err)
	dovecot, err := exec.LookPath("dovecot")
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	version, err := exec.CommandContext(ctx, dovecot, "--version").Output()
	require.NoError(t, err)
	v24 := strings.HasPrefix(string(version), "2.4.")
	require.True(t, v24 || strings.HasPrefix(string(version), "2.3."), "requires Dovecot 2.3 or 2.4")

	const mailbox = "box@tenant.example"
	const foreign = "alias@other.example"
	const vacation = `require "vacation";
vacation :from "alias@other.example" :addresses "alias@other.example" "Away";
discard;
`
	for _, tt := range []struct {
		name              string
		script            string
		to                string
		originalRecipient string
		want              []string
	}{
		{
			name: "vacation with mailbox in To",
			script: `require "vacation";
vacation "Away";
discard;
`,
			to: mailbox, want: []string{mailbox},
		},
		{
			name:   "vacation with forged original recipient and From",
			script: vacation,
			to:     foreign, want: []string{mailbox},
		},
		{
			name: "vacation with inherited foreign user email",
			script: `require "vacation";
vacation "Away";
discard;
`,
			to: foreign, originalRecipient: mailbox,
		},
		{
			name: "notification with forged From",
			script: `require "enotify";
notify :from "alias@other.example" "mailto:destination@outside.example";
discard;
`,
			to: mailbox, want: []string{mailbox},
		},
		{
			name:   "redirect with forged From",
			script: `redirect "destination@outside.example";`,
			to:     mailbox, want: []string{mailbox},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// A root VM runs the tool unprivileged. Its home must be reachable
			// without opening the parent of t.TempDir to other users.
			dir, err := os.MkdirTemp("/tmp", "phpanel-sieve-")
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, os.RemoveAll(dir)) })
			uid, gid := os.Geteuid(), os.Getegid()
			if uid == 0 {
				uid, gid = 65534, 65534
				require.NoError(t, os.Chown(dir, uid, gid))
			}
			write := func(name, body string) string {
				path := filepath.Join(dir, name)
				require.NoError(t, os.WriteFile(path, []byte(body), 0600))
				if os.Geteuid() == 0 {
					require.NoError(t, os.Chown(path, uid, gid))
				}
				return path
			}
			conf := write("dovecot.conf", sieveEnvelopeTestConfig(dir, v24))
			script := write("test.sieve", tt.script)
			message := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: sender policy\r\n\r\nHello\r\n", foreign, tt.to)
			mail := write("message.eml", message)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			originalRecipient := tt.originalRecipient
			if originalRecipient == "" {
				originalRecipient = foreign
			}
			cmd := exec.CommandContext(ctx, sieveTest, "-c", conf, "-e",
				"-r", mailbox, "-a", originalRecipient, "-f", "sender@outside.example", script, mail)
			// -u asks the live auth service for a userdb lookup. The tool's
			// local user mode instead takes its identity from the environment.
			cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "USER=" + mailbox}
			cmd.Dir = dir
			if os.Geteuid() == 0 {
				cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{
					Uid: uint32(uid), Gid: uint32(gid),
				}}
			}
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", out)

			var senders []string
			for _, line := range strings.Split(string(out), "\n") {
				_, rest, found := strings.Cut(line, "sending message from <")
				if found {
					address, _, closed := strings.Cut(rest, ">:")
					require.True(t, closed, "invalid captured SMTP sender: %s", line)
					senders = append(senders, address)
				}
			}
			assert.Equal(t, tt.want, senders, "%s", out)
		})
	}
}

// Start with alias settings an existing installation may have. Copy the managed
// sender settings from the real snippet so omissions remain visible to the test.
func sieveEnvelopeTestConfig(home string, v24 bool) string {
	var policy strings.Builder
	for _, line := range strings.Split(dovecotConfSnippet(v24), "\n") {
		key, _, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		switch strings.TrimSpace(key) {
		case "sieve_redirect_envelope_from", "sieve_notify_mailto_envelope_from",
			"sieve_vacation_send_from_recipient", "sieve_vacation_use_original_recipient", "sieve_user_email":
			policy.WriteString(line + "\n")
		}
	}
	base := fmt.Sprintf("base_dir = %s\nmail_home = %s\nhostname = mail.example\npostmaster_address = postmaster@tenant.example\n", home, home)
	const inherited = "sieve_vacation_use_original_recipient = yes\nsieve_user_email = alias@other.example\n"
	if v24 {
		return "dovecot_config_version = 2.4.0\ndovecot_storage_version = 2.4.0\n" + base +
			"mail_driver = maildir\nmail_path = %{home}/Maildir\nmail_inbox_path = %{home}/Maildir\n" +
			inherited + policy.String()
	}
	return base + "mail_location = maildir:~/Maildir\nplugin {\n" + inherited + policy.String() + "}\n"
}
