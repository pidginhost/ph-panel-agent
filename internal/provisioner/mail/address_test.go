package mail

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func TestParseMailboxAddressCanonicalizesAcceptedAddresses(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"alice@example.org", "alice@example.org"},
		{" Bob@Example.ORG ", "bob@example.org"},
		{"First.Last+tag@example.org", "first.last+tag@example.org"},
		{"a_b-c=d@mail.example.org", "a_b-c=d@mail.example.org"},
		{"x@xn--bcher-kva.example", "x@xn--bcher-kva.example"},
		{strings.Repeat("a", 64) + "@x.example", strings.Repeat("a", 64) + "@x.example"},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			address, domain, local, err := parseMailboxAddress(tc.raw)
			require.NoError(t, err)
			assert.Equal(t, tc.want, address)
			assert.Equal(t, tc.want, local+"@"+domain)
		})
	}
}

// Every mailbox address is rendered into Postfix maps, the Dovecot
// passwd-file, a filesystem path, and rspamd's UCL config. A local part
// outside the supported dot-atom subset must be refused before any of
// those files is written.
func TestParseMailboxAddressRejectsUnsupportedSyntax(t *testing.T) {
	for _, raw := range []string{
		`a"b@example.org`,
		`"quoted"@example.org`,
		"o'brien@example.org",
		"a,b@example.org",
		"a%b@example.org",
		"a!b@example.org",
		"#a@example.org",
		"a$b@example.org",
		"a{b}@example.org",
		"a|b@example.org",
		"a`b@example.org",
		"a&b@example.org",
		"a*b@example.org",
		"a?b@example.org",
		"a^b@example.org",
		"a~b@example.org",
		"a b@example.org",
		"a\tb@example.org",
		"caf\u00e9@example.org",
		"a..b@example.org",
		".a@example.org",
		"a.@example.org",
		strings.Repeat("a", 65) + "@example.org",
		"a@localhost",
		"a@bad_host.example.org",
		"a@-bad.example.org",
		"a@[192.0.2.1]",
		"a@example..org",
		strings.Repeat("a", 60) + "@" + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 63) + ".example",
	} {
		t.Run(raw, func(t *testing.T) {
			_, _, _, err := parseMailboxAddress(raw)
			require.Error(t, err)
		})
	}
}

// The rspamd ratelimit selector used to be broken out of by a double
// quote in a mailbox local part. The mailbox writers are the boundary
// that refuses such an address.
func TestMailboxWritersRejectQuoteInLocalPart(t *testing.T) {
	emails := []provisioner.EmailInfo{{Address: `a"b@example.org`, PasswordHash: "h"}}

	_, err := writeDovecotPasswd(t.TempDir(), emails, 1001, 1001, "/home/t")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid address")

	_, err = writeVirtualMailboxMap(t.TempDir(), emails, "tenant")
	require.Error(t, err)

	_, err = writeVirtualUIDMap(t.TempDir(), emails, 1001)
	require.Error(t, err)
}
