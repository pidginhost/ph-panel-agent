package mail

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func TestWriteVirtualMailboxMapPrefixesTenantHome(t *testing.T) {
	dir := t.TempDir()
	emails := []provisioner.EmailInfo{
		{Address: "alice@example.org"},
		{Address: " Bob@Example.org "},
	}
	require.NoError(t, wroteErr(writeVirtualMailboxMap(dir, emails, "alice-tenant")))

	body, err := os.ReadFile(filepath.Join(dir, "virtual_mailbox_maps"))
	require.NoError(t, err)
	got := string(body)

	assert.Contains(t, got, "alice@example.org\talice-tenant/Maildir/example.org/alice/Maildir/\n")
	assert.Contains(t, got, "bob@example.org\talice-tenant/Maildir/example.org/bob/Maildir/\n")
	for _, line := range strings.Split(strings.TrimSpace(got), "\n") {
		_, value, ok := strings.Cut(line, "\t")
		require.True(t, ok)
		assert.False(t, strings.HasPrefix(value, "/"), "virtual_mailbox_base=/home requires relative map values")
	}
}

func TestWriteVirtualMailboxMapRejectsUnsafeTenantUsername(t *testing.T) {
	dir := t.TempDir()
	emails := []provisioner.EmailInfo{{Address: "alice@example.org"}}
	for _, name := range []string{"", "..", ".", "with/slash", `with\backslash`, "with space", "with\nnewline", "Upper", "with\x00null"} {
		t.Run(name, func(t *testing.T) {
			_, err := writeVirtualMailboxMap(dir, emails, name)
			require.Error(t, err)
		})
	}
}

func TestWriteVirtualUIDGIDMapsEmitPerAddress(t *testing.T) {
	dir := t.TempDir()
	emails := []provisioner.EmailInfo{
		{Address: "alice@example.org"},
		{Address: "bob@example.org"},
	}
	require.NoError(t, wroteErr(writeVirtualUIDMap(dir, emails, 1001)))
	require.NoError(t, wroteErr(writeVirtualGIDMap(dir, emails, 1002)))

	uidBody, err := os.ReadFile(filepath.Join(dir, "virtual_uid_map"))
	require.NoError(t, err)
	assert.Contains(t, string(uidBody), "alice@example.org\t1001\n")
	assert.Contains(t, string(uidBody), "bob@example.org\t1001\n")

	gidBody, err := os.ReadFile(filepath.Join(dir, "virtual_gid_map"))
	require.NoError(t, err)
	assert.Contains(t, string(gidBody), "alice@example.org\t1002\n")
	assert.Contains(t, string(gidBody), "bob@example.org\t1002\n")
}

func TestWriteVirtualOwnerMapRejectsZeroID(t *testing.T) {
	dir := t.TempDir()
	emails := []provisioner.EmailInfo{{Address: "alice@example.org"}}
	require.Error(t, wroteErr(writeVirtualUIDMap(dir, emails, 0)))
	require.Error(t, wroteErr(writeVirtualGIDMap(dir, emails, 0)))
	require.Error(t, wroteErr(writeVirtualUIDMap(dir, emails, -1)))
}

func TestWriteVirtualOwnerMapAllowsEmptyListWithoutResolvedOwner(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, wroteErr(writeVirtualUIDMap(dir, nil, 0)))
	require.NoError(t, wroteErr(writeVirtualGIDMap(dir, nil, 0)))

	uidBody, err := os.ReadFile(filepath.Join(dir, "virtual_uid_map"))
	require.NoError(t, err)
	assert.Empty(t, strings.TrimSpace(string(uidBody)))

	gidBody, err := os.ReadFile(filepath.Join(dir, "virtual_gid_map"))
	require.NoError(t, err)
	assert.Empty(t, strings.TrimSpace(string(gidBody)))
}

func TestWriteVirtualOwnerMapRejectsMalformedAddress(t *testing.T) {
	dir := t.TempDir()
	for _, addr := range []string{"no-at-sign", "x@.", "x@y/z"} {
		t.Run(addr, func(t *testing.T) {
			_, err := writeVirtualUIDMap(dir, []provisioner.EmailInfo{{Address: addr}}, 1001)
			require.Error(t, err)
		})
	}
}

func ownDomains(names ...string) []provisioner.DomainInfo {
	domains := make([]provisioner.DomainInfo, 0, len(names))
	for _, name := range names {
		domains = append(domains, provisioner.DomainInfo{Name: name})
	}
	return domains
}

func TestWriteVirtualAliasMapAcceptsOwnAddressAndOwnCatchAll(t *testing.T) {
	dir := t.TempDir()
	forwarders := []provisioner.EmailForwarderInfo{
		{Source: "Sales@Own.Example", Destination: "ops@elsewhere.example"},
		{Source: "first.last+tag@own.example", Destination: "a_b-c=d@elsewhere.example"},
		{Source: "@own.example", Destination: "CatchAll@Elsewhere.Example"},
		{Source: "info@second.example", Destination: "sales@own.example"},
	}
	require.NoError(t, wroteErr(writeVirtualAliasMap(dir, forwarders, ownDomains("Own.Example", " second.example "))))

	body, err := os.ReadFile(filepath.Join(dir, "virtual_alias_maps"))
	require.NoError(t, err)
	assert.Equal(t,
		"sales@own.example\tops@elsewhere.example\n"+
			"first.last+tag@own.example\ta_b-c=d@elsewhere.example\n"+
			"@own.example\tCatchAll@Elsewhere.Example\n"+
			"info@second.example\tsales@own.example\n",
		string(body),
		"sources are canonical lower-case; destinations keep their case")
}

// postmap keeps only the first row of a duplicate key, so a second
// forwarder for the same source used to be dropped. Every destination of a
// source lands in one row, in a stable order whatever the input order.
func TestWriteVirtualAliasMapGroupsDestinationsBySource(t *testing.T) {
	forwarders := []provisioner.EmailForwarderInfo{
		{Source: "sales@own.example", Destination: "b@elsewhere.example"},
		{Source: "info@own.example", Destination: "x@elsewhere.example"},
		{Source: "Sales@Own.Example", Destination: "a@elsewhere.example"},
		{Source: "sales@own.example", Destination: "b@elsewhere.example"},
		{Source: "@own.example", Destination: "C@elsewhere.example"},
		{Source: "@own.example", Destination: "c@elsewhere.example"},
	}
	want := "sales@own.example\ta@elsewhere.example,b@elsewhere.example\n" +
		"info@own.example\tx@elsewhere.example\n" +
		"@own.example\tC@elsewhere.example,c@elsewhere.example\n"

	dir := t.TempDir()
	require.NoError(t, wroteErr(writeVirtualAliasMap(dir, forwarders, ownDomains("own.example"))))
	body, err := os.ReadFile(filepath.Join(dir, "virtual_alias_maps"))
	require.NoError(t, err)
	assert.Equal(t, want, string(body))

	reordered := []provisioner.EmailForwarderInfo{forwarders[2], forwarders[0], forwarders[1], forwarders[5], forwarders[4]}
	rendered, err := renderVirtualAliasMap(reordered, ownDomains("own.example"))
	require.NoError(t, err)
	assert.Equal(t, want, rendered, "destination order must not depend on input order")
}

// A forwarder row is written verbatim into a Postfix map that every
// tenant's mail is looked up in. Whitespace or a line break in either
// field would add rows the tenant does not own, so each one must fail
// the write rather than be trimmed or dropped.
func TestWriteVirtualAliasMapRejectsWhitespaceAndLineBreaks(t *testing.T) {
	for _, tc := range []struct {
		name string
		fwd  provisioner.EmailForwarderInfo
	}{
		{"newline in source", provisioner.EmailForwarderInfo{Source: "a@own.example\nceo@victim.example", Destination: "x@evil.example"}},
		{"crlf in source", provisioner.EmailForwarderInfo{Source: "a@own.example\r\n@victim.example", Destination: "x@evil.example"}},
		{"tab in source", provisioner.EmailForwarderInfo{Source: "ceo@victim.example\tx@own.example", Destination: "x@evil.example"}},
		{"space in source", provisioner.EmailForwarderInfo{Source: "ceo@victim.example x@own.example", Destination: "x@evil.example"}},
		{"trailing newline in source", provisioner.EmailForwarderInfo{Source: "a@own.example\n", Destination: "x@evil.example"}},
		{"leading space in source", provisioner.EmailForwarderInfo{Source: " a@own.example", Destination: "x@evil.example"}},
		{"newline in destination", provisioner.EmailForwarderInfo{Source: "a@own.example", Destination: "x@evil.example\nceo@victim.example x@evil.example"}},
		{"crlf in destination", provisioner.EmailForwarderInfo{Source: "a@own.example", Destination: "x@evil.example\r\n@victim.example x@evil.example"}},
		{"tab in destination", provisioner.EmailForwarderInfo{Source: "a@own.example", Destination: "x@evil.example\tceo@victim.example"}},
		{"space in destination", provisioner.EmailForwarderInfo{Source: "a@own.example", Destination: "x@evil.example ceo@victim.example"}},
		{"nul in destination", provisioner.EmailForwarderInfo{Source: "a@own.example", Destination: "x@evil.example\x00"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			_, err := writeVirtualAliasMap(dir, []provisioner.EmailForwarderInfo{tc.fwd}, ownDomains("own.example"))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "whitespace or a control character")
			require.NoFileExists(t, filepath.Join(dir, "virtual_alias_maps"))
		})
	}
}

func TestWriteVirtualAliasMapRejectsSourceOnDomainTenantDoesNotOwn(t *testing.T) {
	for _, tc := range []struct {
		name   string
		source string
	}{
		{"foreign address", "ceo@victim.example"},
		{"foreign catch-all", "@foreign.tld"},
		{"subdomain of own domain", "ceo@mail.own.example"},
		{"own domain as a suffix", "ceo@notown.example"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			_, err := writeVirtualAliasMap(dir, []provisioner.EmailForwarderInfo{
				{Source: tc.source, Destination: "x@evil.example"},
			}, ownDomains("own.example"))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "not one of the tenant's domains")
			require.NoFileExists(t, filepath.Join(dir, "virtual_alias_maps"))
		})
	}
}

func TestWriteVirtualAliasMapRejectsTenantWithoutDomains(t *testing.T) {
	_, err := writeVirtualAliasMap(t.TempDir(), []provisioner.EmailForwarderInfo{
		{Source: "@victim.example", Destination: "x@evil.example"},
	}, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not one of the tenant's domains")
}

func TestWriteVirtualAliasMapRejectsUnsafeAddressSyntax(t *testing.T) {
	for _, tc := range []struct {
		name string
		fwd  provisioner.EmailForwarderInfo
	}{
		{"double quote in source", provisioner.EmailForwarderInfo{Source: `a"b@own.example`, Destination: "x@elsewhere.example"}},
		{"quoted local part", provisioner.EmailForwarderInfo{Source: `"a b"@own.example`, Destination: "x@elsewhere.example"}},
		{"single quote in destination", provisioner.EmailForwarderInfo{Source: "a@own.example", Destination: "o'brien@elsewhere.example"}},
		{"comma in destination", provisioner.EmailForwarderInfo{Source: "a@own.example", Destination: "x@elsewhere.example,ceo@victim.example"}},
		{"comma in source", provisioner.EmailForwarderInfo{Source: "a,b@own.example", Destination: "x@elsewhere.example"}},
		{"percent hack", provisioner.EmailForwarderInfo{Source: "a@own.example", Destination: "ceo%victim.example@elsewhere.example"}},
		{"bang path", provisioner.EmailForwarderInfo{Source: "a@own.example", Destination: "victim.example!ceo@elsewhere.example"}},
		{"map comment", provisioner.EmailForwarderInfo{Source: "#a@own.example", Destination: "x@elsewhere.example"}},
		{"path separator", provisioner.EmailForwarderInfo{Source: "a/b@own.example", Destination: "x@elsewhere.example"}},
		{"variable syntax", provisioner.EmailForwarderInfo{Source: "a@own.example", Destination: "${x}@elsewhere.example"}},
		{"pipe", provisioner.EmailForwarderInfo{Source: "a@own.example", Destination: "|cmd@elsewhere.example"}},
		{"non ascii local part", provisioner.EmailForwarderInfo{Source: "caf\u00e9@own.example", Destination: "x@elsewhere.example"}},
		{"leading dot", provisioner.EmailForwarderInfo{Source: ".a@own.example", Destination: "x@elsewhere.example"}},
		{"double dot", provisioner.EmailForwarderInfo{Source: "a..b@own.example", Destination: "x@elsewhere.example"}},
		{"two at signs in source", provisioner.EmailForwarderInfo{Source: "a@victim.example@own.example", Destination: "x@elsewhere.example"}},
		{"two at signs in destination", provisioner.EmailForwarderInfo{Source: "a@own.example", Destination: "x@victim.example@elsewhere.example"}},
		{"catch-all destination", provisioner.EmailForwarderInfo{Source: "a@own.example", Destination: "@elsewhere.example"}},
		{"single-label destination domain", provisioner.EmailForwarderInfo{Source: "a@own.example", Destination: "root@localhost"}},
		{"address literal destination", provisioner.EmailForwarderInfo{Source: "a@own.example", Destination: "x@[192.0.2.1]"}},
		{"underscore in destination domain", provisioner.EmailForwarderInfo{Source: "a@own.example", Destination: "x@bad_host.example"}},
		{"local part over 64 octets", provisioner.EmailForwarderInfo{Source: strings.Repeat("a", 65) + "@own.example", Destination: "x@elsewhere.example"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			_, err := writeVirtualAliasMap(dir, []provisioner.EmailForwarderInfo{tc.fwd}, ownDomains("own.example"))
			require.Error(t, err)
			require.NoFileExists(t, filepath.Join(dir, "virtual_alias_maps"))
		})
	}
}

// One bad row fails the whole write and leaves the previous map in place,
// matching the other managed writers.
func TestWriteVirtualAliasMapKeepsLastGoodMapOnRejection(t *testing.T) {
	dir := t.TempDir()
	good := []provisioner.EmailForwarderInfo{{Source: "sales@own.example", Destination: "ops@elsewhere.example"}}
	require.NoError(t, wroteErr(writeVirtualAliasMap(dir, good, ownDomains("own.example"))))
	before, err := os.ReadFile(filepath.Join(dir, "virtual_alias_maps"))
	require.NoError(t, err)

	bad := append(append([]provisioner.EmailForwarderInfo{}, good...),
		provisioner.EmailForwarderInfo{Source: "@victim.example", Destination: "x@evil.example"})
	_, err = writeVirtualAliasMap(dir, bad, ownDomains("own.example"))
	require.Error(t, err)

	after, err := os.ReadFile(filepath.Join(dir, "virtual_alias_maps"))
	require.NoError(t, err)
	assert.Equal(t, string(before), string(after))
}
