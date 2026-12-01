package knot_test

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
)

const caaZoneSOA = "[example.com.] example.com. 3600 SOA ns1.example.com. admin.example.com. 2024010101 3600 900 1209600 86400"

// zoneRead builds knotc zone-read output. Knot ends each CAA line with a
// space, so the lines are given exactly as Knot prints them.
func zoneRead(lines ...string) string {
	return strings.Join(append([]string{caaZoneSOA}, lines...), "\n") + "\n"
}

// CAA records read back from Knot keep the value's exact bytes, spaces
// included, in the form Knot prints them.
func TestParseZoneReadCAA(t *testing.T) {
	records, err := knot.ParseZoneRead(zoneRead(
		`[example.com.] example.com. 3600 CAA 0 issue "letsencrypt.org" `,
		`[example.com.] example.com. 3600 CAA 128 iodef "mailto:security@example.com" `,
		`[example.com.] pay.example.com. 300 CAA 0 issue "ca.example.net; account=123  x" `,
		`[example.com.] odd.example.com. 300 CAA 0 issue "tab\009and \\ \"caf\195\169\"" `,
	), "example.com.")
	require.NoError(t, err)
	assert.Equal(t, []knot.ZoneRecord{
		{Name: "@", TTL: 3600, Type: "CAA", Data: `0 issue "letsencrypt.org"`},
		{Name: "@", TTL: 3600, Type: "CAA", Data: `128 iodef "mailto:security@example.com"`},
		{Name: "pay", TTL: 300, Type: "CAA", Data: `0 issue "ca.example.net; account=123  x"`},
		{Name: "odd", TTL: 300, Type: "CAA", Data: `0 issue "tab\009and \\ \"caf\195\169\""`},
	}, records)
}

func TestValidateRecordsCAA(t *testing.T) {
	valid := []string{
		`0 issue "letsencrypt.org"`,
		`0 issue letsencrypt.org`,
		`00 issue "letsencrypt.org"`,
		"0 \t issue   \"letsencrypt.org\"  ",
		`128 iodef "mailto:security@example.com"`,
		`0 issuewild ";"`,
		`0 issue ""`,
		`0 ISSUE "LetsEncrypt.org"`,
		`0 issue "ca.example.net; account=123"`,
		`0 issue "quote\"inside"`,
		`0 issue x\"y`,
		`0 issue "caf\195\169.example"`,
		`0 issue "café.example"`,
		"0 issue \"tab\tinside\"",
		`0 issue "` + strings.Repeat("v", 300) + `"`,
		`0 abcdefghijklmno "x"`,
	}
	for _, data := range valid {
		t.Run("valid "+data, func(t *testing.T) {
			assert.NoError(t, knot.ValidateRecords([]provisioner.DNSRecord{{Name: "@", Type: "CAA", Data: data}}))
		})
	}

	// Knot rejects some of these and silently reads others differently
	// (an unquoted ";" starts a comment, a parenthesis groups lines), so
	// none of them may reach zone-set.
	invalid := map[string]string{
		"flags out of range":        `256 issue "x"`,
		"negative flags":            `-1 issue "x"`,
		"hex flags":                 `0x1 issue "x"`,
		"no flags":                  `issue "x"`,
		"no value":                  `0 issue`,
		"no tag":                    `0`,
		"tag with a hyphen":         `0 is-sue "x"`,
		"tag over 15 characters":    `0 abcdefghijklmnop "x"`,
		"quoted tag":                `0 "issue" "x"`,
		"unquoted value with space": `0 issue a b`,
		"text after the value":      `0 issue "a" b`,
		"unterminated value":        `0 issue "unterminated`,
		"escaped closing quote":     `0 issue "x\"`,
		"line break":                "0 issue \"line\nbreak\"",
		"carriage return":           "0 issue \"x\"\r",
		"control character":         "0 issue \"bell\x07\"",
		"escape out of range":       `0 issue "x\256"`,
		"short escape":              `0 issue "x\25"`,
		"backslash at the end":      `0 issue x\`,
		"unquoted semicolon":        `0 issue x;y`,
		"comment":                   `0 issue x.example ; note`,
		"unquoted parenthesis":      `0 issue (x.example)`,
		"unquoted quote":            `0 issue x"y`,
	}
	for name, data := range invalid {
		t.Run("invalid "+name, func(t *testing.T) {
			err := knot.ValidateRecords([]provisioner.DNSRecord{{Name: "@", Type: "CAA", Data: data}})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "invalid CAA record for @")
		})
	}
}

func TestValidateRecordsNamesCAAInTheTypeList(t *testing.T) {
	err := knot.ValidateRecords([]provisioner.DNSRecord{{Name: "@", Type: "PTR", Data: "x."}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "A, AAAA, CNAME, MX, TXT, NS, SRV, CAA")
}

// The panel may spell a CAA record differently from Knot's read-back. Equal
// records must not be rewritten on every sync, and a changed group is
// written in Knot's own form.
func TestDiffRecordsComparesCAAByValue(t *testing.T) {
	current := []knot.ZoneRecord{
		{Name: "@", TTL: 3600, Type: "CAA", Data: `0 issue "letsencrypt.org"`},
		{Name: "@", TTL: 3600, Type: "CAA", Data: `0 issue "sectigo.com"`},
	}
	desired := []provisioner.DNSRecord{
		{Name: "@", Type: "CAA", Data: `0 issue letsencrypt.org`},
		{Name: "@", Type: "CAA", Data: `00  issue  "sectigo.com" `},
		{Name: "@", Type: "CAA", Data: `0 issue "sectigo.com"`},
	}
	toUnset, toSet := knot.DiffRecords(current, desired)
	assert.Empty(t, toUnset)
	assert.Empty(t, toSet)

	desired[1].Data = `0 issuewild sectigo.com`
	desired[2].Data = `0 issue letsencrypt.org`
	toUnset, toSet = knot.DiffRecords(current, desired)
	assert.Equal(t, []knot.UnsetEntry{{Name: "@", Type: "CAA"}}, toUnset)
	assert.Equal(t, []knot.SetEntry{
		{Name: "@", TTL: 3600, Type: "CAA", Data: `0 issue "letsencrypt.org"`},
		{Name: "@", TTL: 3600, Type: "CAA", Data: `0 issuewild "sectigo.com"`},
	}, toSet, "one spelling per value, written as Knot prints it")
}

func TestSyncRecordsKeepsUnchangedCAA(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{Stdout: zoneRead(
		`[example.com.] example.com. 3600 CAA 0 issue "letsencrypt.org" `,
		`[example.com.] example.com. 3600 CAA 0 issue "ca.example.net; account=1  x" `,
	)}, nil)

	err := knot.NewProvisioner(exec).SyncRecords(context.Background(), "example.com", []provisioner.DNSRecord{
		{Name: "@", Type: "CAA", Data: `0 issue letsencrypt.org`, TTL: 3600},
		{Name: "@", Type: "CAA", Data: `0 issue "ca.example.net; account=1  x"`, TTL: 3600},
	})
	require.NoError(t, err)
	history := exec.History()
	require.Len(t, history, 2, "zone-status and zone-read only: nothing to write")
	assert.Equal(t, []string{"zone-read", "example.com."}, history[1].Args)
}

func TestSyncRecordsWritesCAA(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{Stdout: zoneRead(
		`[example.com.] example.com. 3600 CAA 0 issue "old.example" `,
	)}, nil)

	err := knot.NewProvisioner(exec).SyncRecords(context.Background(), "example.com", []provisioner.DNSRecord{
		{Name: "@", Type: "CAA", Data: `0 issue letsencrypt.org`, TTL: 3600},
	})
	require.NoError(t, err)
	var writes [][]string
	for _, h := range exec.History() {
		if h.Args[0] == "zone-unset" || h.Args[0] == "zone-set" {
			writes = append(writes, h.Args)
		}
	}
	assert.Equal(t, [][]string{
		{"zone-unset", "example.com.", "example.com.", "CAA"},
		{"zone-set", "example.com.", "example.com.", "3600", "CAA", `0 issue "letsencrypt.org"`},
	}, writes)
}

// An invalid CAA record fails the sync before any zone transaction opens,
// like any other invalid record.
func TestSyncRecordsRefusesInvalidCAA(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{Stdout: zoneRead()}, nil)

	err := knot.NewProvisioner(exec).SyncRecords(context.Background(), "example.com", []provisioner.DNSRecord{
		{Name: "@", Type: "A", Data: "192.0.2.1", TTL: 3600},
		{Name: "@", Type: "CAA", Data: `0 issue letsencrypt.org; accounturi=x`, TTL: 3600},
	})
	require.ErrorContains(t, err, "invalid CAA record for @")
	for _, h := range exec.History() {
		assert.NotEqual(t, "zone-begin", h.Args[0])
	}
}
