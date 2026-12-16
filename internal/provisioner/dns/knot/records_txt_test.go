package knot_test

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/dns/knot"
)

// TXT records read back from Knot keep each string's exact bytes, blanks
// included, in the form Knot prints them.
func TestParseZoneReadTXT(t *testing.T) {
	records, err := knot.ParseZoneRead(zoneRead(
		`[example.com.] example.com. 3600 TXT "v=spf1" "a" "mx" "-all" `,
		`[example.com.] _dmarc.example.com. 3600 TXT "v=DMARC1; p=none;  rua=mailto:x@example.com" `,
		`[example.com.] odd.example.com. 300 TXT "tab\009and \\ \"caf\195\169\"" "" `,
		`[example.com.] _acme-challenge.example.com. 300 TXT "token" `,
	), "example.com.")
	require.NoError(t, err)
	assert.Equal(t, []knot.ZoneRecord{
		{Name: "@", TTL: 3600, Type: "TXT", Data: `"v=spf1" "a" "mx" "-all"`},
		{Name: "_dmarc", TTL: 3600, Type: "TXT", Data: `"v=DMARC1; p=none;  rua=mailto:x@example.com"`},
		{Name: "odd", TTL: 300, Type: "TXT", Data: `"tab\009and \\ \"caf\195\169\"" ""`},
	}, records)
}

func TestValidateRecordsTXT(t *testing.T) {
	valid := []string{
		`v=spf1 a mx -all`,
		`v=DMARC1; p=none; rua=mailto:x@example.com`,
		`plain ( text ) with "quotes" and \ backslash`,
		strings.Repeat("k", 1000),
		`"v=spf1 a mx ~all"`,
		`  "leading blanks"`,
		`"a" "b"`,
		`"a"	"b"  `,
		`"a" bare`,
		`""`,
		`"semi; colon (paren)"`,
		`"quote\"inside \\ \059 caf\195\169"`,
		"\"tab\tinside\"",
		`"` + strings.Repeat("x", 300) + `"`,
	}
	for _, data := range valid {
		t.Run("valid "+data[:min(len(data), 40)], func(t *testing.T) {
			assert.NoError(t, knot.ValidateRecords([]provisioner.DNSRecord{{Name: "@", Type: "TXT", Data: data}}))
		})
	}

	// Data that starts with a quote is zone file text. Knot rejects some of
	// these and silently reads others differently (an unquoted ";" starts a
	// comment, a parenthesis groups lines), so none may reach zone-set.
	invalid := map[string]string{
		"unterminated string":      `"v=spf1 -all`,
		"escaped closing quote":    `"x\"`,
		"unquoted semicolon":       `"a" b;c`,
		"comment":                  `"v=spf1 -all" ; note`,
		"unquoted parenthesis":     `"a" (b)`,
		"opening parenthesis":      `"a" (`,
		"quote inside a bare word": `"a" b"c"`,
		"text after a string":      `"a"b`,
		"line break":               "\"line\nbreak\"",
		"carriage return":          "\"x\"\r",
		"control character":        "\"bell\x07\"",
		"escape out of range":      `"x\256"`,
		"short escape":             `"x\25"`,
		"backslash at the end":     `"a" b\`,
	}
	for name, data := range invalid {
		t.Run("invalid "+name, func(t *testing.T) {
			err := knot.ValidateRecords([]provisioner.DNSRecord{{Name: "@", Type: "TXT", Data: data}})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "invalid TXT record for @")
		})
	}
}

// Desired TXT data is compared and written in the form zone-read prints:
// plain text becomes one string split at 255 bytes, zone file text keeps
// its strings, and each string is quoted with Knot's escapes.
func TestDiffRecordsWritesTXTInKnotForm(t *testing.T) {
	long := strings.Repeat("a", 255) + strings.Repeat("b", 45)
	cases := []struct{ name, data, want string }{
		{"spf with spaces", `v=spf1 a mx -all`, `"v=spf1 a mx -all"`},
		{"dmarc with semicolons", `v=DMARC1; p=none; rua=mailto:x@example.com`, `"v=DMARC1; p=none; rua=mailto:x@example.com"`},
		{"blanks kept", ` two  spaces `, `" two  spaces "`},
		{"plain text over 255 bytes", long, `"` + long[:255] + `" "` + long[255:] + `"`},
		{"escapes", "say \"hi\" \\ café\t\n", `"say \"hi\" \\ caf\195\169\009\010"`},
		{"panel quoted", `"v=spf1 a mx ~all"`, `"v=spf1 a mx ~all"`},
		{"panel chunked", `"` + long[:255] + `" "` + long[255:] + `"`, `"` + long[:255] + `" "` + long[255:] + `"`},
		{"bare words", `"a"   b`, `"a" "b"`},
		{"escapes in zone file text", `"caf\195\169" x\"y \059`, `"caf\195\169" "x\"y" ";"`},
		{"quoted string over 255 bytes", `"` + long + `"`, `"` + long[:255] + `" "` + long[255:] + `"`},
		{"empty string", `""`, `""`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			desired := []provisioner.DNSRecord{{Name: "@", Type: "TXT", Data: tc.data, TTL: 300}}
			toUnset, toSet := knot.DiffRecords(nil, desired)
			assert.Empty(t, toUnset)
			assert.Equal(t, []knot.SetEntry{{Name: "@", TTL: 300, Type: "TXT", Data: tc.want}}, toSet)

			current := []knot.ZoneRecord{{Name: "@", TTL: 300, Type: "TXT", Data: tc.want}}
			toUnset, toSet = knot.DiffRecords(current, desired)
			assert.Empty(t, toUnset, "an unchanged record must not be rewritten")
			assert.Empty(t, toSet)
		})
	}
}

// A zone written before this fix holds the SPF record split into one
// string per word. The next sync replaces it with the intended record.
func TestSyncRecordsRepairsSplitSPF(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{Stdout: zoneRead(
		`[example.com.] example.com. 3600 TXT "v=spf1" "a" "mx" "-all" `,
		`[example.com.] _dmarc.example.com. 3600 TXT "v=DMARC1; p=none" `,
	)}, nil)

	err := knot.NewProvisioner(exec).SyncRecords(context.Background(), "example.com", []provisioner.DNSRecord{
		{Name: "@", Type: "TXT", Data: `v=spf1 a mx -all`, TTL: 3600},
		{Name: "_dmarc", Type: "TXT", Data: `v=DMARC1; p=none`, TTL: 3600},
	})
	require.NoError(t, err)
	var writes [][]string
	for _, h := range exec.History() {
		if h.Args[0] == "zone-unset" || h.Args[0] == "zone-set" {
			writes = append(writes, h.Args)
		}
	}
	assert.Equal(t, [][]string{
		{"zone-unset", "example.com.", "example.com.", "TXT"},
		{"zone-set", "example.com.", "example.com.", "3600", "TXT", `"v=spf1 a mx -all"`},
	}, writes, "only the split SPF is rewritten")
}

func TestSyncRecordsKeepsUnchangedTXT(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{Stdout: zoneRead(
		`[example.com.] example.com. 3600 TXT "v=spf1 a mx -all" `,
		`[example.com.] _dmarc.example.com. 3600 TXT "v=DMARC1; p=none;  x" `,
	)}, nil)

	err := knot.NewProvisioner(exec).SyncRecords(context.Background(), "example.com", []provisioner.DNSRecord{
		{Name: "@", Type: "TXT", Data: `v=spf1 a mx -all`, TTL: 3600},
		{Name: "_dmarc", Type: "TXT", Data: `"v=DMARC1; p=none;  x"`, TTL: 3600},
	})
	require.NoError(t, err)
	history := exec.History()
	require.Len(t, history, 2, "zone-status and zone-read only: nothing to write")
	assert.Equal(t, []string{"zone-read", "example.com."}, history[1].Args)
}

// Invalid zone file text fails the sync before any zone transaction opens,
// like any other invalid record.
func TestSyncRecordsRefusesInvalidTXT(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{Stdout: zoneRead()}, nil)

	err := knot.NewProvisioner(exec).SyncRecords(context.Background(), "example.com", []provisioner.DNSRecord{
		{Name: "@", Type: "A", Data: "192.0.2.1", TTL: 3600},
		{Name: "@", Type: "TXT", Data: `"v=spf1 -all`, TTL: 3600},
	})
	require.ErrorContains(t, err, "invalid TXT record for @")
	for _, h := range exec.History() {
		assert.NotEqual(t, "zone-begin", h.Args[0])
	}
}

func TestTXTRecordSize(t *testing.T) {
	// Each complete chunk takes 255 bytes plus quotes and a separator.
	// The last one-byte chunk brings the total to 65535.
	limit := strings.Repeat("x", 254*255+1)
	for _, tc := range []struct {
		name  string
		data  string
		valid bool
	}{
		{"exact limit", limit, true},
		{"quoted with extra whitespace", "  \"" + limit + "\"  ", true},
		{"one byte over", limit + "x", false},
		{"escaped bytes", strings.Repeat("\t", 16384), false},
		{"too many empty strings", strings.Repeat("\"\" ", 21846), false},
		{"oversized wire data", "\"" + strings.Repeat("x", 65535) + "\"", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			desired := []provisioner.DNSRecord{{Name: "@", Type: "TXT", Data: tc.data}}
			err := knot.ValidateRecords(desired)
			if tc.valid {
				require.NoError(t, err)
				_, sets := knot.DiffRecords(nil, desired)
				require.Len(t, sets, 1)
				assert.Len(t, sets[0].Data, 65535)
				return
			}
			assert.ErrorContains(t, err, "invalid TXT record for @")
			exec := platform.NewMockExecutor()
			exec.Register("knotc", platform.CmdResult{}, nil)
			err = knot.NewProvisioner(exec).SyncRecords(t.Context(), "example.com", desired)
			require.ErrorContains(t, err, "invalid TXT record for @")
			for _, h := range exec.History() {
				assert.NotEqual(t, "zone-begin", h.Args[0])
			}
		})
	}
}

func TestSyncRecordsIgnoresMalformedProtectedTXT(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{}, nil)
	err := knot.NewProvisioner(exec).SyncRecords(t.Context(), "example.com", []provisioner.DNSRecord{
		{Name: "_acme-challenge.www", Type: "TXT", Data: "\"unfinished"},
		{Name: "@", Type: "TXT", Data: `"plain text"`},
	})
	require.NoError(t, err)
	var sets [][]string
	for _, h := range exec.History() {
		if h.Args[0] == "zone-set" {
			sets = append(sets, h.Args)
		}
	}
	assert.Equal(t, [][]string{{"zone-set", "example.com.", "example.com.", "3600", "TXT", "\"plain text\""}}, sets)
}
