package knot_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
)

func TestParseZoneRead(t *testing.T) {
	output := `[example.com.] example.com. 3600 SOA ns1.example.com. admin.example.com. 2024010101 3600 900 1209600 86400
[example.com.] example.com. 3600 NS ns1.example.com.
[example.com.] example.com. 3600 NS ns2.example.com.
[example.com.] example.com. 3600 A 192.168.1.1
[example.com.] www.example.com. 3600 A 192.168.1.1
[example.com.] example.com. 3600 MX 10 mail.example.com.
[example.com.] _acme-challenge.example.com. 300 TXT dGVzdA==`

	records, err := knot.ParseZoneRead(output, "example.com.")
	require.NoError(t, err)

	// SOA excluded, _acme-challenge excluded = 5 records
	assert.Len(t, records, 5)

	// Check normalization
	names := make(map[string]bool)
	for _, r := range records {
		names[r.Name+"/"+r.Type] = true
	}
	assert.True(t, names["@/NS"])
	assert.True(t, names["@/A"])
	assert.True(t, names["www/A"])
	assert.True(t, names["@/MX"])
}

func TestParseZoneReadEmpty(t *testing.T) {
	output := `[example.com.] example.com. 3600 SOA ns1.example.com. admin.example.com. 2024010101 3600 900 1209600 86400`

	records, err := knot.ParseZoneRead(output, "example.com.")
	require.NoError(t, err)
	assert.Empty(t, records)
}

func TestFilterProtected(t *testing.T) {
	desired := []provisioner.DNSRecord{
		{Name: "@", Type: "A", Data: "1.1.1.1", TTL: 3600},
		{Name: "@", Type: "NS", Data: "ns1.example.com."},     // apex NS — now synced, NOT filtered
		{Name: "_acme-challenge", Type: "TXT", Data: "token"}, // protected — ACME
		{Name: "www", Type: "CNAME", Data: "example.com."},
		{Name: "_acme-challenge.sub", Type: "TXT", Data: "tok"}, // protected — ACME subdomain
	}

	filtered := knot.FilterProtected(desired)
	// Only the two _acme-challenge records are stripped; the apex NS passes
	// through so the panel's authoritative nameservers replace the bootstrap.
	assert.Len(t, filtered, 3)
	kinds := make(map[string]bool, len(filtered))
	for _, r := range filtered {
		kinds[r.Name+"/"+r.Type] = true
	}
	assert.True(t, kinds["@/A"])
	assert.True(t, kinds["@/NS"], "apex NS must no longer be filtered")
	assert.True(t, kinds["www/CNAME"])
}

func TestDiffRecordsSyncsApexNSFromDesired(t *testing.T) {
	// seedDefaultSOA seeds a bootstrap apex NS pointing at the zone itself.
	// When the panel sends the real nameservers, the diff must replace it.
	current := []knot.ZoneRecord{
		{Name: "@", TTL: 3600, Type: "NS", Data: "example.com."}, // self-pointing placeholder
	}
	desired := []provisioner.DNSRecord{
		{Name: "@", Type: "NS", Data: "ns1.example.com.", TTL: 3600},
		{Name: "@", Type: "NS", Data: "ns2.example.com.", TTL: 3600},
	}

	toUnset, toSet := knot.DiffRecords(current, desired)

	unset := map[string]bool{}
	for _, u := range toUnset {
		unset[u.Name+"/"+u.Type] = true
	}
	assert.True(t, unset["@/NS"], "self-pointing apex NS must be unset for replacement")

	setData := map[string]int{}
	for _, s := range toSet {
		if s.Name == "@" && s.Type == "NS" {
			setData[s.Data]++
		}
	}
	assert.Equal(t, 1, setData["ns1.example.com."])
	assert.Equal(t, 1, setData["ns2.example.com."])
}

func TestDiffRecordsPreservesApexNSWhenDesiredOmitsIt(t *testing.T) {
	// knot requires >=1 apex NS, so when the panel sends none the existing
	// apex NS must be left untouched.
	current := []knot.ZoneRecord{
		{Name: "@", TTL: 3600, Type: "NS", Data: "ns1.example.com."},
		{Name: "@", TTL: 3600, Type: "A", Data: "1.1.1.1"},
	}
	desired := []provisioner.DNSRecord{
		{Name: "@", Type: "A", Data: "1.1.1.1", TTL: 3600}, // no apex NS
	}

	toUnset, _ := knot.DiffRecords(current, desired)
	for _, u := range toUnset {
		if u.Name == "@" && u.Type == "NS" {
			t.Fatal("apex NS must be preserved when desired omits it")
		}
	}
}

func TestDiffRecords(t *testing.T) {
	current := []knot.ZoneRecord{
		{Name: "@", TTL: 3600, Type: "A", Data: "1.1.1.1"},
		{Name: "@", TTL: 3600, Type: "A", Data: "2.2.2.2"},
		{Name: "@", TTL: 3600, Type: "MX", Data: "10 mail.example.com."},
		{Name: "old", TTL: 3600, Type: "CNAME", Data: "example.com."},
		{Name: "@", TTL: 3600, Type: "NS", Data: "ns1.example.com."}, // protected
	}

	desired := []provisioner.DNSRecord{
		{Name: "@", Type: "A", Data: "1.1.1.1", TTL: 3600},
		{Name: "@", Type: "A", Data: "3.3.3.3", TTL: 3600},    // changed: 2.2.2.2 -> 3.3.3.3
		{Name: "@", Type: "MX", Data: "10 mail.example.com."}, // unchanged
		{Name: "www", Type: "A", Data: "1.1.1.1", TTL: 3600},  // new
	}

	toUnset, toSet := knot.DiffRecords(current, desired)

	// old/CNAME should be removed (zone-unset old CNAME)
	// @/A group changed (zone-unset @ A, then zone-set the two desired A records)
	// @/NS protected — not removed even though not in desired
	// www/A is new (zone-set)
	// @/MX unchanged — no action

	unsetKeys := make(map[string]bool)
	for _, u := range toUnset {
		unsetKeys[u.Name+"/"+u.Type] = true
	}
	assert.True(t, unsetKeys["old/CNAME"], "old CNAME should be unset")
	assert.True(t, unsetKeys["@/A"], "@ A should be unset (group changed)")
	assert.False(t, unsetKeys["@/NS"], "apex NS must not be unset")
	assert.False(t, unsetKeys["@/MX"], "unchanged MX must not be unset")

	setKeys := make(map[string]int)
	for _, s := range toSet {
		setKeys[s.Name+"/"+s.Type]++
	}
	assert.Equal(t, 2, setKeys["@/A"], "two desired A records should be set")
	assert.Equal(t, 1, setKeys["www/A"], "new www A should be set")
	assert.Equal(t, 0, setKeys["@/MX"], "unchanged MX should not be re-set")
}

func TestDiffRecordsEmptyDesired(t *testing.T) {
	current := []knot.ZoneRecord{
		{Name: "@", TTL: 3600, Type: "A", Data: "1.1.1.1"},
		{Name: "@", TTL: 3600, Type: "NS", Data: "ns1.example.com."}, // protected
	}

	toUnset, toSet := knot.DiffRecords(current, nil)

	// A should be removed, NS protected
	assert.Len(t, toUnset, 1)
	assert.Equal(t, "A", toUnset[0].Type)
	assert.Empty(t, toSet)
}

func TestDiffRecordsDedupesDuplicateDesired(t *testing.T) {
	// The panel can persist duplicate identical records; the agent must not
	// emit duplicate zone-set (knot rejects "such record already exists in
	// zone", which aborts the whole zone transaction).
	current := []knot.ZoneRecord{
		{Name: "@", TTL: 3600, Type: "A", Data: "192.0.2.164"},
		{Name: "www", TTL: 3600, Type: "A", Data: "192.0.2.164"},
	}
	desired := []provisioner.DNSRecord{
		{Name: "@", Type: "A", Data: "192.0.2.164", TTL: 3600},
		{Name: "@", Type: "A", Data: "192.0.2.164", TTL: 3600},   // duplicate
		{Name: "@", Type: "A", Data: "192.0.2.164", TTL: 3600},   // duplicate
		{Name: "www", Type: "A", Data: "192.0.2.164", TTL: 3600}, // duplicate
		{Name: "www", Type: "A", Data: "192.0.2.164", TTL: 3600}, // duplicate
	}

	toUnset, toSet := knot.DiffRecords(current, desired)

	assert.Empty(t, toUnset, "identical-after-dedup groups must not be unset")
	assert.Empty(t, toSet, "must not zone-set records already present (deduped)")
}

func TestDiffRecordsPreservesRoundRobin(t *testing.T) {
	// Round-robin = same (name, type) but different data. Dedup must keep every
	// distinct value and collapse only EXACT duplicates.
	desired := []provisioner.DNSRecord{
		{Name: "www", Type: "A", Data: "1.1.1.1", TTL: 3600},
		{Name: "www", Type: "A", Data: "2.2.2.2", TTL: 3600}, // round-robin sibling
		{Name: "www", Type: "A", Data: "2.2.2.2", TTL: 3600}, // exact duplicate -> collapses
	}

	_, toSet := knot.DiffRecords(nil, desired)

	byData := map[string]int{}
	for _, s := range toSet {
		if s.Name == "www" && s.Type == "A" {
			byData[s.Data]++
		}
	}
	assert.Len(t, toSet, 2, "both round-robin values kept, only the exact duplicate dropped")
	assert.Equal(t, 1, byData["1.1.1.1"])
	assert.Equal(t, 1, byData["2.2.2.2"])
}

func TestSyncRecordsAppliesDiff(t *testing.T) {
	// Use a plain MockExecutor (not newMockExecutor) because this
	// test drives zone-status/zone-read directly with custom stdout;
	// it does not exercise CreateZone, so the conf-read short-circuit
	// is irrelevant here.
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{
		ExitCode: 0,
		Stdout: `[example.com.] example.com. 3600 SOA ns1.example.com. admin.example.com. 2024010101 3600 900 1209600 86400
[example.com.] example.com. 3600 A 1.1.1.1
`,
	}, nil)

	p := knot.NewProvisioner(exec)
	desired := []provisioner.DNSRecord{
		{Name: "@", Type: "A", Data: "2.2.2.2", TTL: 3600},
		{Name: "www", Type: "A", Data: "2.2.2.2", TTL: 3600},
	}

	err := p.SyncRecords(context.Background(), "example.com", desired)
	require.NoError(t, err)

	history := exec.History()
	// First call: zone-status, second: zone-read
	assert.Equal(t, []string{"zone-status", "example.com."}, history[0].Args)
	assert.Equal(t, []string{"zone-read", "example.com."}, history[1].Args)
	// Should have zone-begin, zone-unset, zone-set(s), zone-commit
	var ops []string
	for _, h := range history[2:] {
		ops = append(ops, h.Args[0])
	}
	assert.Equal(t, "zone-begin", ops[0])
	assert.Equal(t, "zone-commit", ops[len(ops)-1])
}

func TestSyncRecordsNoChanges(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{
		ExitCode: 0,
		Stdout: `[example.com.] example.com. 3600 SOA ns1.example.com. admin.example.com. 2024010101 3600 900 1209600 86400
[example.com.] example.com. 3600 A 1.1.1.1
`,
	}, nil)

	p := knot.NewProvisioner(exec)
	desired := []provisioner.DNSRecord{
		{Name: "@", Type: "A", Data: "1.1.1.1", TTL: 3600},
	}

	err := p.SyncRecords(context.Background(), "example.com", desired)
	require.NoError(t, err)

	// zone-status + zone-read only (no diff → no transaction)
	history := exec.History()
	assert.Len(t, history, 2)
	assert.Equal(t, []string{"zone-status", "example.com."}, history[0].Args)
	assert.Equal(t, []string{"zone-read", "example.com."}, history[1].Args)
}

func TestSyncRecordsValidation(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{ExitCode: 0, Stdout: ""}, nil)

	p := knot.NewProvisioner(exec)
	desired := []provisioner.DNSRecord{
		{Name: "@", Type: "INVALID", Data: "1.1.1.1", TTL: 3600},
	}

	err := p.SyncRecords(context.Background(), "example.com", desired)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid record type")
}

func TestSyncRecordsEmptyDesiredClearsRecords(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{
		ExitCode: 0,
		Stdout: `[example.com.] example.com. 3600 SOA ns1.example.com. admin.example.com. 2024010101 3600 900 1209600 86400
[example.com.] example.com. 3600 A 1.1.1.1
[example.com.] example.com. 3600 NS ns1.example.com.
`,
	}, nil)

	p := knot.NewProvisioner(exec)
	err := p.SyncRecords(context.Background(), "example.com", nil)
	require.NoError(t, err)

	history := exec.History()
	// zone-status + zone-read + zone-begin + zone-unset @ A + zone-commit = 5
	// NS at apex is protected
	assert.Len(t, history, 5)
	// Find zone-unset — should only unset A, not NS
	var unsetArgs [][]string
	for _, h := range history {
		if len(h.Args) > 0 && h.Args[0] == "zone-unset" {
			unsetArgs = append(unsetArgs, h.Args)
		}
	}
	require.Len(t, unsetArgs, 1)
	assert.Equal(t, "A", unsetArgs[0][3]) // zone-unset example.com. example.com. A
}

// A DNS-01 wait no longer holds the tenant, so the tenant's record syncs run
// while a challenge value is published. The sync must leave that value in
// place, whatever the desired records are.
func TestSyncRecordsDuringDNS01WaitKeepsChallengeValues(t *testing.T) {
	for _, tc := range []struct {
		name    string
		desired []provisioner.DNSRecord
	}{
		{"record edit", []provisioner.DNSRecord{{Name: "@", Type: "A", Data: "198.51.100.2", TTL: 3600}, {Name: "_acme-challenge", Type: "A", Data: "198.51.100.3", TTL: 300}}},
		{"all records removed", nil},
		{"panel sends a challenge TXT", []provisioner.DNSRecord{{Name: "_acme-challenge.www", Type: "TXT", Data: "panel", TTL: 300}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.Register("knotc", platform.CmdResult{
				Stdout: `[example.com.] example.com. 3600 SOA ns1.example.com. admin.example.com. 2024010101 3600 900 1209600 86400
[example.com.] example.com. 3600 A 198.51.100.1
[example.com.] _acme-challenge.example.com. 5 TXT "in-flight"
[example.com.] _acme-challenge.www.example.com. 5 TXT "in-flight-www"
`,
			}, nil)
			require.NoError(t, knot.NewProvisioner(exec).SyncRecords(context.Background(), "example.com", tc.desired))
			for _, h := range exec.History() {
				if h.Args[0] != "zone-unset" && h.Args[0] != "zone-set" {
					continue
				}
				assert.False(t, strings.HasPrefix(h.Args[2], "_acme-challenge") && slices.Contains(h.Args, "TXT"),
					"the sync touched a challenge TXT: %v", h.Args)
			}
		})
	}
}
