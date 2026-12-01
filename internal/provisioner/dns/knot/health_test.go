package knot_test

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
)

func TestParseZoneHealth(t *testing.T) {
	output := "[example.com.] type: master | serial: 2024010101 | next-event: notify | auto-dnssec: off\n[blog.example.com.] type: slave | serial: 2024020202 | next-event: refresh | auto-dnssec: off | expires-in: 86400"

	health, err := knot.ParseZoneHealth(output)
	require.NoError(t, err)
	require.Len(t, health, 2)

	assert.Equal(t, "example.com", health[0].Zone)
	assert.Equal(t, "master", health[0].Type)
	assert.Equal(t, uint32(2024010101), health[0].Serial)
	assert.Equal(t, "notify", health[0].NextEvent)
	assert.Equal(t, "off", health[0].Details["auto-dnssec"])

	assert.Equal(t, "blog.example.com", health[1].Zone)
	assert.Equal(t, "slave", health[1].Type)
	assert.Equal(t, uint32(2024020202), health[1].Serial)
	assert.Equal(t, "refresh", health[1].NextEvent)
	assert.Equal(t, uint32(86400), health[1].ExpiresIn)
	assert.Equal(t, "off", health[1].Details["auto-dnssec"])
}

func TestParseZoneHealthRoleFields(t *testing.T) {
	tests := []struct {
		name   string
		status string
		role   string
	}{
		{
			name:   "Knot 3.5 role field",
			status: "[example.com.] role: slave | serial: 2024020202 | refresh: +1h",
			role:   "slave",
		},
		{
			name:   "legacy type field",
			status: "[example.com.] type: master | serial: 2024020202 | notify: +1h",
			role:   "master",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			health, err := knot.ParseZoneHealth(tt.status)
			require.NoError(t, err)
			require.Len(t, health, 1)
			assert.Equal(t, tt.role, health[0].Type)
			assert.NotContains(t, health[0].Details, "role")
		})
	}
}

func TestZoneHealth(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{
		ExitCode: 0,
		Stdout:   "[example.com.] type: master | serial: 2024010101 | next-event: none | auto-dnssec: off\n",
	}, nil)
	p := knot.NewProvisioner(exec)

	health, err := p.ZoneHealth(context.Background())
	require.NoError(t, err)
	require.Len(t, health, 1)
	assert.Equal(t, "example.com", health[0].Zone)
	assert.Equal(t, uint32(2024010101), health[0].Serial)
}

func TestZoneHealthInfoExpiring(t *testing.T) {
	tests := []struct {
		name string
		zone knot.ZoneHealthInfo
		want bool
	}{
		{name: "secondary inside the warning window", zone: knot.ZoneHealthInfo{Type: "slave", ExpiresIn: 3599}, want: true},
		{name: "secondary with its expire event due", zone: knot.ZoneHealthInfo{Type: "slave", ExpiryDue: true}, want: true},
		{name: "secondary at the warning window", zone: knot.ZoneHealthInfo{Type: "slave", ExpiresIn: 3600}},
		{name: "secondary with no expiry reported", zone: knot.ZoneHealthInfo{Type: "slave"}},
		{name: "primary never expires", zone: knot.ZoneHealthInfo{Type: "master", ExpiresIn: 60}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.zone.Expiring())
		})
	}
}

// Knot 3.4 and 3.5 print one line per zone: "[zone.]" then " key: value"
// items joined by " |". Items whose value is "-" are left out unless knotc
// runs with -e, except serial, which reads "-" for a zone with no
// contents. Event times are relative, in Y (365 days), M (30 days), D, h,
// m and s; an event already due prints as pending(...), running(...) or
// frozen(...). Fixtures follow zone_status() in src/knot/ctl/commands.c,
// format_data() in src/utils/knotc/commands.c and knot_time_print() in
// src/contrib/time.c of Knot 3.4.8 and 3.5.0.
func TestParseZoneHealthKnot3Status(t *testing.T) {
	output := strings.Join([]string{
		"[example.com.] role: master | serial: 2024010101 | re-sign: +2D3h | notify: pending(-3s)",
		"[fresh.example.com.] role: slave | serial: 2024020202 | refresh: +3h59m42s | expiration: +6D23h59m42s",
		"[soon.example.com.] role: slave | serial: 2024030303 | refresh: running(-1s) | expiration: +59m30s",
		"[pending.example.com.] role: slave | serial: 7 | refresh: pending(-10s) | expiration: pending(-2s)",
		"[running.example.com.] role: slave | serial: 8 | expiration: running(-1s)",
		"[long.example.com.] role: slave | serial: 9 | expiration: +1Y2M3D",
		"[expired.example.com.] role: slave | serial: - | refresh: running(-5s)",
	}, "\n")

	health, err := knot.ParseZoneHealth(output)
	require.NoError(t, err)
	require.Len(t, health, 7)
	byZone := make(map[string]knot.ZoneHealthInfo, len(health))
	for _, z := range health {
		byZone[z.Zone] = z
	}

	primary := byZone["example.com"]
	assert.Equal(t, "master", primary.Type)
	assert.False(t, primary.Expiring())

	fresh := byZone["fresh.example.com"]
	assert.Equal(t, uint32(6*86400+23*3600+59*60+42), fresh.ExpiresIn)
	assert.False(t, fresh.Expiring())

	soon := byZone["soon.example.com"]
	assert.Equal(t, uint32(59*60+30), soon.ExpiresIn)
	assert.True(t, soon.Expiring())

	for _, name := range []string{"pending.example.com", "running.example.com"} {
		due := byZone[name]
		assert.True(t, due.ExpiryDue, name)
		assert.True(t, due.Expiring(), name)
	}

	assert.Equal(t, uint32((365+60+3)*86400), byZone["long.example.com"].ExpiresIn)

	// Expiry removes the contents: serial reads "-" and no expire event is
	// left until the next transfer succeeds.
	expired := byZone["expired.example.com"]
	assert.True(t, expired.Empty)
	assert.Zero(t, expired.Serial)
	assert.True(t, expired.Expiring())
	assert.False(t, byZone["fresh.example.com"].Empty)
}

// The one secondary line quoted on the knot-dns-users list, from a Knot
// release that still printed every item, parses the same way.
func TestParseZoneHealthMailingListStatus(t *testing.T) {
	health, err := knot.ParseZoneHealth("[example.com.] role: slave | serial: 2017121812 | transaction: none | freeze: no | refresh: +3h59m42s | update: not scheduled | expiration: +6D23h59m42s")
	require.NoError(t, err)
	require.Len(t, health, 1)
	assert.Equal(t, "slave", health[0].Type)
	assert.Equal(t, uint32(2017121812), health[0].Serial)
	assert.Equal(t, uint32(6*86400+23*3600+59*60+42), health[0].ExpiresIn)
	assert.False(t, health[0].ExpiryDue)
}

func TestParseZoneHealthUnscheduledAndInvalidExpiration(t *testing.T) {
	for _, value := range []string{"not scheduled", "-", "+", "+5x", "+D", "soon"} {
		health, err := knot.ParseZoneHealth("[example.com.] role: slave | serial: 1 | expiration: " + value)
		if value != "not scheduled" && value != "-" {
			require.Error(t, err)
			assert.Empty(t, health)
			continue
		}
		require.NoError(t, err)
		require.Len(t, health, 1, value)
		assert.Zero(t, health[0].ExpiresIn, value)
		assert.False(t, health[0].ExpiryDue, value)
	}
}

func TestZoneHealthRejectsIncompleteSnapshot(t *testing.T) {
	good := "[healthy.example.com.] role: slave | serial: 1 | expiration: +10m\n"
	for _, bad := range []string{
		"unrecognized output",
		"[example.com. role: slave | serial: 1",
		"[example.com.] role: slave",
		"[example.com.] serial: 1",
		"[example.com.] role: unknown | serial: 1",
		"[example.com.] role: slave | serial: invalid",
		"[example.com.] role: slave | serial: 4294967296",
		"[example.com.] role: slave | serial: 1 | expiration: +10x",
		"[example.com.] role: slave | serial: 1 | expiration: pending(bad)",
		"[example.com.] role: slave | serial: 1 | expiration: +10m | broken",
		good + good,
	} {
		t.Run(bad, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.Register("knotc", platform.CmdResult{Stdout: good + bad}, nil)
			zones, err := knot.NewProvisioner(exec).ZoneHealth(context.Background())
			require.Error(t, err)
			assert.Empty(t, zones, "an incomplete snapshot must not remove existing alerts")
		})
	}
}
