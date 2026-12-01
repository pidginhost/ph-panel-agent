package usage

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	panelv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/panel/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/control"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// zoneHealthSteps returns one zone-status result per call, repeating the
// last one.
func zoneHealthSteps(steps ...[]knot.ZoneHealthInfo) func(context.Context) ([]knot.ZoneHealthInfo, error) {
	call := 0
	return func(context.Context) ([]knot.ZoneHealthInfo, error) {
		step := steps[min(call, len(steps)-1)]
		call++
		return step, nil
	}
}

func expiringZone(name string) knot.ZoneHealthInfo {
	return knot.ZoneHealthInfo{Zone: name, Type: "slave", Serial: 7, ExpiresIn: 600}
}

func freshZone(name string) knot.ZoneHealthInfo {
	return knot.ZoneHealthInfo{Zone: name, Type: "slave", Serial: 8, ExpiresIn: 86400}
}

func TestZoneExpiryReporterEmitsTransitionsOnly(t *testing.T) {
	store := openTestStore(t)
	emitter := &captureEmitter{}
	reporter, err := NewZoneExpiryReporter(zoneHealthSteps(
		[]knot.ZoneHealthInfo{expiringZone("example.com"), freshZone("fresh.example.com")},
		[]knot.ZoneHealthInfo{expiringZone("example.com"), freshZone("fresh.example.com")},
		[]knot.ZoneHealthInfo{freshZone("example.com"), freshZone("fresh.example.com")},
		[]knot.ZoneHealthInfo{freshZone("example.com"), freshZone("fresh.example.com")},
	), store, emitter)
	require.NoError(t, err)

	for range 4 {
		require.NoError(t, reporter.CollectAndEmit(context.Background()))
	}

	events := emitter.snapshot()
	require.Len(t, events, 2)
	assert.Equal(t, "dns_zone_expiring", events[0].Type)
	assert.Equal(t, "error", events[0].Severity)
	assert.Equal(t, "dns_zone", events[0].ResourceType)
	assert.Equal(t, "example.com", events[0].ResourceID)
	assert.Equal(t, "600", events[0].Metadata["expires_in_seconds"])
	assert.Equal(t, "7", events[0].Metadata["serial"])

	assert.Equal(t, "dns_zone_ok", events[1].Type)
	assert.Equal(t, "info", events[1].Severity)
	assert.Equal(t, "example.com", events[1].ResourceID)
}

// The reported zones live in the state store, so a zone that recovers
// across an agent restart is still reported recovered.
func TestZoneExpiryReporterReportsRecoveryAfterRestart(t *testing.T) {
	store := openTestStore(t)
	emitter := &captureEmitter{}

	before, err := NewZoneExpiryReporter(zoneHealthSteps(
		[]knot.ZoneHealthInfo{expiringZone("example.com"), expiringZone("removed.example.com")},
	), store, emitter)
	require.NoError(t, err)
	require.NoError(t, before.CollectAndEmit(context.Background()))

	after, err := NewZoneExpiryReporter(zoneHealthSteps(
		// removed.example.com is no longer served at all.
		[]knot.ZoneHealthInfo{freshZone("example.com")},
	), store, emitter)
	require.NoError(t, err)
	require.NoError(t, after.CollectAndEmit(context.Background()))
	require.NoError(t, after.CollectAndEmit(context.Background()))

	var types, zones []string
	for _, e := range emitter.snapshot() {
		types = append(types, e.Type)
		zones = append(zones, e.ResourceID)
	}
	assert.Equal(t, []string{"dns_zone_expiring", "dns_zone_expiring", "dns_zone_ok", "dns_zone_ok"}, types)
	assert.Equal(t, []string{"example.com", "removed.example.com", "example.com", "removed.example.com"}, zones)
}

// A failed zone-status says nothing about the zones: it must not be read
// as every zone having recovered.
func TestZoneExpiryReporterKeepsStateWhenKnotFails(t *testing.T) {
	store := openTestStore(t)
	emitter := &captureEmitter{}
	calls := 0
	reporter, err := NewZoneExpiryReporter(func(context.Context) ([]knot.ZoneHealthInfo, error) {
		calls++
		switch calls {
		case 1:
			return []knot.ZoneHealthInfo{expiringZone("example.com")}, nil
		case 2:
			return nil, errors.New("knotc: connection refused")
		default:
			return []knot.ZoneHealthInfo{expiringZone("example.com")}, nil
		}
	}, store, emitter)
	require.NoError(t, err)

	require.NoError(t, reporter.CollectAndEmit(context.Background()))
	require.Error(t, reporter.CollectAndEmit(context.Background()))
	require.NoError(t, reporter.CollectAndEmit(context.Background()))

	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "dns_zone_expiring", events[0].Type)
}

func TestNewZoneExpiryReporterRequiresSourceAndStore(t *testing.T) {
	_, err := NewZoneExpiryReporter(nil, openTestStore(t), &captureEmitter{})
	require.Error(t, err)
	_, err = NewZoneExpiryReporter(zoneHealthSteps(nil), nil, &captureEmitter{})
	require.Error(t, err)
}

// Expiry removes a secondary's contents and its expire event. That zone
// has expired, not recovered: it stays reported until a transfer lands.
func TestZoneExpiryReporterTreatsExpiredZoneAsStillFailing(t *testing.T) {
	store := openTestStore(t)
	emitter := &captureEmitter{}
	expired := knot.ZoneHealthInfo{Zone: "example.com", Type: "slave", Empty: true}
	reporter, err := NewZoneExpiryReporter(zoneHealthSteps(
		[]knot.ZoneHealthInfo{expiringZone("example.com")},
		[]knot.ZoneHealthInfo{expired},
		[]knot.ZoneHealthInfo{expired},
		[]knot.ZoneHealthInfo{freshZone("example.com")},
	), store, emitter)
	require.NoError(t, err)

	var types []string
	for range 4 {
		require.NoError(t, reporter.CollectAndEmit(context.Background()))
	}
	for _, e := range emitter.snapshot() {
		types = append(types, e.Type)
	}
	assert.Equal(t, []string{"dns_zone_expiring", "dns_zone_ok"}, types)
}

func TestZoneExpiryReporterRequiresKnownRecovery(t *testing.T) {
	for _, tc := range []struct {
		name string
		zone knot.ZoneHealthInfo
	}{
		{name: "missing expiration", zone: knot.ZoneHealthInfo{Zone: "example.com", Type: "slave", Serial: 8}},
		{name: "missing role", zone: knot.ZoneHealthInfo{Zone: "example.com", Serial: 8}},
		{name: "empty primary", zone: knot.ZoneHealthInfo{Zone: "example.com", Type: "master", Empty: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := openTestStore(t)
			emitter := &captureEmitter{}
			reporter, err := NewZoneExpiryReporter(zoneHealthSteps(
				[]knot.ZoneHealthInfo{expiringZone("example.com")},
				[]knot.ZoneHealthInfo{tc.zone},
				[]knot.ZoneHealthInfo{freshZone("example.com")},
			), store, emitter)
			require.NoError(t, err)
			require.NoError(t, reporter.CollectAndEmit(context.Background()))
			require.NoError(t, reporter.CollectAndEmit(context.Background()))
			require.Len(t, emitter.snapshot(), 1, "unknown health must preserve the alert")
			marked, err := store.Get(zoneExpiryBucket, "example.com")
			require.NoError(t, err)
			require.NotNil(t, marked)
			require.NoError(t, reporter.CollectAndEmit(context.Background()))
			require.Len(t, emitter.snapshot(), 2)
			assert.Equal(t, "dns_zone_ok", emitter.snapshot()[1].Type)
		})
	}
}

func TestZoneExpiryReporterDetectsAlreadyEmptySecondary(t *testing.T) {
	emitter := &captureEmitter{}
	reporter, err := NewZoneExpiryReporter(zoneHealthSteps(
		[]knot.ZoneHealthInfo{{Zone: "example.com", Type: "slave", Empty: true}},
		[]knot.ZoneHealthInfo{freshZone("example.com")},
	), openTestStore(t), emitter)
	require.NoError(t, err)
	require.NoError(t, reporter.CollectAndEmit(context.Background()))
	require.NoError(t, reporter.CollectAndEmit(context.Background()))
	events := emitter.snapshot()
	require.Len(t, events, 2)
	assert.Equal(t, "dns_zone_expiring", events[0].Type)
	assert.Contains(t, events[0].Message, "no contents")
	assert.Equal(t, "dns_zone_ok", events[1].Type)
}

func TestZoneExpiryReporterRetriesRejectedEvents(t *testing.T) {
	for _, recovering := range []bool{false, true} {
		t.Run(fmt.Sprintf("recovering=%t", recovering), func(t *testing.T) {
			store := openTestStore(t)
			var zones []knot.ZoneHealthInfo
			wantType := "dns_zone_expiring"
			if recovering {
				require.NoError(t, store.Set(zoneExpiryBucket, "example.com", []byte("reported")))
				zones = []knot.ZoneHealthInfo{freshZone("example.com")}
				wantType = "dns_zone_ok"
			} else {
				zones = []knot.ZoneHealthInfo{expiringZone("example.com")}
			}
			// Fail the real emitter's outbox while leaving the reporter's
			// state readable, then replace it with a working outbox.
			failedStore := openTestStore(t)
			failedOutbox, err := state.NewOutbox(failedStore, 10)
			require.NoError(t, err)
			failedEmitter, err := control.NewEmitter(failedOutbox, slog.Default())
			require.NoError(t, err)
			require.NoError(t, failedStore.Close())
			reporter, err := NewZoneExpiryReporter(zoneHealthSteps(zones), store, failedEmitter)
			require.NoError(t, err)
			require.Error(t, reporter.CollectAndEmit(context.Background()))
			marked, err := store.Get(zoneExpiryBucket, "example.com")
			require.NoError(t, err)
			require.NotNil(t, marked, "retain recovery state even if degraded enqueue fails")
			if !recovering {
				assert.Equal(t, zoneExpiryPending, string(marked))
			}

			outbox, err := state.NewOutbox(store, 10)
			require.NoError(t, err)
			reporter.emitter, err = control.NewEmitter(outbox, slog.Default())
			require.NoError(t, err)
			require.NoError(t, reporter.CollectAndEmit(context.Background()))
			require.NoError(t, reporter.CollectAndEmit(context.Background()))
			entries, err := outbox.Drain(10)
			require.NoError(t, err)
			require.Len(t, entries, 1)
			var event panelv1.Event
			require.NoError(t, proto.Unmarshal(entries[0].Data, &event))
			assert.Equal(t, wantType, event.EventType)
		})
	}
}

func TestZoneExpiryReporterBoundsHealthQuery(t *testing.T) {
	reporter, err := NewZoneExpiryReporter(func(ctx context.Context) ([]knot.ZoneHealthInfo, error) {
		deadline, ok := ctx.Deadline()
		require.True(t, ok)
		assert.WithinDuration(t, time.Now(), deadline, time.Minute)
		return nil, nil
	}, openTestStore(t), &captureEmitter{})
	require.NoError(t, err)
	require.NoError(t, reporter.CollectAndEmit(context.Background()))
}

func (c *captureEmitter) EmitWithResult(event control.Event) control.EmitResult {
	c.Emit(event)
	return control.EmitResult{Enqueued: true}
}

// A crash after enqueue but before confirming it locally must still allow
// a recovery, even if the zone refreshed before the agent restarted.
func TestZoneExpiryReporterRecoversPendingEventAfterRestart(t *testing.T) {
	store := openTestStore(t)
	require.NoError(t, store.Set(zoneExpiryBucket, "example.com", []byte(zoneExpiryPending)))
	emitter := &captureEmitter{}
	reporter, err := NewZoneExpiryReporter(zoneHealthSteps([]knot.ZoneHealthInfo{freshZone("example.com")}), store, emitter)
	require.NoError(t, err)
	require.NoError(t, reporter.CollectAndEmit(context.Background()))
	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "dns_zone_ok", events[0].Type)
}

// Active is evaluated on every poll: a node that gains secondaries after
// startup is monitored without a restart, and an inactive node still clears
// zones it already reported, so no expiry alert is left behind.
func TestZoneExpiryReporterActiveGate(t *testing.T) {
	store := openTestStore(t)
	emitter := &captureEmitter{}
	calls := 0
	health := zoneHealthSteps(
		[]knot.ZoneHealthInfo{expiringZone("example.com")},
		[]knot.ZoneHealthInfo{},
	)
	reporter, err := NewZoneExpiryReporter(func(ctx context.Context) ([]knot.ZoneHealthInfo, error) {
		calls++
		return health(ctx)
	}, store, emitter)
	require.NoError(t, err)
	active := false
	reporter.Active = func() bool { return active }

	require.NoError(t, reporter.CollectAndEmit(context.Background()))
	assert.Zero(t, calls, "inactive with nothing reported: Knot is not polled")
	assert.Empty(t, emitter.snapshot())

	active = true
	require.NoError(t, reporter.CollectAndEmit(context.Background()))
	assert.Equal(t, 1, calls)
	require.Len(t, emitter.snapshot(), 1)
	assert.Equal(t, "dns_zone_expiring", emitter.snapshot()[0].Type)

	// The node left the cluster and the zone was purged: the reported zone
	// is still cleared on the next poll.
	active = false
	require.NoError(t, reporter.CollectAndEmit(context.Background()))
	assert.Equal(t, 2, calls)
	events := emitter.snapshot()
	require.Len(t, events, 2)
	assert.Equal(t, "dns_zone_ok", events[1].Type)
	assert.Equal(t, "example.com", events[1].ResourceID)

	require.NoError(t, reporter.CollectAndEmit(context.Background()))
	assert.Equal(t, 2, calls, "nothing left to clear: polling stops")
}
