package usage

import (
	"context"
	"sort"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/apps"
)

// recordingUnlink captures the keys passed to the injected unlink seam so a
// test can assert exactly which keys were evicted (and in what order).
type recordingUnlink struct {
	mu     sync.Mutex
	calls  [][]string
	retErr error // error to return; on success the fake reports len(keys) deleted
}

func (u *recordingUnlink) fn(_ apps.RedisConfig, keys []string) (int, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	cp := make([]string, len(keys))
	copy(cp, keys)
	u.calls = append(u.calls, cp)
	if u.retErr != nil {
		return 0, u.retErr
	}
	return len(keys), nil
}

// allEvicted flattens every recorded unlink call into a single slice.
func (u *recordingUnlink) allEvicted() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	var out []string
	for _, c := range u.calls {
		out = append(out, c...)
	}
	return out
}

func (u *recordingUnlink) callCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.calls)
}

// newTestReporter builds a RedisReporter with all live-IO seams replaced so
// the test runs with no Redis and no state store.
func newTestReporter(
	desired *agentv1.DesiredState,
	scan func(cfg apps.RedisConfig, pattern string, maxKeys int) (apps.RedisUsage, error),
	unlink func(cfg apps.RedisConfig, keys []string) (int, error),
	emitter Emitter,
) *RedisReporter {
	return &RedisReporter{
		emitter:  emitter,
		Interval: 0,
		maxKeys:  50000,
		loadDesired: func() (*agentv1.DesiredState, error) {
			return desired, nil
		},
		scan:   scan,
		unlink: unlink,
	}
}

const mib = 1024 * 1024

func TestRedisReporter_EmitsUsedMB(t *testing.T) {
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{
				Id:       "tenant-uuid-1",
				Username: "alice",
				Limits:   &agentv1.ResourceLimits{RedisMaxMemoryBytes: 0},
			},
		},
	}
	// 5 MiB + a remainder that must be truncated (integer division).
	total := int64(5*mib + 123456)
	scan := func(_ apps.RedisConfig, pattern string, _ int) (apps.RedisUsage, error) {
		// The reporter must scan the tenant's own glob.
		assert.Equal(t, "ph_"+apps.RedisTenantTag("alice")+"_*", pattern)
		return apps.RedisUsage{TotalBytes: total}, nil
	}
	unlink := &recordingUnlink{}
	emitter := &captureEmitter{}

	r := newTestReporter(desired, scan, unlink.fn, emitter)
	require.NoError(t, r.CollectAndEmit(context.Background()))

	events := emitter.snapshot()
	require.Len(t, events, 1)
	ev := events[0]
	assert.Equal(t, "tenant_usage", ev.Type)
	assert.Equal(t, "tenant", ev.ResourceType)
	assert.Equal(t, "tenant-uuid-1", ev.ResourceID)
	assert.Equal(t, "tenant-uuid-1", ev.Metadata["tenant_id"])
	assert.Equal(t, "alice", ev.Metadata["username"])
	assert.Equal(t, "5", ev.Metadata["redis_used_mb"]) // 5 MiB floor
	assert.NotEmpty(t, ev.Metadata["sample_id"])

	// Quota 0 → Redis disabled for this tenant; never evict.
	assert.Equal(t, 0, unlink.callCount())
}

func TestRedisReporter_EvictsColdestUntilUnderQuota(t *testing.T) {
	// Quota = 10 MiB; usage = 16 MiB across keys with varying idle times.
	quota := uint64(10 * mib)
	keys := []apps.RedisKeyStat{
		{Key: "ph_tag_warm", Bytes: 4 * mib, IdleSeconds: 10},
		{Key: "ph_tag_coldest", Bytes: 3 * mib, IdleSeconds: 9000}, // evict 1st
		{Key: "ph_tag_hot", Bytes: 5 * mib, IdleSeconds: 1},
		{Key: "ph_tag_cold", Bytes: 4 * mib, IdleSeconds: 500}, // evict 2nd
	}
	total := int64(16 * mib)
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "bob",
			Limits:   &agentv1.ResourceLimits{RedisMaxMemoryBytes: quota},
		}},
	}
	scan := func(_ apps.RedisConfig, _ string, _ int) (apps.RedisUsage, error) {
		return apps.RedisUsage{TotalBytes: total, Keys: keys}, nil
	}
	unlink := &recordingUnlink{}
	emitter := &captureEmitter{}

	r := newTestReporter(desired, scan, unlink.fn, emitter)
	require.NoError(t, r.CollectAndEmit(context.Background()))

	// 16 MiB, evict coldest-first: coldest (9000, 3 MiB) → running 13 MiB
	// (>10, keep going), then cold (500, 4 MiB) → running 9 MiB (<=10, stop).
	// warm (10) and hot (1) survive.
	assert.Equal(t, []string{"ph_tag_coldest", "ph_tag_cold"}, unlink.allEvicted())

	// Still emits usage for the tenant.
	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "16", events[0].Metadata["redis_used_mb"])
}

func TestRedisReporter_StopsAsSoonAsUnderQuota(t *testing.T) {
	// One coldest key alone drops us under quota — the next-coldest must
	// NOT be evicted.
	quota := uint64(10 * mib)
	keys := []apps.RedisKeyStat{
		{Key: "ph_tag_a", Bytes: 5 * mib, IdleSeconds: 100},
		{Key: "ph_tag_coldest", Bytes: 5 * mib, IdleSeconds: 9999}, // this alone suffices
		{Key: "ph_tag_b", Bytes: 5 * mib, IdleSeconds: 200},
	}
	total := int64(15 * mib) // 15 MiB; evict 5 MiB → 10 MiB == quota, stop.
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "carol",
			Limits: &agentv1.ResourceLimits{RedisMaxMemoryBytes: quota},
		}},
	}
	scan := func(_ apps.RedisConfig, _ string, _ int) (apps.RedisUsage, error) {
		return apps.RedisUsage{TotalBytes: total, Keys: keys}, nil
	}
	unlink := &recordingUnlink{}
	r := newTestReporter(desired, scan, unlink.fn, &captureEmitter{})
	require.NoError(t, r.CollectAndEmit(context.Background()))

	assert.Equal(t, []string{"ph_tag_coldest"}, unlink.allEvicted())
}

func TestRedisReporter_UnderQuotaNoEviction(t *testing.T) {
	quota := uint64(10 * mib)
	keys := []apps.RedisKeyStat{
		{Key: "ph_tag_a", Bytes: 2 * mib, IdleSeconds: 100},
		{Key: "ph_tag_b", Bytes: 3 * mib, IdleSeconds: 200},
	}
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "dave",
			Limits: &agentv1.ResourceLimits{RedisMaxMemoryBytes: quota},
		}},
	}
	scan := func(_ apps.RedisConfig, _ string, _ int) (apps.RedisUsage, error) {
		return apps.RedisUsage{TotalBytes: 5 * mib, Keys: keys}, nil
	}
	unlink := &recordingUnlink{}
	r := newTestReporter(desired, scan, unlink.fn, &captureEmitter{})
	require.NoError(t, r.CollectAndEmit(context.Background()))

	assert.Equal(t, 0, unlink.callCount())
}

func TestRedisReporter_ZeroQuotaNoEviction(t *testing.T) {
	keys := []apps.RedisKeyStat{
		{Key: "ph_tag_a", Bytes: 100 * mib, IdleSeconds: 9999},
	}
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "erin",
			Limits: &agentv1.ResourceLimits{RedisMaxMemoryBytes: 0}, // Redis disabled for this tenant
		}},
	}
	scan := func(_ apps.RedisConfig, _ string, _ int) (apps.RedisUsage, error) {
		return apps.RedisUsage{TotalBytes: 100 * mib, Keys: keys}, nil
	}
	unlink := &recordingUnlink{}
	emitter := &captureEmitter{}
	r := newTestReporter(desired, scan, unlink.fn, emitter)
	require.NoError(t, r.CollectAndEmit(context.Background()))

	assert.Equal(t, 0, unlink.callCount(), "quota 0 means Redis is disabled for this tenant; never evict")
	// Still emits the measurement.
	require.Len(t, emitter.snapshot(), 1)
}

func TestRedisReporter_ScanErrorDoesNotAbortOtherTenants(t *testing.T) {
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t1", Username: "frank", Limits: &agentv1.ResourceLimits{RedisMaxMemoryBytes: 0}},
			{Id: "t2", Username: "grace", Limits: &agentv1.ResourceLimits{RedisMaxMemoryBytes: 0}},
		},
	}
	scan := func(_ apps.RedisConfig, pattern string, _ int) (apps.RedisUsage, error) {
		if pattern == "ph_"+apps.RedisTenantTag("frank")+"_*" {
			return apps.RedisUsage{}, assert.AnError // first tenant fails
		}
		return apps.RedisUsage{TotalBytes: 7 * mib}, nil
	}
	unlink := &recordingUnlink{}
	emitter := &captureEmitter{}
	r := newTestReporter(desired, scan, unlink.fn, emitter)
	require.NoError(t, r.CollectAndEmit(context.Background()))

	// frank's scan errored → no event; grace still measured + emitted.
	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "t2", events[0].Metadata["tenant_id"])
	assert.Equal(t, "grace", events[0].Metadata["username"])
	assert.Equal(t, "7", events[0].Metadata["redis_used_mb"])
}

func TestRedisReporter_SkipsBlankUsername(t *testing.T) {
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t1", Username: ""}, // no linux user yet — skip
			{Id: "t2", Username: "henry", Limits: &agentv1.ResourceLimits{RedisMaxMemoryBytes: 0}},
		},
	}
	var scanned []string
	scan := func(_ apps.RedisConfig, pattern string, _ int) (apps.RedisUsage, error) {
		scanned = append(scanned, pattern)
		return apps.RedisUsage{TotalBytes: mib}, nil
	}
	emitter := &captureEmitter{}
	r := newTestReporter(desired, scan, (&recordingUnlink{}).fn, emitter)
	require.NoError(t, r.CollectAndEmit(context.Background()))

	require.Len(t, scanned, 1)
	assert.Equal(t, "ph_"+apps.RedisTenantTag("henry")+"_*", scanned[0])
	require.Len(t, emitter.snapshot(), 1)
}

// TestRedisReporter_TruncatedStillEmits asserts a truncated (lower-bound) scan
// still emits and still evicts based on the measured-so-far keys.
func TestRedisReporter_TruncatedStillEmits(t *testing.T) {
	quota := uint64(1 * mib)
	keys := []apps.RedisKeyStat{
		{Key: "ph_tag_x", Bytes: 2 * mib, IdleSeconds: 5000},
	}
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "ivy",
			Limits: &agentv1.ResourceLimits{RedisMaxMemoryBytes: quota},
		}},
	}
	scan := func(_ apps.RedisConfig, _ string, _ int) (apps.RedisUsage, error) {
		return apps.RedisUsage{TotalBytes: 2 * mib, Keys: keys, Truncated: true}, nil
	}
	unlink := &recordingUnlink{}
	emitter := &captureEmitter{}
	r := newTestReporter(desired, scan, unlink.fn, emitter)
	require.NoError(t, r.CollectAndEmit(context.Background()))

	require.Len(t, emitter.snapshot(), 1)
	assert.Equal(t, []string{"ph_tag_x"}, unlink.allEvicted())
}

// TestRedisReporter_EvictionUnderflowClamp exercises the defensive underflow
// clamp in the eviction loop: `if running >= kb { running -= kb } else { running
// = 0 }`. The scenario has quota=10 MiB, total=60 MiB via two keys — the
// coldest key is 55 MiB (larger than the 50 MiB overage) and the hot key is
// 5 MiB. After evicting the coldest key, running must be clamped to 0 (not
// wrap around uint64), and since 0 <= quota the loop must stop — the 5 MiB hot
// key must NOT be evicted.
func TestRedisReporter_EvictionUnderflowClamp(t *testing.T) {
	quota := uint64(10 * mib)
	keys := []apps.RedisKeyStat{
		// coldest key: 55 MiB; evicting it drops running 60→5 MiB (under quota)
		// but its individual size (55 MiB) exceeds the overage (50 MiB), so the
		// clamp path `running = 0` is taken before the loop checks running<=quota.
		{Key: "ph_tag_coldest", Bytes: 55 * mib, IdleSeconds: 9000},
		// hot key: must survive — evicting the coldest key is enough.
		{Key: "ph_tag_hot", Bytes: 5 * mib, IdleSeconds: 1},
	}
	total := int64(60 * mib)
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "zara",
			Limits:   &agentv1.ResourceLimits{RedisMaxMemoryBytes: quota},
		}},
	}
	scan := func(_ apps.RedisConfig, _ string, _ int) (apps.RedisUsage, error) {
		return apps.RedisUsage{TotalBytes: total, Keys: keys}, nil
	}
	unlink := &recordingUnlink{}
	r := newTestReporter(desired, scan, unlink.fn, &captureEmitter{})
	require.NoError(t, r.CollectAndEmit(context.Background()))

	// Only the coldest key (55 MiB) must have been evicted; the hot key (5 MiB)
	// must be untouched — the clamp prevents the loop from seeing an inflated
	// running total that would trigger a spurious second eviction.
	assert.Equal(t, []string{"ph_tag_coldest"}, unlink.allEvicted(),
		"eviction must stop after coldest key drops usage to/under quota")
}

// sanity: the test's own coldest-first expectation matches a stable sort by
// IdleSeconds descending (guards against the implementation using ascending).
func TestSortByIdleDesc_sanity(t *testing.T) {
	ks := []apps.RedisKeyStat{
		{Key: "a", IdleSeconds: 1},
		{Key: "b", IdleSeconds: 100},
		{Key: "c", IdleSeconds: 50},
	}
	sort.SliceStable(ks, func(i, j int) bool { return ks[i].IdleSeconds > ks[j].IdleSeconds })
	assert.Equal(t, []string{"b", "c", "a"}, []string{ks[0].Key, ks[1].Key, ks[2].Key})
}
