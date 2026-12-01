package usage

import (
	"context"
	"errors"
	"math"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/control"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// fakeUsageSource is a canned DiskUsageSource for the reporter tests.
type fakeUsageSource struct {
	usage map[string]uint64
	err   error
}

func (f *fakeUsageSource) Usage(_ context.Context) (map[string]uint64, error) {
	return f.usage, f.err
}

type fakeTenantVerifier struct {
	identities map[string]state.TenantIdentity
	err        error
}

func (f *fakeTenantVerifier) LookupUserIDs(_ context.Context, username string) (int, int, error) {
	if f.err != nil {
		return 0, 0, f.err
	}
	id, ok := f.identities[username]
	if !ok {
		return 0, 0, errors.New("user not found")
	}
	return id.UID, id.GID, nil
}

func (f *fakeTenantVerifier) TenantUserHomeMatches(_ context.Context, username, homeDir string) (bool, error) {
	if f.err != nil {
		return false, f.err
	}
	id, ok := f.identities[username]
	return ok && filepath.Clean(id.HomeDir) == filepath.Clean(homeDir), nil
}

func usageVerifier(identities ...state.TenantIdentity) *fakeTenantVerifier {
	byUsername := make(map[string]state.TenantIdentity, len(identities))
	for _, id := range identities {
		byUsername[id.Username] = id
	}
	return &fakeTenantVerifier{identities: byUsername}
}

type captureEmitter struct {
	mu     sync.Mutex
	events []control.Event
}

func (c *captureEmitter) Emit(e control.Event) {
	c.mu.Lock()
	c.events = append(c.events, e)
	c.mu.Unlock()
}
func (c *captureEmitter) snapshot() []control.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]control.Event, len(c.events))
	copy(out, c.events)
	return out
}

func openTestStore(t *testing.T) *state.Store {
	t.Helper()
	dir := t.TempDir()
	store, err := state.Open(filepath.Join(dir, "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func saveUsageIdentity(t *testing.T, store *state.Store, tenantID, username string, uid int) {
	t.Helper()
	require.NoError(t, store.SaveTenantIdentity(state.TenantIdentity{
		TenantID: tenantID,
		Username: username,
		HomeDir:  filepath.Join("/home", username),
		UID:      uid,
		GID:      uid,
	}))
}

func TestNewReporter_RejectsNilDeps(t *testing.T) {
	verifier := usageVerifier()
	_, err := NewReporter(nil, openTestStore(t), nil, verifier)
	assert.Error(t, err)

	_, err = NewReporter(&fakeUsageSource{}, nil, nil, verifier)
	assert.Error(t, err)

	_, err = NewReporter(&fakeUsageSource{}, openTestStore(t), nil, nil)
	assert.Error(t, err)
}

func TestReporter_CollectAndEmit(t *testing.T) {
	store := openTestStore(t)
	saveUsageIdentity(t, store, "tenant-alice", "alice", 1001)
	saveUsageIdentity(t, store, "tenant-bob", "bob", 1002)
	saveUsageIdentity(t, store, "tenant-carol", "carol", 1003)

	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "tenant-alice", Username: "alice"},
			{Id: "tenant-bob", Username: "bob"},
			{Id: "tenant-carol", Username: "carol"},
		},
	}))

	// 2048000 KiB and 512 KiB expressed in bytes, matching what a
	// backend returns. carol has no usage row and must be skipped.
	src := &fakeUsageSource{usage: map[string]uint64{
		"alice": 2048000 * 1024,
		"bob":   512 * 1024,
	}}
	emitter := &captureEmitter{}

	r, err := NewReporter(src, store, emitter, usageVerifier(
		state.TenantIdentity{Username: "alice", HomeDir: "/home/alice", UID: 1001, GID: 1001},
		state.TenantIdentity{Username: "bob", HomeDir: "/home/bob", UID: 1002, GID: 1002},
		state.TenantIdentity{Username: "carol", HomeDir: "/home/carol", UID: 1003, GID: 1003},
	))
	require.NoError(t, err)

	require.NoError(t, r.CollectAndEmit(context.Background()))

	events := emitter.snapshot()
	require.Len(t, events, 2)

	byUser := map[string]control.Event{}
	for _, e := range events {
		byUser[e.Metadata["username"]] = e
	}

	assert.Equal(t, "tenant-alice", byUser["alice"].Metadata["tenant_id"])
	assert.Equal(t, "2000", byUser["alice"].Metadata["disk_used_mb"])
	assert.Equal(t, "tenant_usage", byUser["alice"].Type)
	// 512 KiB rounds up to 1 MB rather than truncating to 0.
	assert.Equal(t, "1", byUser["bob"].Metadata["disk_used_mb"])

	_, hasCarol := byUser["carol"]
	assert.False(t, hasCarol)
}

func TestReporter_CollectAndEmitIgnoresUnprovisionedSystemRows(t *testing.T) {
	for _, tc := range []struct {
		name     string
		username string
	}{
		{name: "root account", username: "root"},
		{name: "system account", username: "daemon"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := openTestStore(t)
			require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
				Tenants: []*agentv1.Tenant{{Id: "unprovisioned", Username: tc.username}},
			}))
			emitter := &captureEmitter{}
			r, err := NewReporter(&fakeUsageSource{
				usage: map[string]uint64{tc.username: 128 * 1024 * 1024},
			}, store, emitter, usageVerifier())
			require.NoError(t, err)

			require.NoError(t, r.CollectAndEmit(context.Background()))
			assert.Empty(t, emitter.snapshot(),
				"a root-filesystem quota row is not a tenant without a persisted provisioned identity")
		})
	}
}

func TestReporter_CollectAndEmitRejectsStaleSystemAccountIdentity(t *testing.T) {
	for _, tc := range []struct {
		name       string
		persisted  state.TenantIdentity
		hostRecord state.TenantIdentity
	}{
		{
			name: "system account home mismatch",
			persisted: state.TenantIdentity{
				TenantID: "tenant-daemon", Username: "daemon", HomeDir: "/home/daemon", UID: 1, GID: 1,
			},
			hostRecord: state.TenantIdentity{Username: "daemon", HomeDir: "/usr/sbin", UID: 1, GID: 1},
		},
		{
			name: "recycled username has different ids",
			persisted: state.TenantIdentity{
				TenantID: "tenant-alice", Username: "alice", HomeDir: "/home/alice", UID: 1001, GID: 1001,
			},
			hostRecord: state.TenantIdentity{Username: "alice", HomeDir: "/home/alice", UID: 2001, GID: 2001},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := openTestStore(t)
			require.NoError(t, store.SaveTenantIdentity(tc.persisted))
			require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
				Tenants: []*agentv1.Tenant{{Id: tc.persisted.TenantID, Username: tc.persisted.Username}},
			}))
			emitter := &captureEmitter{}
			r, err := NewReporter(&fakeUsageSource{
				usage: map[string]uint64{tc.persisted.Username: 128 * 1024 * 1024},
			}, store, emitter, usageVerifier(tc.hostRecord))
			require.NoError(t, err)

			err = r.CollectAndEmit(context.Background())
			require.Error(t, err)
			assert.ErrorContains(t, err, "verify disk usage identity")
			assert.Empty(t, emitter.snapshot(),
				"a stale identity must not turn root-filesystem usage into tenant usage")
		})
	}
}

func TestReporter_CollectAndEmitSurfacesInvalidTenantIdentity(t *testing.T) {
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "tenant-alice", Username: "alice"}},
	}))
	require.NoError(t, store.Set(state.TenantIdentityBucket, "tenant-alice", []byte("{")))
	emitter := &captureEmitter{}
	r, err := NewReporter(&fakeUsageSource{
		usage: map[string]uint64{"alice": 128 * 1024 * 1024},
	}, store, emitter, usageVerifier())
	require.NoError(t, err)

	err = r.CollectAndEmit(context.Background())
	require.Error(t, err)
	assert.ErrorContains(t, err, "tenant identity")
	assert.Empty(t, emitter.snapshot())
}

func TestReporter_NoTenantsIsNoOp(t *testing.T) {
	store := openTestStore(t)
	src := &fakeUsageSource{usage: map[string]uint64{}}
	emitter := &captureEmitter{}

	r, err := NewReporter(src, store, emitter, usageVerifier())
	require.NoError(t, err)

	require.NoError(t, r.CollectAndEmit(context.Background()))
	assert.Empty(t, emitter.snapshot())
}

func TestReporter_NilEmitterDoesNotPanic(t *testing.T) {
	store := openTestStore(t)
	saveUsageIdentity(t, store, "t", "alice", 1001)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t", Username: "alice"}},
	}))
	src := &fakeUsageSource{usage: map[string]uint64{"alice": 1024 * 1024}}

	r, err := NewReporter(src, store, nil, usageVerifier(
		state.TenantIdentity{Username: "alice", HomeDir: "/home/alice", UID: 1001, GID: 1001},
	))
	require.NoError(t, err)
	assert.NoError(t, r.CollectAndEmit(context.Background()))
}

func TestBytesToMBDoesNotOverflow(t *testing.T) {
	const mib = uint64(1024 * 1024)
	assert.Equal(t, uint64(math.MaxUint64)/mib+1, bytesToMB(math.MaxUint64))
}
