package update

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/fleetcfg"
)

const downgradeRefused = "downgrade below 1.2.0 is refused while this node is in the DNS cluster; withdraw it in the panel and wait until it reports STANDALONE"

func enrolled(v bool, err error) func() (bool, error) { return func() (bool, error) { return v, err } }

func TestCheckClusterFloor(t *testing.T) {
	for _, tc := range []struct {
		target string
		above  bool
	}{
		{"1.2.0", true},
		{"1.2.0+build.1", true},
		{"1.2.1", true},
		{"1.2.1~rc.1", true},
		{"1.10.0", true},
		{"2.0.0", true},
		{"1.1.0", false},
		{"1.1.9", false},
		{"1.2.0~rc.1", true}, // release candidates carry the cluster code
		{"1.2.0-rc.1", true},
		{"1.2.0-1", true},
		{"1.1.9~rc.1", false},
		{"0.9.0", false},
		// Malformed versions never pass the floor.
		{"", false},
		{"v1.2.0", false},
		{" 1.2.0", false},
		{"1.2.0\n", false},
		{"1.2", false},
		{"1:1.1.0", false}, // an epoch would let apt pick an older build
		{"1.2.0 1.1.0", false},
		{"1.2.0/../1.1.0", false},
		{"99999999999.0.0", false},
		{"latest", false},
	} {
		t.Run(tc.target, func(t *testing.T) {
			err := CheckClusterFloor(tc.target, enrolled(true, nil))
			if tc.above {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrClusterDowngrade)
				assert.EqualError(t, err, downgradeRefused)
			}
			require.NoError(t, CheckClusterFloor(tc.target, enrolled(false, nil)), "a never-enrolled node may downgrade")
		})
	}
}

func TestCheckClusterFloorFailsClosed(t *testing.T) {
	err := CheckClusterFloor("1.1.0", enrolled(false, errors.New("state unreadable")))
	require.ErrorIs(t, err, ErrClusterDowngrade)
	assert.ErrorContains(t, err, "state unreadable")
	require.NoError(t, CheckClusterFloor("1.2.0", enrolled(false, errors.New("state unreadable"))),
		"a target at the floor needs no enrollment read")
	require.NoError(t, CheckClusterFloor("1.1.0", nil), "no enrollment reader keeps today's behaviour")
}

func TestServiceRefusesDowngradeWhileEnrolled(t *testing.T) {
	req := &agentv1.UpdateRequest{Version: "1.1.0", DownloadUrl: "https://example.invalid/agent", Sha256Checksum: "00", GpgSignature: []byte{1}}
	s := NewService("").WithEnrollment(enrolled(true, nil))
	resp, err := s.TriggerUpdate(context.Background(), req)
	require.NoError(t, err)
	assert.False(t, resp.GetAccepted())
	assert.Equal(t, downgradeRefused, resp.GetMessage())
}

func TestReconcilerRefusesDowngradeWhileEnrolled(t *testing.T) {
	for _, pinned := range []string{"1.1.0", "1.1.9~rc.1", "not-a-version"} {
		t.Run(pinned, func(t *testing.T) {
			pin := &stubPin{settings: fleetcfg.Settings{AgentTargetVersion: pinned}}
			plat := &stubPlatform{id: "debian"}
			emitter := &captureEmitter{}
			r, err := NewReconciler(pin, plat, emitter, "1.2.0", "phpanel-agent", sourceConfigured)
			require.NoError(t, err)
			r.WithEnrollment(enrolled(true, nil))

			err = r.Reconcile(context.Background())
			require.ErrorIs(t, err, ErrClusterDowngrade)
			assert.Empty(t, plat.installs)
			events := emitter.snapshot()
			require.Len(t, events, 1)
			assert.Equal(t, "agent_update_failed", events[0].Type)
			assert.Equal(t, downgradeRefused, events[0].Metadata["error"])
		})
	}
}

func TestReconcilerDowngradesNeverEnrolledNode(t *testing.T) {
	pin := &stubPin{settings: fleetcfg.Settings{AgentTargetVersion: "1.1.0"}}
	plat := &stubPlatform{id: "debian"}
	r, err := NewReconciler(pin, plat, &captureEmitter{}, "1.2.0", "phpanel-agent", sourceConfigured)
	require.NoError(t, err)
	r.WithEnrollment(enrolled(false, nil))
	require.NoError(t, r.Reconcile(context.Background()))
	require.Len(t, plat.installs, 1)
	assert.Equal(t, "1.1.0", plat.installs[0].Version)
}

func TestProfileFloor(t *testing.T) {
	for _, target := range []string{"", "1.5.99", "v1.6.0", "1:1.6.0"} {
		require.ErrorIs(t, CheckNodeFloor(target, nil, enrolled(true, nil)), ErrProfileDowngrade)
		require.ErrorIs(t, CheckNodeFloor(target, nil, enrolled(false, assert.AnError)), ErrProfileDowngrade)
		require.NoError(t, CheckNodeFloor(target, nil, enrolled(false, nil)))
	}
	for _, target := range []string{"1.6.0", "1.6.0~rc.1", "1.10.0", "2.0.0"} {
		require.NoError(t, CheckNodeFloor(target, nil, enrolled(true, nil)))
	}
	s := NewService("").WithProfile(enrolled(true, nil))
	resp, err := s.TriggerUpdate(t.Context(), &agentv1.UpdateRequest{Version: "1.5.0", DownloadUrl: "https://example.invalid/agent", Sha256Checksum: "00", GpgSignature: []byte{1}})
	require.NoError(t, err)
	assert.False(t, resp.Accepted)
	assert.Contains(t, resp.Message, "profile")
	require.ErrorIs(t, checkBinaryFloor("missing", nil, enrolled(true, nil)), ErrProfileDowngrade)
	pin := &stubPin{settings: fleetcfg.Settings{AgentTargetVersion: "1.5.0"}}
	plat := &stubPlatform{id: "debian"}
	r, err := NewReconciler(pin, plat, &captureEmitter{}, "1.6.0", "phpanel-agent", sourceConfigured)
	require.NoError(t, err)
	require.ErrorIs(t, r.WithProfile(enrolled(true, nil)).Reconcile(t.Context()), ErrProfileDowngrade)
	assert.Empty(t, plat.installs)
}
