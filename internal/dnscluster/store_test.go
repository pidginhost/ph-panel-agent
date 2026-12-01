package dnscluster_test

import (
	"bytes"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

const clusterBucket = "dns_cluster"

type storeFixture struct {
	t              *testing.T
	statePath, key string
	db             *state.Store
	enc            *state.Encryptor
	store          *dnscluster.Store
}

func newStoreFixture(t *testing.T) *storeFixture {
	t.Helper()
	dir := t.TempDir()
	f := &storeFixture{t: t, statePath: filepath.Join(dir, "agent.state"), key: filepath.Join(dir, "state.key")}
	f.open()
	t.Cleanup(func() { _ = f.db.Close() })
	return f
}

func (f *storeFixture) open() {
	f.t.Helper()
	db, err := state.Open(f.statePath)
	require.NoError(f.t, err)
	enc, err := state.NewEncryptor(db, state.KeyFiles{StateKey: f.key})
	require.NoError(f.t, err)
	s, err := dnscluster.NewStore(db, enc)
	require.NoError(f.t, err)
	f.db, f.enc, f.store = db, enc, s
}

// reopen simulates a crash and restart: close the database and open it again.
func (f *storeFixture) reopen() {
	f.t.Helper()
	require.NoError(f.t, f.db.Close())
	f.open()
}

func (f *storeFixture) raw(key string) []byte {
	f.t.Helper()
	v, err := f.db.Get(clusterBucket, key)
	require.NoError(f.t, err)
	return v
}

func request(t *testing.T, gen uint64) (*agentv1.ApplyDNSClusterRequest, [32]byte) {
	t.Helper()
	req := canonicalVector()
	req.Generation = gen
	seal(t, req)
	return req, [32]byte(req.Digest)
}

func (f *storeFixture) accept(gen uint64) (*agentv1.ApplyDNSClusterRequest, [32]byte) {
	f.t.Helper()
	req, digest := request(f.t, gen)
	res, err := f.store.Accept(req)
	require.NoError(f.t, err)
	require.Equal(f.t, dnscluster.AcceptNew, res)
	return req, digest
}

func appliedResponse(gen uint64) *agentv1.ApplyDNSClusterResponse {
	return &agentv1.ApplyDNSClusterResponse{
		Generation: gen, State: agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED_WITH_CONFLICTS,
		AppliedZones: 2, ConflictCount: 1,
		Conflicts: []*agentv1.DNSClusterConflict{{Zone: "example.net", Reason: "local tenant primary"}},
	}
}

func TestNewStoreRequiresDependencies(t *testing.T) {
	f := newStoreFixture(t)
	_, err := dnscluster.NewStore(f.db, nil)
	assert.ErrorIs(t, err, dnscluster.ErrNoEncryptor)
	_, err = dnscluster.NewStore(nil, f.enc)
	assert.Error(t, err)
}

func TestStoreFreshNodeIsStandalone(t *testing.T) {
	f := newStoreFixture(t)
	desired, err := f.store.Desired()
	require.NoError(t, err)
	assert.Nil(t, desired)
	gen, digest, err := f.store.HighWater()
	require.NoError(t, err)
	assert.Zero(t, gen)
	assert.Zero(t, digest)
	applied, err := f.store.Applied()
	require.NoError(t, err)
	assert.Zero(t, applied.Generation)
	owned, err := f.store.Owned()
	require.NoError(t, err)
	assert.Equal(t, dnscluster.OwnedObjects{}, owned)
	assert.False(t, f.store.Enrolled())
	assert.False(t, f.store.HasSecondaries())
}

func TestAcceptOrdersGenerations(t *testing.T) {
	f := newStoreFixture(t)
	req, _ := f.accept(5)

	res, err := f.store.Accept(req)
	require.NoError(t, err)
	assert.Equal(t, dnscluster.AcceptRetry, res, "same generation and digest is a retry")

	older, _ := request(t, 4)
	_, err = f.store.Accept(older)
	assert.ErrorIs(t, err, dnscluster.ErrStaleGeneration)

	changed := proto.CloneOf(req)
	changed.LocalAddresses = changed.LocalAddresses[:1]
	seal(t, changed)
	_, err = f.store.Accept(changed)
	assert.ErrorIs(t, err, dnscluster.ErrDigestMismatch)

	desired, err := f.store.Desired()
	require.NoError(t, err)
	assert.True(t, proto.Equal(req, desired), "rejected requests leave desired state alone")

	f.accept(6)
	gen, _, err := f.store.HighWater()
	require.NoError(t, err)
	assert.Equal(t, uint64(6), gen)
}

func TestAcceptRejectsDigestThatDoesNotMatchRequest(t *testing.T) {
	f := newStoreFixture(t)
	req, _ := request(t, 1)
	// A valid digest of other content is refused: Accept recomputes it.
	other := proto.CloneOf(req)
	other.LocalAddresses = other.LocalAddresses[:1]
	_, err := f.store.Accept(other)
	assert.ErrorIs(t, err, dnscluster.ErrInvalidSnapshot)
	req.Digest[0] ^= 1
	_, err = f.store.Accept(req)
	assert.ErrorIs(t, err, dnscluster.ErrInvalidSnapshot)
	_, err = f.store.Accept(&agentv1.ApplyDNSClusterRequest{NodeId: selfID})
	assert.ErrorIs(t, err, dnscluster.ErrInvalidSnapshot, "generation zero")
	gen, _, err := f.store.HighWater()
	require.NoError(t, err)
	assert.Zero(t, gen)
}

func TestAcceptSurvivesReopen(t *testing.T) {
	f := newStoreFixture(t)
	req, _ := f.accept(5)
	f.reopen()

	res, err := f.store.Accept(req)
	require.NoError(t, err)
	assert.Equal(t, dnscluster.AcceptRetry, res)
	older, _ := request(t, 4)
	_, err = f.store.Accept(older)
	assert.ErrorIs(t, err, dnscluster.ErrStaleGeneration)
	desired, err := f.store.Desired()
	require.NoError(t, err)
	assert.True(t, proto.Equal(req, desired))
	assert.True(t, f.store.Enrolled())
}

func TestDesiredIsSealedAtRest(t *testing.T) {
	f := newStoreFixture(t)
	f.accept(1)
	raw := f.raw("desired")
	require.NotEmpty(t, raw)
	for _, secret := range [][]byte{seq(0x00), seq(0x80), seq(0xc0)} {
		assert.False(t, bytes.Contains(raw, secret), "raw desired holds a TSIG secret")
	}
	for _, s := range secretEncodings() {
		assert.False(t, bytes.Contains(raw, []byte(s)))
	}
}

func TestEnrolledOnlyAfterParticipatingSnapshotAndSurvivesWithdrawalAccept(t *testing.T) {
	f := newStoreFixture(t)
	empty := &agentv1.ApplyDNSClusterRequest{Generation: 1, NodeId: selfID}
	seal(t, empty)
	_, err := f.store.Accept(empty)
	require.NoError(t, err)
	assert.False(t, f.store.Enrolled(), "an empty snapshot does not enroll")

	f.accept(2)
	assert.True(t, f.store.Enrolled())

	empty.Generation = 3
	seal(t, empty)
	_, err = f.store.Accept(empty)
	require.NoError(t, err)
	assert.True(t, f.store.Enrolled(), "withdrawal keeps the enrollment marker")
	f.reopen()
	assert.True(t, f.store.Enrolled())
}

// Only a withdrawal that left nothing behind ends the enrollment.
func TestEndEnrollment(t *testing.T) {
	peer := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	for _, tc := range []struct {
		name  string
		owned dnscluster.OwnedObjects
		peers []netip.Addr
		noCSM bool
		ended bool
	}{
		{name: "nothing left", ended: true},
		{name: "owned object", owned: dnscluster.OwnedObjects{ObjectSet: dnscluster.ObjectSet{Objects: []string{"key[phc-x-g1]"}}}},
		{name: "pending zone", owned: dnscluster.OwnedObjects{Pending: dnscluster.ObjectSet{SecondaryZones: []string{"sec.example"}}}},
		{name: "purging zone", owned: dnscluster.OwnedObjects{Purging: []string{"sec.example"}}},
		{name: "listener value", owned: dnscluster.OwnedObjects{Listen: []string{"192.0.2.1@853"}}},
		{name: "owed restart", owned: dnscluster.OwnedObjects{ListenRestart: true}},
		{name: "admitted peer", peers: peer},
		{name: "no csm apply recorded", noCSM: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStoreFixture(t)
			f.accept(1)
			require.NoError(t, f.store.SetOwned(tc.owned))
			if !tc.noCSM {
				require.NoError(t, f.store.SetCSMPeers(tc.peers))
			}
			ended, err := f.store.EndEnrollment()
			require.NoError(t, err)
			assert.Equal(t, tc.ended, ended)
			assert.Equal(t, !tc.ended, f.store.Enrolled())
		})
	}
	t.Run("unreadable records keep it", func(t *testing.T) {
		for _, key := range []string{"owned", "csm_peers"} {
			f := newStoreFixture(t)
			f.accept(1)
			require.NoError(t, f.store.SetCSMPeers(nil))
			require.NoError(t, f.db.Set(clusterBucket, key, []byte("{}")))
			_, err := f.store.EndEnrollment()
			assert.Error(t, err, key)
			assert.True(t, f.store.Enrolled(), key)
		}
	})
}

func TestEnrolledFailsClosedOnCorruptMarker(t *testing.T) {
	f := newStoreFixture(t)
	require.NoError(t, f.db.Set(clusterBucket, "enrolled", []byte("garbage")))
	assert.True(t, f.store.Enrolled())
}

func TestJournalStepsAndZoneCleanup(t *testing.T) {
	f := newStoreFixture(t)
	f.accept(3)

	j, err := f.store.Journal(3)
	require.NoError(t, err)
	assert.Equal(t, dnscluster.JournalRecord{Generation: 3, Step: dnscluster.StepNone}, j)

	require.NoError(t, f.store.MarkStep(3, dnscluster.StepPolicy))
	require.NoError(t, f.store.MarkStep(3, dnscluster.StepFirewall))
	require.NoError(t, f.store.MarkZoneCleanup(3, "example.com"))
	require.NoError(t, f.store.MarkZoneCleanup(3, "example.com"))
	require.NoError(t, f.store.MarkZoneCleanup(3, "example.biz"))
	f.reopen()

	j, err = f.store.Journal(3)
	require.NoError(t, err)
	assert.Equal(t, dnscluster.JournalRecord{Generation: 3, Step: dnscluster.StepFirewall, CleanedZones: []string{"example.biz", "example.com"}}, j)

	assert.ErrorIs(t, f.store.MarkStep(2, dnscluster.StepPolicy), dnscluster.ErrStaleGeneration)
	assert.Error(t, f.store.MarkStep(4, dnscluster.StepPolicy), "an unaccepted generation has no journal")
	assert.Error(t, f.store.MarkStep(3, dnscluster.Step(99)))
	assert.Error(t, f.store.MarkZoneCleanup(3, "Example.com"))
	_, err = f.store.Journal(2)
	assert.ErrorIs(t, err, dnscluster.ErrJournalNotFound)

	f.accept(4)
	j, err = f.store.Journal(4)
	require.NoError(t, err)
	assert.Equal(t, dnscluster.JournalRecord{Generation: 4, Step: dnscluster.StepNone}, j, "a new generation starts a new journal")
}

func TestCorruptStateIsAnError(t *testing.T) {
	for _, key := range []string{"journal", "owned", "applied", "generation_high_water", "result/00000000000000000003"} {
		t.Run(key, func(t *testing.T) {
			f := newStoreFixture(t)
			f.accept(3)
			require.NoError(t, f.db.Set(clusterBucket, key, []byte("{corrupt}")))
			var err error
			switch key {
			case "journal":
				_, err = f.store.Journal(3)
			case "owned":
				_, err = f.store.Owned()
				assert.True(t, f.store.HasSecondaries(), "unreadable ownership keeps secondary monitoring on")
			case "applied":
				_, err = f.store.Applied()
			case "generation_high_water":
				_, _, err = f.store.HighWater()
			default:
				_, err = f.store.Result(3)
			}
			assert.Error(t, err)
			assert.NotErrorIs(t, err, dnscluster.ErrResultNotFound)
		})
	}
	t.Run("desired", func(t *testing.T) {
		f := newStoreFixture(t)
		f.accept(3)
		require.NoError(t, f.db.Set(clusterBucket, "desired", []byte("not sealed by this key")))
		_, err := f.store.Desired()
		assert.Error(t, err)
	})
}

func TestResultsAreGenerationBound(t *testing.T) {
	f := newStoreFixture(t)
	_, digest := f.accept(3)

	_, err := f.store.Result(3)
	assert.ErrorIs(t, err, dnscluster.ErrResultNotFound)

	inProgress := &agentv1.ApplyDNSClusterResponse{Generation: 3, State: agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_IN_PROGRESS}
	require.NoError(t, f.store.SetResult(3, inProgress))
	r, err := f.store.Result(3)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), r.Revision)
	assert.Equal(t, digest, r.Digest)
	assert.True(t, proto.Equal(inProgress, r.Response))

	require.NoError(t, f.store.MarkApplied(3, appliedResponse(3)))
	r, err = f.store.Result(3)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), r.Revision, "a retry advances the revision")
	assert.Equal(t, digest, r.Digest, "never the digest")
	assert.True(t, proto.Equal(appliedResponse(3), r.Response))

	assert.Error(t, f.store.SetResult(3, &agentv1.ApplyDNSClusterResponse{Generation: 4}), "response generation must match")
	assert.ErrorIs(t, f.store.SetResult(2, &agentv1.ApplyDNSClusterResponse{Generation: 2}), dnscluster.ErrStaleGeneration)

	f.accept(4)
	_, err = f.store.Result(3)
	assert.ErrorIs(t, err, dnscluster.ErrResultNotFound, "a superseded result is gone")
	_, err = f.store.Result(9)
	assert.ErrorIs(t, err, dnscluster.ErrResultNotFound)
}

func TestMarkAppliedPersistsSnapshotAndRecord(t *testing.T) {
	f := newStoreFixture(t)
	req, digest := f.accept(3)

	failed := &agentv1.ApplyDNSClusterResponse{Generation: 3, State: agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_FAILED}
	assert.Error(t, f.store.MarkApplied(3, failed), "a failure is not an applied state")
	require.NoError(t, f.store.SetResult(3, failed))
	applied, err := f.store.Applied()
	require.NoError(t, err)
	assert.Zero(t, applied.Generation, "a failed result leaves the applied record alone")

	require.NoError(t, f.store.MarkApplied(3, appliedResponse(3)))
	f.reopen()

	applied, err = f.store.Applied()
	require.NoError(t, err)
	assert.Equal(t, uint64(3), applied.Generation)
	assert.Equal(t, digest, applied.Digest)
	assert.True(t, proto.Equal(appliedResponse(3), applied.Response))
	snap, err := f.store.AppliedSnapshot()
	require.NoError(t, err)
	assert.True(t, proto.Equal(req, snap))
	assert.False(t, bytes.Contains(f.raw("applied_snapshot"), seq(0x00)), "applied snapshot is sealed")
	j, err := f.store.Journal(3)
	require.NoError(t, err)
	assert.Equal(t, dnscluster.StepComplete, j.Step)

	// A newer accepted generation keeps the last applied snapshot.
	f.accept(4)
	applied, err = f.store.Applied()
	require.NoError(t, err)
	assert.Equal(t, uint64(3), applied.Generation)
	snap, err = f.store.AppliedSnapshot()
	require.NoError(t, err)
	assert.Equal(t, uint64(3), snap.Generation)
}

func TestOwnedRoundTripAndPendingSurvivesCrash(t *testing.T) {
	f := newStoreFixture(t)
	// Intent recorded before the Knot commit that creates the objects.
	intent := dnscluster.OwnedObjects{
		ObjectSet: dnscluster.ObjectSet{Objects: []string{"key[phc-00000000000040008000000000000001-g1]"}, PrimaryZones: []string{"example.com"}},
		Pending: dnscluster.ObjectSet{
			Objects:        []string{"template[phc-sec-0000000000004000800000000000000a]", "remote[phc-master-0000000000004000800000000000000a]"},
			SecondaryZones: []string{"example.org", "example.net", "example.net"},
		},
		Purging: []string{"example.biz"},
	}
	require.NoError(t, f.store.SetOwned(intent))
	// The conf commit happened, then the agent crashed before SetOwned.
	f.reopen()

	got, err := f.store.Owned()
	require.NoError(t, err)
	assert.Equal(t, []string{"example.net", "example.org"}, got.Pending.SecondaryZones, "sorted and deduplicated")
	assert.Equal(t, []string{"remote[phc-master-0000000000004000800000000000000a]", "template[phc-sec-0000000000004000800000000000000a]"}, got.Pending.Objects)
	assert.Equal(t, []string{"example.com"}, got.PrimaryZones)
	assert.Equal(t, []string{"example.biz"}, got.Purging)
	assert.True(t, f.store.HasSecondaries(), "pending secondaries count")

	assert.Error(t, f.store.SetOwned(dnscluster.OwnedObjects{ObjectSet: dnscluster.ObjectSet{SecondaryZones: []string{"Example.org"}}}))
	assert.Error(t, f.store.SetOwned(dnscluster.OwnedObjects{ObjectSet: dnscluster.ObjectSet{Objects: []string{""}}}))
	got, err = f.store.Owned()
	require.NoError(t, err)
	assert.Equal(t, []string{"example.biz"}, got.Purging, "a rejected update changes nothing")

	require.NoError(t, f.store.SetOwned(dnscluster.OwnedObjects{}))
	assert.False(t, f.store.HasSecondaries())
	require.NoError(t, f.store.SetOwned(dnscluster.OwnedObjects{ObjectSet: dnscluster.ObjectSet{SecondaryZones: []string{"example.org"}}}))
	assert.True(t, f.store.HasSecondaries())
}

func TestDiscardSecretsKeepsRecoveryState(t *testing.T) {
	f := newStoreFixture(t)
	req, digest := f.accept(3)
	require.NoError(t, f.store.MarkStep(3, dnscluster.StepPolicy))
	require.NoError(t, f.store.MarkApplied(3, appliedResponse(3)))
	require.NoError(t, f.store.MarkZoneCleanup(3, "example.com"))
	owned := dnscluster.OwnedObjects{ObjectSet: dnscluster.ObjectSet{SecondaryZones: []string{"example.net"}}}
	require.NoError(t, f.store.SetOwned(owned))

	require.NoError(t, f.db.Transact(dnscluster.DiscardSecrets))
	f.reopen()

	assert.Nil(t, f.raw("desired"))
	assert.Nil(t, f.raw("applied_snapshot"))
	for _, key := range []string{"applied", "journal", "owned", "enrolled", "generation_high_water", "generation_high_water_digest"} {
		assert.NotNil(t, f.raw(key), key)
	}
	assert.True(t, f.store.Enrolled())
	assert.True(t, f.store.HasSecondaries())
	gen, hwDigest, err := f.store.HighWater()
	require.NoError(t, err)
	assert.Equal(t, uint64(3), gen)
	assert.Equal(t, digest, hwDigest)

	// Issuance and apply fail closed until the panel replays the snapshot.
	_, err = f.store.Desired()
	assert.ErrorIs(t, err, dnscluster.ErrSnapshotMissing)
	_, err = f.store.AppliedSnapshot()
	assert.ErrorIs(t, err, dnscluster.ErrSnapshotMissing)

	// A replay with another digest cannot restore the payload.
	changed := proto.CloneOf(req)
	changed.LocalAddresses = changed.LocalAddresses[:1]
	seal(t, changed)
	_, err = f.store.Accept(changed)
	assert.ErrorIs(t, err, dnscluster.ErrDigestMismatch)
	_, err = f.store.Desired()
	assert.ErrorIs(t, err, dnscluster.ErrSnapshotMissing)

	// The same generation and digest restores desired and applied snapshots.
	res, err := f.store.Accept(req)
	require.NoError(t, err)
	assert.Equal(t, dnscluster.AcceptRetry, res)
	desired, err := f.store.Desired()
	require.NoError(t, err)
	assert.True(t, proto.Equal(req, desired))
	snap, err := f.store.AppliedSnapshot()
	require.NoError(t, err)
	assert.True(t, proto.Equal(req, snap))
	j, err := f.store.Journal(3)
	require.NoError(t, err)
	assert.Equal(t, []string{"example.com"}, j.CleanedZones, "replay keeps the journal")
	got, err := f.store.Owned()
	require.NoError(t, err)
	assert.Equal(t, owned, got)
}

func TestDiscardSecretsOnNewerReplayDoesNotRestoreOldAppliedSnapshot(t *testing.T) {
	f := newStoreFixture(t)
	f.accept(3)
	require.NoError(t, f.store.MarkApplied(3, appliedResponse(3)))
	f.accept(4)
	require.NoError(t, f.db.Transact(dnscluster.DiscardSecrets))

	req, _ := request(t, 4)
	res, err := f.store.Accept(req)
	require.NoError(t, err)
	assert.Equal(t, dnscluster.AcceptRetry, res)
	_, err = f.store.Desired()
	require.NoError(t, err)
	_, err = f.store.AppliedSnapshot()
	assert.True(t, errors.Is(err, dnscluster.ErrSnapshotMissing), "generation 3 cannot be rebuilt from generation 4")
}

func TestFreshStoreRejectsUnacceptedGenerationZero(t *testing.T) {
	for name, write := range map[string]func(*dnscluster.Store) error{
		"result":     func(s *dnscluster.Store) error { return s.SetResult(0, &agentv1.ApplyDNSClusterResponse{}) },
		"nil result": func(s *dnscluster.Store) error { return s.SetResult(0, nil) },
		"step":       func(s *dnscluster.Store) error { return s.MarkStep(0, dnscluster.StepPolicy) },
		"cleanup":    func(s *dnscluster.Store) error { return s.MarkZoneCleanup(0, "example.com") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newStoreFixture(t)
			require.Error(t, write(f.store))
			assert.Nil(t, f.raw("journal"))
			assert.Nil(t, f.raw("result/00000000000000000000"))
			gen, _, err := f.store.HighWater()
			require.NoError(t, err)
			assert.Zero(t, gen)
		})
	}
}

func TestSetResultRefusesAppliedStates(t *testing.T) {
	f := newStoreFixture(t)
	f.accept(3)
	for _, st := range []agentv1.DNSClusterApplyState{
		agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED,
		agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED_WITH_CONFLICTS,
	} {
		assert.Error(t, f.store.SetResult(3, &agentv1.ApplyDNSClusterResponse{Generation: 3, State: st}), st.String())
	}
	_, err := f.store.Result(3)
	assert.ErrorIs(t, err, dnscluster.ErrResultNotFound, "only MarkApplied records an applied result")
	applied, err := f.store.Applied()
	require.NoError(t, err)
	assert.Zero(t, applied.Generation)
}

func TestEmptyOwnershipAndJournalRecordsAreCorrupt(t *testing.T) {
	for _, key := range []string{"owned", "journal"} {
		for _, raw := range []string{"null", "{}", `{"objects":["key[phc-x]"]}`} {
			t.Run(key+"/"+raw, func(t *testing.T) {
				f := newStoreFixture(t)
				f.accept(3)
				require.NoError(t, f.db.Set(clusterBucket, key, []byte(raw)))
				var err error
				if key == "owned" {
					_, err = f.store.Owned()
					assert.True(t, f.store.HasSecondaries())
				} else {
					_, err = f.store.Journal(3)
					assert.Error(t, f.store.MarkStep(3, dnscluster.StepPolicy))
				}
				assert.Error(t, err, "a record without its version is not an empty inventory")
			})
		}
	}
}

func TestReadEnrolledWithoutEncryptor(t *testing.T) {
	f := newStoreFixture(t)
	enrolled, err := dnscluster.ReadEnrolled(f.db)
	require.NoError(t, err)
	assert.False(t, enrolled)

	f.accept(1)
	enrolled, err = dnscluster.ReadEnrolled(f.db)
	require.NoError(t, err)
	assert.True(t, enrolled)

	require.NoError(t, f.db.Set(clusterBucket, "enrolled", []byte("garbage")))
	_, err = dnscluster.ReadEnrolled(f.db)
	assert.Error(t, err, "an unreadable marker is not a never-enrolled node")
	_, err = dnscluster.ReadEnrolled(nil)
	assert.Error(t, err)
}

func TestOwnedRecordsListenerValues(t *testing.T) {
	f := newStoreFixture(t)
	require.NoError(t, f.store.SetOwned(dnscluster.OwnedObjects{Listen: []string{"2001:db8::1@853", "192.0.2.1@853", "192.0.2.1@853"}}))
	f.reopen()
	got, err := f.store.Owned()
	require.NoError(t, err)
	assert.Equal(t, []string{"192.0.2.1@853", "2001:db8::1@853"}, got.Listen)
	assert.Error(t, f.store.SetOwned(dnscluster.OwnedObjects{Listen: []string{"192.0.2.1@853 192.0.2.2@853"}}))
	assert.Error(t, f.store.SetOwned(dnscluster.OwnedObjects{Listen: []string{""}}))
}

func TestCSMPeersRecord(t *testing.T) {
	f := newStoreFixture(t)
	got, err := f.store.CSMPeers()
	require.NoError(t, err)
	assert.Nil(t, got, "no CSM apply recorded yet")

	a, b := netip.MustParseAddr("2001:db8::a"), netip.MustParseAddr("192.0.2.10")
	require.NoError(t, f.store.SetCSMPeers([]netip.Addr{a, b, b}))
	require.NoError(t, f.db.Transact(dnscluster.DiscardSecrets))
	f.reopen()
	got, err = f.store.CSMPeers()
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{b, a}, got, "sorted, deduplicated, kept across a secrets reset")

	require.NoError(t, f.store.SetCSMPeers(nil))
	got, err = f.store.CSMPeers()
	require.NoError(t, err)
	assert.Empty(t, got)

	for _, raw := range []string{"{}", "null", `{"version":1,"peers":["not an address"]}`} {
		require.NoError(t, f.db.Set(clusterBucket, "csm_peers", []byte(raw)))
		_, err = f.store.CSMPeers()
		assert.Error(t, err, raw)
	}
}
