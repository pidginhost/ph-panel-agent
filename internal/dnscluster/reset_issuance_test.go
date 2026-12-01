package dnscluster

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// After reset-state-key discards the sealed snapshots, an enrolled node must
// not issue through local Knot (PublisherAddrs fails) until the panel
// replays the same generation, which restores the payload.
func TestIssuanceWaitsAfterStateKeyResetUntilReplay(t *testing.T) {
	f := newFixture(t)
	req := snapReq(t, 1)
	require.Equal(t, stApplied, f.apply(req).GetState())
	require.NoError(t, f.db.Transact(DiscardSecrets))

	f.newApplier() // agent restart after the reset
	require.Error(t, f.a.Resume(context.Background()))
	f.waitIdle()
	_, _, _, err := f.a.PublisherAddrs()
	require.Error(t, err, "issuance stays refused")
	f.a.verifyNow()
	f.waitIdle()
	_, _, _, err = f.a.PublisherAddrs()
	require.Error(t, err, "periodic verification cannot clear it")

	require.Equal(t, stApplied, f.apply(req).GetState())
	gen, addrs, clustered, err := f.a.PublisherAddrs()
	require.NoError(t, err)
	assert.Equal(t, uint64(1), gen)
	assert.True(t, clustered)
	assert.NotEmpty(t, addrs)
}
