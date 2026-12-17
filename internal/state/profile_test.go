package state

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNodeProfile(t *testing.T) {
	store := newTestStore(t)
	read := func() string {
		t.Helper()
		profile, err := store.NodeProfile()
		require.NoError(t, err)
		return profile
	}
	assert.Empty(t, read(), "a node from before profiles has no entry")

	require.NoError(t, store.SetNodeProfile("static"))
	assert.Equal(t, "static", read())

	require.NoError(t, store.SetNodeProfile(""))
	assert.Empty(t, read())
	raw, err := store.Get("node_profile", "current")
	require.NoError(t, err)
	assert.Nil(t, raw, "back to a node without an entry")
}
