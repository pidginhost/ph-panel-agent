package draftimap

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/dav/store"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func TestRefIndexReaderRejectsMissingPath(t *testing.T) {
	id, paths := newTestIdentity(t)
	paths.DraftBlobRefsFile = ""
	r := NewRefIndexReader(func(state.TenantIdentity) (store.Paths, error) { return paths, nil })
	refs, err := r.ReferencedBlobs(context.Background(), id)
	require.Error(t, err)
	assert.Nil(t, refs, "unresolved paths cannot prove there are no references")
}
