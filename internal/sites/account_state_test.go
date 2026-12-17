package sites

import (
	"context"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

func (w *fakeWeb) LoadedAccount(id string) map[string]bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.loaded[id]
}

func TestAccountState(t *testing.T) {
	n := newNode(t)
	n.svc.diskLimitMB = func(_ context.Context, username string) (uint64, error) {
		if username != "alice" {
			return 0, assert.AnError
		}
		return 42, nil
	}
	read := func(id string) *agentv1.GetAccountStateResponse {
		t.Helper()
		got, err := n.client.GetAccountState(t.Context(), &agentv1.GetAccountStateRequest{TenantId: id})
		require.NoError(t, err)
		return got
	}
	assert.False(t, read("missing").Present)
	_, err := n.client.GetAccountState(t.Context(), &agentv1.GetAccountStateRequest{TenantId: bob})
	assert.Equal(t, codes.Unavailable, status.Code(err))
	observed := read(alice)
	assert.True(t, observed.Present)
	assert.EqualValues(t, 42, observed.DiskLimitMb)
	assert.False(t, observed.Serving)
	assert.False(t, observed.Suspended)
	n.change(alice, func(a *agentv1.Tenant) { a.Status = "suspended" })
	loaded := func(domains map[string]bool) {
		n.web.mu.Lock()
		defer n.web.mu.Unlock()
		n.web.loaded = map[string]map[string]bool{alice: domains}
	}
	loaded(map[string]bool{"example.com": false, "second.example": false})
	observed = read(alice)
	assert.False(t, observed.Suspended, "a failed reload leaves the active vhosts")
	assert.True(t, observed.Serving)
	assert.Equal(t, []string{"example.com", "second.example"}, observed.Sites)
	loaded(map[string]bool{"example.com": true, "second.example": false})
	observed = read(alice)
	assert.False(t, observed.Serving)
	assert.False(t, observed.Suspended)
	loaded(map[string]bool{"example.com": true, "second.example": true})
	observed = read(alice)
	assert.True(t, observed.Suspended, "a later certificate error cannot undo a loaded suspension")
	assert.False(t, observed.Serving)
	loaded(nil)
	n.change(alice, func(a *agentv1.Tenant) { a.Domains = nil })
	assert.True(t, read(alice).Suspended)
	n.change(alice, func(a *agentv1.Tenant) { a.Status = "active" })
	assert.True(t, read(alice).Serving)
	n.change(alice, func(a *agentv1.Tenant) { a.Status = "removing" })
	assert.False(t, read(alice).Serving)
	delete(n.ids, "alice")
	assert.True(t, read(alice).Present, "home is left")
	require.NoError(t, os.Remove(n.home("alice")))
	assert.False(t, read(alice).Present)
	n.ids["alice"] = 1001
	assert.True(t, read(alice).Present, "user is left")
	require.NoError(t, n.store.SaveTenantIdentity(state.TenantIdentity{TenantID: alice, Username: "alice", UID: 1001, GID: 1001, HomeDir: n.home("alice")}))
	n.ids["alice"] = 1004
	require.NoError(t, os.Mkdir(n.home("alice"), 0755))
	assert.False(t, read(alice).Present, "unrelated user and home under the old username")
	n.save(&agentv1.Tenant{Id: "other", Username: "alice"})
	assert.False(t, read(alice).Present, "a new owner of the name is not the old account")
}
