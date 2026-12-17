package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/apps"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
)

type recordingPurger struct {
	calls   []purgeCall
	removed int
	err     error
}

type purgeCall struct {
	username      string
	domains, urls []string
}

func (r *recordingPurger) PurgePageCache(_ context.Context, username string, domains, urls []string) (int, error) {
	r.calls = append(r.calls, purgeCall{username, domains, urls})
	return r.removed, r.err
}

func TestCacheServicePurgesTheTenantsCache(t *testing.T) {
	store := seedDesiredState(t, "t1", "alice")
	purger := &recordingPurger{removed: 7}
	svc := NewCacheService(store, purger)

	resp, err := svc.PurgePageCache(context.Background(), &agentv1.PurgePageCacheRequest{
		TenantId: "t1", Domains: []string{"example.com"}, Urls: []string{"https://example.com/a"},
	})
	require.NoError(t, err)
	assert.Equal(t, uint32(7), resp.GetRemoved())
	assert.Equal(t, []purgeCall{{"alice", []string{"example.com"}, []string{"https://example.com/a"}}}, purger.calls)
}

func TestCacheServiceRefusals(t *testing.T) {
	store := seedDesiredState(t, "t1", "alice")
	many := make([]string, maxPurgeTargets+1)
	for i := range many {
		many[i] = "example.com"
	}
	for name, tt := range map[string]struct {
		req  *agentv1.PurgePageCacheRequest
		err  error
		code codes.Code
	}{
		"no tenant":      {req: &agentv1.PurgePageCacheRequest{}, code: codes.InvalidArgument},
		"unknown tenant": {req: &agentv1.PurgePageCacheRequest{TenantId: "t2"}, code: codes.NotFound},
		"too many hosts": {req: &agentv1.PurgePageCacheRequest{TenantId: "t1", Domains: many}, code: codes.InvalidArgument},
		"too many urls":  {req: &agentv1.PurgePageCacheRequest{TenantId: "t1", Urls: many}, code: codes.InvalidArgument},
		"bad target":     {req: &agentv1.PurgePageCacheRequest{TenantId: "t1"}, err: nginx.ErrInvalidPurge, code: codes.InvalidArgument},
		"purge failed":   {req: &agentv1.PurgePageCacheRequest{TenantId: "t1"}, err: errors.New("disk"), code: codes.Internal},
	} {
		t.Run(name, func(t *testing.T) {
			svc := NewCacheService(store, &recordingPurger{err: tt.err})
			_, err := svc.PurgePageCache(context.Background(), tt.req)
			assert.Equal(t, tt.code, status.Code(err))
		})
	}
}

// A WordPress update empties the account's page cache, so visitors do not
// keep pages the old code rendered; a failed update leaves it alone.
func TestUpdateWordPressPurgesPageCache(t *testing.T) {
	floor, err := platform.HostTenantIDFloor()
	require.NoError(t, err)
	for name, updateErr := range map[string]error{"success": nil, "failure": errors.New("wp-cli failed")} {
		t.Run(name, func(t *testing.T) {
			homeBase := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(homeBase, "alice", "public_html"), 0o755))
			store := seedDesiredState(t, "t1", "alice")
			svc := newAppInstallerService(store, lookupPlatform{uid: floor.UID, gid: floor.GID}, homeBase)
			svc.wpUpdate = func(context.Context, apps.UpdateRequest) (*apps.UpdateResult, error) {
				return &apps.UpdateResult{}, updateErr
			}
			purger := &recordingPurger{}
			svc.pageCache = purger

			resp, err := svc.UpdateWordPress(context.Background(), &agentv1.UpdateWordPressRequest{TenantId: "t1"})
			require.NoError(t, err)
			assert.Equal(t, updateErr == nil, resp.GetSuccess())
			if updateErr != nil {
				assert.Empty(t, purger.calls)
				return
			}
			assert.Equal(t, []purgeCall{{username: "alice"}}, purger.calls)
		})
	}
}

func TestCacheServiceCancelledWhileTenantBusy(t *testing.T) {
	store := seedDesiredState(t, "t1", "alice")
	unlock, err := store.TenantLocks().Lock(t.Context(), "t1")
	require.NoError(t, err)
	defer unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	purger := &recordingPurger{}
	_, err = NewCacheService(store, purger).PurgePageCache(ctx, &agentv1.PurgePageCacheRequest{TenantId: "t1"})
	assert.Equal(t, codes.DeadlineExceeded, status.Code(err))
	assert.Empty(t, purger.calls)
}

func TestUpdateWordPressReportsPurgeFailure(t *testing.T) {
	floor, err := platform.HostTenantIDFloor()
	require.NoError(t, err)
	svc := newAppInstallerService(seedDesiredState(t, "t1", "alice"), lookupPlatform{uid: floor.UID, gid: floor.GID}, t.TempDir())
	svc.wpUpdate = func(context.Context, apps.UpdateRequest) (*apps.UpdateResult, error) {
		return &apps.UpdateResult{Message: "Updated"}, nil
	}
	svc.pageCache = &recordingPurger{err: errors.New("disk")}
	resp, err := svc.UpdateWordPress(t.Context(), &agentv1.UpdateWordPressRequest{TenantId: "t1"})
	require.NoError(t, err)
	assert.True(t, resp.Success)
	assert.Contains(t, resp.Message, "Updated")
	assert.Contains(t, resp.Message, "purge")
	assert.NotContains(t, resp.Message, "disk")
}
