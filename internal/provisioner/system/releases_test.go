package system_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner/system"
	"github.com/pidginhost/ph-panel-agent/internal/quota"
)

type fakeReleases struct {
	exists  bool
	broken  error
	looked  int
	ensured []string
}

func (f *fakeReleases) Exists(_ context.Context, _ string, t quota.TenantRef) (bool, error) {
	f.looked++
	if t.UID != 1000 || t.GID != 1000 {
		return false, errors.New("not the resolved account")
	}
	return f.exists, f.broken
}

func (f *fakeReleases) Ensure(_ context.Context, id string, _ quota.TenantRef, _, _ uint64) (bool, error) {
	f.ensured = append(f.ensured, id)
	return true, f.broken
}

func (f *fakeReleases) Remove(context.Context, string, quota.TenantRef, bool) error { return nil }

func TestEnsureSkipsNewAccounts(t *testing.T) {
	keep := func(n int) *int { return &n }
	broken := errors.New("expected a dedicated ext4 release mount")
	for _, tc := range []struct {
		name      string
		revisions *int
		store     fakeReleases
		ensured   bool
		fails     bool
	}{
		{name: "new account with revisions", revisions: keep(5)},
		{name: "new account without revisions", revisions: keep(0)},
		{name: "account on the volume", revisions: keep(5), store: fakeReleases{exists: true}, ensured: true},
		{name: "account on the volume, revisions off", revisions: keep(0), store: fakeReleases{exists: true}, ensured: true},
		{name: "older panel", ensured: true},
		{name: "broken mount", revisions: keep(5), store: fakeReleases{broken: broken}, fails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := tc.store
			p := system.New(&mockPlatform{absentBeforeCreate: true}, "/home", &fakeQuota{}).WithReleaseStoreForTest(&store)
			tenant := newTenant()
			tenant.Revisions = tc.revisions
			result, err := p.Provision(t.Context(), tenant)
			if tc.fails {
				require.ErrorIs(t, err, broken)
				assert.Empty(t, store.ensured)
				return
			}
			require.NoError(t, err)
			if tc.ensured {
				assert.Equal(t, []string{"t1"}, store.ensured)
				assert.Contains(t, result.Messages, "static release quota applied")
			} else {
				assert.Empty(t, store.ensured)
				assert.NotContains(t, result.Messages, "static release quota applied")
			}
			if tc.revisions == nil {
				assert.Zero(t, store.looked, "exactly as before")
			}
		})
	}
}
