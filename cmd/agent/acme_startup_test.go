package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/acme"
	"github.com/pidginhost/phpanel-server-agent/internal/acme/solver"
	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func TestStartDNSAndRenewalCleansChallengesAfterRolesLoad(t *testing.T) {
	for _, secondary := range []bool{false, true} {
		t.Run(map[bool]string{false: "primary", true: "secondary"}[secondary], func(t *testing.T) {
			db := openStateDB(t, []byte("1"))
			enc, err := state.NewEncryptor(db, state.KeyFiles{StateKey: filepath.Join(t.TempDir(), "state.key")})
			require.NoError(t, err)
			st, err := dnscluster.NewStore(db, enc)
			require.NoError(t, err)
			owned := dnscluster.OwnedObjects{}
			if secondary {
				owned.SecondaryZones = []string{"example.com"}
			}
			require.NoError(t, st.SetOwned(owned))
			ref := newClusterApplierRef(db)
			pending := solver.NewPendingChallenges(db)
			require.NoError(t, pending.Add("_acme-challenge.example.com.", "left-behind"))
			exec := platform.NewMockExecutor()
			removed := false
			exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
				switch args[0] {
				case "zone-read":
					return platform.CmdResult{Stdout: "[example.com.] _acme-challenge.example.com. 5 TXT \"left-behind\""}, nil
				case "zone-unset":
					removed = true
				}
				return platform.CmdResult{}, nil
			})
			k := solver.NewKnot(exec).WithPendingChallenges(pending).WithZoneRoles(ref)
			started := false
			err = startDNSAndRenewal(t.Context(), func() error {
				a := dnscluster.NewApplier(st, nil, nil, nil, nil, nil, nil, "", nil)
				ref.set(a)
				return a.Resume(t.Context())
			}, func(func(context.Context)) {
				started = true
				left, err := pending.List()
				require.NoError(t, err)
				assert.Empty(t, left, "cleanup finishes before renewal can issue")
				assert.Equal(t, !secondary, removed, "only primary records are writable")
			}, acme.NewRenewer(acme.RenewerConfig{}), k)
			require.NoError(t, err)
			assert.True(t, started)
		})
	}
}

func TestStartDNSAndRenewalStopsOnClusterStartupFailure(t *testing.T) {
	err := startDNSAndRenewal(t.Context(), func() error { return assert.AnError },
		func(func(context.Context)) { t.Fatal("renewal started after startup failed") },
		acme.NewRenewer(acme.RenewerConfig{}), nil)
	require.ErrorIs(t, err, assert.AnError)
}
