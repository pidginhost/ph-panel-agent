package reconciler_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
	"github.com/pidginhost/ph-panel-agent/internal/reconciler"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

func TestReconcileSharedAppGrants(t *testing.T) {
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	name := db.SharedDatabaseName(id)
	for _, tc := range []struct {
		name, rows        string
		conflict, changed bool
	}{
		{"both legacy grants", name + "\nperformance_schema\n", false, true},
		{"converged", "", false, false},
		{"foreign claim", name + "\n", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
				require.NoError(t, err)
				defer store.Close()
				tenants := []*agentv1.Tenant{{Id: id, Username: "alice", Status: "active"}}
				if tc.conflict {
					tenants = append(tenants, &agentv1.Tenant{Id: "other", Username: "bob", Databases: []*agentv1.Database{{Engine: "mysql", Name: name}}})
				}
				require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: tenants}))
				require.NoError(t, store.Set("shared_db", id, []byte("opaque")))
				mock := platform.NewMockExecutor()
				mock.Register("mariadb", platform.CmdResult{Stdout: tc.rows}, nil)
				reg := provisioner.NewRegistry()
				reg.Register(db.NewProvisioner(map[string]platform.Executor{"mariadb": mock}))
				events := &captureEmitter{}
				r, err := reconciler.New(orchestrator.New(reg, "/home", false, false, false), store, time.Hour, events)
				require.NoError(t, err)
				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan struct{})
				go func() { defer close(done); r.Run(ctx) }()
				synctest.Wait()
				cancel()
				<-done
				if tc.conflict {
					assert.Empty(t, mock.History())
					require.NotEmpty(t, events.snapshot())
					assert.Equal(t, "reconcile_failed", events.snapshot()[0].Type)
					return
				}
				require.NotEmpty(t, mock.History())
				assert.Contains(t, strings.Join(mock.History()[0].Args, " "), "FROM mysql.db")
				if !tc.changed {
					assert.Len(t, mock.History(), 1)
					assert.Empty(t, events.snapshot())
					return
				}
				require.Len(t, mock.History(), 2)
				sql := mock.History()[1].Stdin
				assert.Contains(t, sql, "GRANT ALL PRIVILEGES ON `shared\\_0123456789ab`.*")
				assert.Contains(t, sql, "REVOKE ALL PRIVILEGES ON `"+name+"`.*")
				assert.Contains(t, sql, "REVOKE SELECT ON `performance_schema`.*")
				assert.NotContains(t, sql, "CREATE")
				assert.NotContains(t, sql, "ALTER")
				require.Len(t, events.snapshot(), 1)
				assert.Equal(t, "drift_fixed", events.snapshot()[0].Type)
			})
		})
	}
}
