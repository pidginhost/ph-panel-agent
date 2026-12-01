package server

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func TestSyncState_ReplacesUnknownNodeFields(t *testing.T) {
	unknown := func(value string) []byte {
		return protowire.AppendString(protowire.AppendTag(nil, 100, protowire.BytesType), value)
	}
	for _, tc := range []struct {
		name string
		old  []byte
		next []byte
	}{
		{"add", nil, unknown("new")},
		{"replace", unknown("old"), unknown("new")},
		{"remove", unknown("old"), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, store.Close()) })
			orch := orchestrator.New(provisioner.NewRegistry(), "/home", false, false, false)
			svc := newProvisioningService(orch, store, nil)
			current := &agentv1.DesiredState{NodeId: "node-1"}
			current.ProtoReflect().SetUnknown(tc.old)
			require.NoError(t, orchestrator.SaveDesiredState(store, current))

			// Simulate a newer panel schema without changing generated code.
			desired := &agentv1.DesiredState{NodeId: "node-1"}
			desired.ProtoReflect().SetUnknown(tc.next)
			res, err := svc.SyncState(context.Background(), desired)
			require.NoError(t, err)
			require.True(t, res.Success)

			got, err := orchestrator.LoadDesiredState(store)
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, tc.next, []byte(got.ProtoReflect().GetUnknown()),
				"a full sync must replace node fields, including unknown protobuf fields")
		})
	}
}
