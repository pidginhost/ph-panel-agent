package server

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

func TestForwarderChangesPreserveOtherDestinations(t *testing.T) {
	for _, source := range []string{"sales@example.com", "@example.com"} {
		t.Run(source, func(t *testing.T) {
			first := &agentv1.EmailForwarder{Source: source, Destination: "first@example.com"}
			second := &agentv1.EmailForwarder{Source: source, Destination: "Second@example.com"}
			other := &agentv1.EmailForwarder{Source: "other@example.com", Destination: "other@example.com"}
			for _, tc := range []struct {
				name    string
				typeOf  agentv1.ChangeType
				payload *agentv1.EmailForwarder
				want    []*agentv1.EmailForwarder
				wantErr string
			}{
				{name: "create another destination", typeOf: agentv1.ChangeType_CREATE,
					payload: &agentv1.EmailForwarder{Source: source, Destination: "third@example.com"},
					want:    []*agentv1.EmailForwarder{first, second, other, {Source: source, Destination: "third@example.com"}}},
				{name: "create duplicate pair", typeOf: agentv1.ChangeType_CREATE, payload: second, want: []*agentv1.EmailForwarder{first, second, other}},
				{name: "delete second destination", typeOf: agentv1.ChangeType_DELETE, payload: second, want: []*agentv1.EmailForwarder{first, other}},
				{name: "unknown destination", typeOf: agentv1.ChangeType_DELETE,
					payload: &agentv1.EmailForwarder{Source: source, Destination: "unknown@example.com"}, wantErr: "not found"},
				{name: "destination case is significant", typeOf: agentv1.ChangeType_DELETE,
					payload: &agentv1.EmailForwarder{Source: source, Destination: "second@example.com"}, wantErr: "not found"},
				{name: "source-wide orphan deletion", typeOf: agentv1.ChangeType_DELETE,
					payload: &agentv1.EmailForwarder{Source: source}, want: []*agentv1.EmailForwarder{other}},
				{name: "ambiguous update", typeOf: agentv1.ChangeType_UPDATE,
					payload: &agentv1.EmailForwarder{Source: source, Destination: "new@example.com"}, wantErr: "ambiguous"},
				{name: "update existing pair", typeOf: agentv1.ChangeType_UPDATE, payload: second, want: []*agentv1.EmailForwarder{first, second, other}},
				{name: "nil payload", typeOf: agentv1.ChangeType_DELETE, wantErr: "payload"},
				{name: "missing source", typeOf: agentv1.ChangeType_DELETE, payload: &agentv1.EmailForwarder{}, wantErr: "source"},
				{name: "missing destination on create", typeOf: agentv1.ChangeType_CREATE, payload: &agentv1.EmailForwarder{Source: source}, wantErr: "destination"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					tenant := &agentv1.Tenant{Forwarders: []*agentv1.EmailForwarder{first, second, other}}
					before := proto.Clone(tenant).(*agentv1.Tenant)
					err := applyForwarderChange(tenant, tc.typeOf, tc.payload)
					if tc.wantErr != "" {
						require.ErrorContains(t, err, tc.wantErr)
						assert.True(t, proto.Equal(before, tenant), "rejected change must leave all destinations intact")
						return
					}
					require.NoError(t, err)
					assert.True(t, proto.Equal(&agentv1.Tenant{Forwarders: tc.want}, tenant), "got %v", tenant.Forwarders)
				})
			}
		})
	}
}

func TestTenantCreateMergesForwarderPairs(t *testing.T) {
	first := &agentv1.EmailForwarder{Source: "Sales@Example.com", Destination: "first@example.com"}
	second := &agentv1.EmailForwarder{Source: "sales@example.com", Destination: "second@example.com"}
	tenant := &agentv1.Tenant{Forwarders: []*agentv1.EmailForwarder{first}}
	mergeTenantFromCreate(tenant, &agentv1.Tenant{Forwarders: []*agentv1.EmailForwarder{
		{Source: "sales@example.com", Destination: "first@example.com"}, second,
	}})
	require.Len(t, tenant.Forwarders, 2)
	assert.True(t, proto.Equal(first, tenant.Forwarders[0]))
	assert.True(t, proto.Equal(second, tenant.Forwarders[1]))
}

func TestForwarderDeleteMatchesCanonicalSource(t *testing.T) {
	tenant := &agentv1.Tenant{Forwarders: []*agentv1.EmailForwarder{
		{Source: "Sales@Example.com", Destination: "first@example.com"},
		{Source: "sales@example.com", Destination: "second@example.com"},
	}}
	require.NoError(t, applyForwarderChange(tenant, agentv1.ChangeType_DELETE,
		&agentv1.EmailForwarder{Source: "sales@example.com", Destination: "first@example.com"}))
	require.Len(t, tenant.Forwarders, 1)
	assert.Equal(t, "second@example.com", tenant.Forwarders[0].Destination)
}
