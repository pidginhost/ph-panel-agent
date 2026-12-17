package orchestrator

import (
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
)

func TestStaticCanonicalNameAcrossUpgrade(t *testing.T) {
	site := new(agentv1.StaticSite)
	wire := protowire.AppendVarint(protowire.AppendTag(nil, 17, protowire.VarintType), 1)
	wire = protowire.AppendString(protowire.AppendTag(wire, 5, protowire.BytesType), "www.example.org")
	require.NoError(t, proto.Unmarshal(wire, site))
	d := &agentv1.Domain{Name: "example.org", Aliases: []string{"www.example.org"}, StaticSite: site}
	info := func() string {
		return new(Orchestrator).toTenantInfo(&agentv1.Tenant{Domains: []*agentv1.Domain{d}}).Domains[0].CanonicalName
	}
	require.Equal(t, "www.example.org", info())
	d.CanonicalName = d.Name
	require.Equal(t, d.Name, info())
	d.CanonicalName = ""
	d.StaticSite = &agentv1.StaticSite{}
	require.Empty(t, info())
	d.StaticSite = nil
	require.Empty(t, info())
}
