package orchestrator

import (
	"testing"

	"github.com/stretchr/testify/assert"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func TestRemovedForwardersIdentifyDestination(t *testing.T) {
	current := &agentv1.Tenant{Forwarders: []*agentv1.EmailForwarder{
		{Source: "Sales@Example.com", Destination: "first@example.com"},
		{Source: "sales@example.com", Destination: "second@example.com"},
	}}
	desired := &agentv1.Tenant{Forwarders: []*agentv1.EmailForwarder{
		{Source: "sales@example.com", Destination: "first@example.com"},
	}}
	got := (&Orchestrator{}).computeRemovedForwarders(current, desired)
	assert.Equal(t, []provisioner.EmailForwarderInfo{{Source: "sales@example.com", Destination: "second@example.com"}}, got)
}
