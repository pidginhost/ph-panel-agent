package metrics

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestCollector_EmitsMetrics(t *testing.T) {
	c := NewCollector("agent-1", "host1", "linux", "v1.0.0")
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)

	count := testutil.CollectAndCount(c)
	if count < 4 {
		t.Fatalf("expected at least 4 metrics, got %d", count)
	}
}

func TestCollector_AgentInfo(t *testing.T) {
	c := NewCollector("agent-1", "host1", "linux", "v1.0.0")
	val := testutil.ToFloat64(c.agentInfo)
	if val != 1 {
		t.Fatalf("expected agent_info=1, got %f", val)
	}
}
