package server

import (
	"context"
	"testing"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

func TestAlertService_GetAlerts(t *testing.T) {
	providers := []AlertProvider{
		func() []*agentv1.AlertDetail {
			return []*agentv1.AlertDetail{{
				Id:       "acme-1",
				Severity: agentv1.Severity_SEVERITY_WARNING,
				Source:   "acme",
				Message:  "cert expiring",
			}}
		},
	}
	svc := NewAlertService(providers)

	resp, err := svc.GetAlerts(context.Background(), &agentv1.GetAlertsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(resp.Alerts))
	}
	if resp.Alerts[0].Source != "acme" {
		t.Fatalf("expected source 'acme', got %q", resp.Alerts[0].Source)
	}
	if resp.Alerts[0].Severity != agentv1.Severity_SEVERITY_WARNING {
		t.Fatalf("expected SEVERITY_WARNING, got %v", resp.Alerts[0].Severity)
	}
}

func TestAlertService_Empty(t *testing.T) {
	svc := NewAlertService(nil)
	resp, err := svc.GetAlerts(context.Background(), &agentv1.GetAlertsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Alerts) != 0 {
		t.Fatalf("expected 0 alerts, got %d", len(resp.Alerts))
	}
}
