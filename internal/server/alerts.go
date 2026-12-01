package server

import (
	"context"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

// AlertProvider supplies alerts using the new AlertDetail proto type.
type AlertProvider func() []*agentv1.AlertDetail

type alertService struct {
	agentv1.UnimplementedAlertServiceServer
	providers []AlertProvider
}

// NewAlertService creates a new AlertServiceServer with the given providers.
func NewAlertService(providers []AlertProvider) agentv1.AlertServiceServer {
	return &alertService{providers: providers}
}

func (s *alertService) GetAlerts(_ context.Context, _ *agentv1.GetAlertsRequest) (*agentv1.GetAlertsResponse, error) {
	var all []*agentv1.AlertDetail
	for _, p := range s.providers {
		all = append(all, p()...)
	}
	return &agentv1.GetAlertsResponse{Alerts: all}, nil
}
