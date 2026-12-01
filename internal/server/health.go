package server

import (
	"context"
	"time"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

type healthService struct {
	agentv1.UnimplementedHealthServiceServer
	info      Info
	startTime time.Time
}

func newHealthService(info Info) *healthService {
	return &healthService{info: info, startTime: time.Now()}
}

func (h *healthService) Check(_ context.Context, _ *agentv1.HealthCheckRequest) (*agentv1.HealthCheckResponse, error) {
	return &agentv1.HealthCheckResponse{
		Status: agentv1.HealthCheckResponse_SERVING,
	}, nil
}

func (h *healthService) ServerStatus(_ context.Context, _ *agentv1.ServerStatusRequest) (*agentv1.ServerStatusResponse, error) {
	return &agentv1.ServerStatusResponse{
		AgentId:       h.info.AgentID,
		Hostname:      h.info.Hostname,
		Os:            h.info.OS,
		UptimeSeconds: uint64(time.Since(h.startTime).Seconds()),
	}, nil
}
