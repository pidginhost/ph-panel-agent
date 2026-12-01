package server

import (
	"context"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

type eventService struct {
	agentv1.UnimplementedEventServiceServer
	queue *state.Queue
}

// NewEventService creates a new EventServiceServer backed by the given queue.
func NewEventService(queue *state.Queue) agentv1.EventServiceServer {
	return &eventService{queue: queue}
}

func (s *eventService) GetEvents(_ context.Context, req *agentv1.GetEventsRequest) (*agentv1.GetEventsResponse, error) {
	n := int(req.MaxEvents)
	if n <= 0 {
		n = 1000
	}
	events, err := s.queue.Peek(n)
	if err != nil {
		return nil, err
	}
	var protoEvents []*agentv1.Event
	for _, e := range events {
		protoEvents = append(protoEvents, &agentv1.Event{
			Id:        e.ID,
			Type:      e.Type,
			Payload:   e.Payload,
			Timestamp: timestamppb.New(e.Timestamp),
		})
	}
	return &agentv1.GetEventsResponse{Events: protoEvents}, nil
}

func (s *eventService) AckEvents(_ context.Context, req *agentv1.AckEventsRequest) (*agentv1.AckEventsResponse, error) {
	for _, id := range req.EventIds {
		if err := s.queue.Ack(id); err != nil {
			return nil, err
		}
	}
	return &agentv1.AckEventsResponse{}, nil
}
