package server

import (
	"context"
	"sync/atomic"

	"google.golang.org/grpc/stats"
)

type bootstrapSessionKey struct{}

// bootstrapSession belongs to one transport connection, not to a certificate:
// every legitimate panel client can present the same leaf. Keep the service
// identity as well so rebuilding the service cannot inherit an old Initiate.
type bootstrapSession struct {
	initiatedFor atomic.Pointer[bootstrapService]
}

func bootstrapSessionFromContext(ctx context.Context) *bootstrapSession {
	session, _ := ctx.Value(bootstrapSessionKey{}).(*bootstrapSession)
	return session
}

// bootstrapStatsHandler gives every RPC on a connection its own shared
// bootstrap authorization state. gRPC propagates the TagConn context to
// TagRPC. No global map is needed; closing the connection releases the state.
type bootstrapStatsHandler struct{}

func (bootstrapStatsHandler) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	return context.WithValue(ctx, bootstrapSessionKey{}, &bootstrapSession{})
}

func (bootstrapStatsHandler) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context {
	return ctx
}

func (bootstrapStatsHandler) HandleConn(context.Context, stats.ConnStats) {}

func (bootstrapStatsHandler) HandleRPC(context.Context, stats.RPCStats) {}
