package control

import (
	"crypto/tls"
	"errors"
	"fmt"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
)

// Default keepalive parameters used for the agent→panel connection.
//
// These matter more here than in typical RPC clients because the
// heartbeat connection is long-lived and often idle between sends, and
// agents may sit behind NATs that drop idle TCP connections silently.
// Sending keepalive pings every 30 seconds keeps the NAT binding alive
// and surfaces broken connections within ~10 seconds of a real failure.
var defaultKeepalive = keepalive.ClientParameters{
	Time:                30 * time.Second,
	Timeout:             10 * time.Second,
	PermitWithoutStream: true,
}

// Dial establishes a gRPC connection to the panel's Control service over
// mTLS. The returned connection is owned by the caller, which must Close
// it when the agent shuts down.
//
// The connection is lazy: grpc.NewClient does not actually open a TCP
// connection until the first RPC is issued. This matches how we want the
// agent to behave — startup does not fail just because the panel happens
// to be momentarily unreachable, and the heartbeat loop will surface
// connection problems at the first tick.
func Dial(endpoint string, tlsConfig *tls.Config) (*grpc.ClientConn, error) {
	if endpoint == "" {
		return nil, errors.New("control: panel endpoint is required")
	}
	if tlsConfig == nil {
		return nil, errors.New("control: tls config is required")
	}

	conn, err := grpc.NewClient(
		endpoint,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)),
		grpc.WithKeepaliveParams(defaultKeepalive),
	)
	if err != nil {
		return nil, fmt.Errorf("control: dial panel at %q: %w", endpoint, err)
	}
	return conn, nil
}
