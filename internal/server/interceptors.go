package server

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

func loggingUnaryInterceptor(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	start := time.Now()
	resp, err := handler(ctx, req)
	st, _ := status.FromError(err)
	slog.Info("grpc call",
		"method", info.FullMethod,
		"code", st.Code().String(),
		"duration", time.Since(start).String(),
	)
	return resp, err
}

func recoveryUnaryInterceptor(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
	defer recoverHandlerPanic(info.FullMethod, &err)
	return handler(ctx, req)
}

// recoveryStreamInterceptor gives streaming RPCs the recovery unary RPCs get.
// gRPC runs each stream handler in its own goroutine, where an unrecovered
// panic ends the whole agent.
func recoveryStreamInterceptor(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) (err error) {
	defer recoverHandlerPanic(info.FullMethod, &err)
	return handler(srv, ss)
}

// recoverHandlerPanic turns a panic in the handler for method into a generic
// Internal status in *err. It must be deferred directly for recover to work.
func recoverHandlerPanic(method string, err *error) {
	if recover() != nil {
		*err = status.Error(codes.Internal, "internal error")
		// Panic values can contain credentials and implement logging methods.
		// Raw runtime stacks also include argument values. Record only call
		// sites, without inspecting or formatting the recovered value.
		slog.Error("panic in gRPC handler", "method", method, "stack", handlerPanicStack())
	}
}

func handlerPanicStack() string {
	var pcs [64]uintptr
	n := runtime.Callers(2, pcs[:])
	frames := runtime.CallersFrames(pcs[:n])
	var stack strings.Builder
	for {
		frame, more := frames.Next()
		fmt.Fprintf(&stack, "%s\n\t%s:%d\n", frame.Function, frame.File, frame.Line)
		if !more {
			return stack.String()
		}
	}
}

const bootstrapServicePrefix = "/agent.v1.BootstrapService/"

// isBootstrapRPC reports whether the given full method belongs to the
// BootstrapService.
func isBootstrapRPC(fullMethod string) bool {
	return strings.HasPrefix(fullMethod, bootstrapServicePrefix)
}

// panelClientCommonName is the Subject CN of the panel's own leaf
// certificate, the only client identity the agent accepts, on registered-mode
// RPCs and on the bootstrap handshake alike. The panel
// issues that leaf with ServerAuth and ClientAuth (panel
// core/internal/ca/panel_cert.go) and presents it from every agent dial:
// the core services, phpanelctl, the webmail index pipeline, and the
// bootstrap handshake.
//
// A CA-signed chain alone does not identify the panel. Every agent leaf is
// signed by the same root, carries the node UUID as its CN, and also has
// ClientAuth so the agent can dial the panel's control channel. Accepting
// any verified chain would let one node drive every other node's
// privileged RPCs.
const panelClientCommonName = "phpanel-core"

// checkPanelIdentity reports whether leaf is the panel's client
// certificate: CN equal to panelClientCommonName and an explicit ClientAuth
// extended key usage. The explicit usage check matters because x509 chain
// verification treats a leaf with no EKU extension as valid for any usage.
// It does not verify the chain; callers do that first.
func checkPanelIdentity(leaf *x509.Certificate) error {
	if leaf.Subject.CommonName != panelClientCommonName {
		return fmt.Errorf("certificate CN %q is not the panel identity", leaf.Subject.CommonName)
	}
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return errors.New("certificate lacks the client authentication usage")
	}
	return nil
}

// verifyPeerCert authorizes a non-bootstrap RPC in Registered mode. The TLS
// layer has already verified the client chain against the fleet CA; this
// requires that chain's leaf to be the panel's own certificate. A caller
// with no verified chain gets Unauthenticated, a fleet member that is not
// the panel gets PermissionDenied.
func verifyPeerCert(ctx context.Context, method string) error {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "client certificate required")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return status.Error(codes.Unauthenticated, "client certificate required")
	}
	if len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.VerifiedChains[0]) == 0 {
		return status.Error(codes.Unauthenticated, "client certificate required")
	}
	leaf := tlsInfo.State.VerifiedChains[0][0]
	if err := checkPanelIdentity(leaf); err != nil {
		slog.Warn("rejected RPC from a client that is not the panel",
			"method", method,
			"peer", peerAddr(p),
			"peer_cn", leaf.Subject.CommonName,
			"reason", err.Error(),
		)
		return status.Error(codes.PermissionDenied, "client certificate is not the panel identity")
	}
	return nil
}

// peerAddr returns the peer's network address for logging, tolerating a
// peer without one.
func peerAddr(p *peer.Peer) string {
	if p.Addr == nil {
		return "unknown"
	}
	return p.Addr.String()
}

// newModeInterceptor returns a unary server interceptor that gates RPCs based
// on the CertStore's current mode. In Bootstrap mode only BootstrapService RPCs
// are permitted. In Registered mode all RPCs are allowed but non-bootstrap RPCs
// require the panel's verified client certificate.
func newModeInterceptor(cs *CertStore) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if cs.Mode() == ModeBootstrap {
			if !isBootstrapRPC(info.FullMethod) {
				return nil, status.Error(codes.Unavailable, "agent not yet registered")
			}
			return handler(ctx, req)
		}

		// Registered mode: bootstrap RPCs skip this check; the bootstrap
		// service authenticates the panel against the pinned CA itself and
		// refuses once the agent is registered. All other RPCs require the
		// panel's client cert.
		if !isBootstrapRPC(info.FullMethod) {
			if err := verifyPeerCert(ctx, info.FullMethod); err != nil {
				return nil, err
			}
		}
		return handler(ctx, req)
	}
}

// newModeStreamInterceptor returns a streaming server interceptor with the same
// mode-gating logic as newModeInterceptor.
func newModeStreamInterceptor(cs *CertStore) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if cs.Mode() == ModeBootstrap {
			if !isBootstrapRPC(info.FullMethod) {
				return status.Error(codes.Unavailable, "agent not yet registered")
			}
			return handler(srv, ss)
		}

		// Registered mode.
		if !isBootstrapRPC(info.FullMethod) {
			if err := verifyPeerCert(ss.Context(), info.FullMethod); err != nil {
				return err
			}
		}
		return handler(srv, ss)
	}
}
