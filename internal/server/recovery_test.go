package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

type secretPanicValue struct {
	called *bool
	secret string
}

func (v secretPanicValue) LogValue() slog.Value {
	*v.called = true
	return slog.StringValue(v.secret)
}

func TestRecoveryPanicLogsExcludeSecrets(t *testing.T) {
	const method = "/agent.v1.FileService/Write"
	for _, rpc := range []struct {
		name   string
		invoke func(func()) error
	}{
		{"unary", func(handler func()) error {
			_, err := recoveryUnaryInterceptor(t.Context(), nil, &grpc.UnaryServerInfo{FullMethod: method}, func(context.Context, any) (any, error) {
				handler()
				return nil, nil
			})
			return err
		}},
		{"stream", func(handler func()) error {
			return recoveryStreamInterceptor(nil, nil, &grpc.StreamServerInfo{FullMethod: method}, func(any, grpc.ServerStream) error {
				handler()
				return nil
			})
		}},
	} {
		t.Run(rpc.name, func(t *testing.T) {
			const secret = "test-only-credential-must-not-be-logged"
			for _, tc := range []struct {
				name  string
				value func(*bool) any
			}{
				{"string", func(*bool) any { return secret }},
				{"error", func(*bool) any { return errors.New(secret) }},
				{"bytes", func(*bool) any { return []byte(secret) }},
				{"log valuer", func(called *bool) any { return secretPanicValue{called: called, secret: secret} }},
				{"nil", func(*bool) any { return nil }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var logged bytes.Buffer
					previous := slog.Default()
					slog.SetDefault(slog.New(slog.NewJSONHandler(&logged, nil)))
					t.Cleanup(func() { slog.SetDefault(previous) })

					var formatted bool
					value := tc.value(&formatted)
					err := rpc.invoke(func() { panic(value) })
					requireInternal(t, err)
					assert.False(t, formatted, "recovery must not evaluate panic logging methods")
					assert.NotContains(t, logged.String(), secret)

					var record map[string]any
					require.NoError(t, json.Unmarshal(logged.Bytes(), &record))
					assert.Equal(t, "ERROR", record["level"])
					assert.Equal(t, method, record["method"])
					assert.NotContains(t, record, "panic", "arbitrary panic payloads may contain credentials")
					stack, ok := record["stack"].(string)
					require.True(t, ok, "keep call sites available for diagnosis")
					assert.Contains(t, stack, "TestRecoveryPanicLogsExcludeSecrets")
					assert.Contains(t, stack, "recovery_test.go:")
					assert.NotRegexp(t, `0x[0-9a-fA-F]+`, stack, "stack arguments and addresses must not be logged")
				})
			}
		})
	}
}

// panickingFileService panics in a server-streaming, a client-streaming and
// a unary handler, standing in for any handler bug.
type panickingFileService struct {
	agentv1.UnimplementedFileServiceServer
}

func (panickingFileService) Read(*agentv1.FileReadRequest, grpc.ServerStreamingServer[agentv1.FileChunk]) error {
	panic("server stream handler bug")
}

func (panickingFileService) Write(grpc.ClientStreamingServer[agentv1.FileChunk, agentv1.FileWriteResponse]) error {
	panic("client stream handler bug")
}

func (panickingFileService) Stat(context.Context, *agentv1.StatRequest) (*agentv1.StatResponse, error) {
	panic("unary handler bug")
}

// serveForTest serves srv on an in-memory listener and dials it with creds.
func serveForTest(t *testing.T, srv *Server, creds credentials.TransportCredentials) *grpc.ClientConn {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		require.NoError(t, <-served)
	})
	conn, err := grpc.NewClient(
		"passthrough:///agent.test",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(creds),
	)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	return conn
}

// TestPanickingHandlersReturnInternal drives handler panics through the
// servers the agent builds. A panic in a stream handler must end that call
// with Internal, like a unary one, and leave the root agent serving; an
// unrecovered panic in a handler goroutine kills the process.
func TestPanickingHandlersReturnInternal(t *testing.T) {
	services := &Services{File: panickingFileService{}, DAV: snapshotStub{}}
	for _, tc := range []struct {
		name  string
		start func(t *testing.T) *grpc.ClientConn
	}{
		{"registered server", func(t *testing.T) *grpc.ClientConn {
			ca := newTestCA(t)
			pool := x509.NewCertPool()
			pool.AddCert(ca.Cert)
			serverAndClient := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
			selfSigned, _ := generateTestCert(t)
			cs := NewCertStore(selfSigned)
			cs.Swap(issueTestLeaf(t, ca, testNodeID, []string{"agent.test"}, serverAndClient...), pool)
			srv := NewWithCertStore(
				Info{Hostname: "agent.test", OS: "linux", Version: "test"},
				cs,
				nil, nil, nil,
				services,
				NewBootstrapService(BootstrapDeps{}),
				NewAlertService(nil),
				NewEventService(nil),
				nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil,
			)
			return serveForTest(t, srv, credentials.NewTLS(&tls.Config{
				Certificates: []tls.Certificate{issueTestLeaf(t, ca, testPanelCN, []string{testPanelCN}, serverAndClient...)},
				RootCAs:      pool,
				ServerName:   "agent.test",
				MinVersion:   tls.VersionTLS13,
			}))
		}},
		{"insecure server", func(t *testing.T) *grpc.ClientConn {
			return serveForTest(t, NewInsecure(Info{Hostname: "agent.test"}, services), insecure.NewCredentials())
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := tc.start(t)
			files := agentv1.NewFileServiceClient(conn)
			// Twice, so a recovered panic is shown to leave the server able
			// to take the next one too.
			for range 2 {
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				read, err := files.Read(ctx, &agentv1.FileReadRequest{TenantId: "t1", Path: "x"})
				require.NoError(t, err)
				_, err = read.Recv()
				requireInternal(t, err)

				write, err := files.Write(ctx)
				require.NoError(t, err)
				if err := write.Send(&agentv1.FileChunk{TenantId: "t1", Path: "x", Eof: true}); err != nil {
					// The server may end the call before the chunk is sent;
					// the status then comes from CloseAndRecv.
					require.ErrorIs(t, err, io.EOF)
				}
				_, err = write.CloseAndRecv()
				requireInternal(t, err)

				_, err = files.Stat(ctx, &agentv1.StatRequest{TenantId: "t1", Path: "x"})
				requireInternal(t, err)
				cancel()
			}

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			_, err := agentv1.NewHealthServiceClient(conn).Check(ctx, &agentv1.HealthCheckRequest{})
			require.NoError(t, err, "unary calls must still be served")
			snapshot, err := agentv1.NewAgentDAVServiceClient(conn).Snapshot(ctx, &agentv1.SnapshotRequest{Kind: agentv1.SnapshotKind_SNAPSHOT_KIND_CONTACT})
			require.NoError(t, err)
			rec, err := snapshot.Recv()
			require.NoError(t, err, "streams must still be served")
			assert.Equal(t, agentv1.SnapshotKind_SNAPSHOT_KIND_CONTACT, rec.GetKind())
		})
	}
}

// requireInternal checks for the generic Internal status, which must not
// carry the panic value to the client.
func requireInternal(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	require.False(t, errors.Is(err, io.EOF), "the call ended without a status")
	st := status.Convert(err)
	assert.Equal(t, codes.Internal, st.Code(), "err: %v", err)
	assert.Equal(t, "internal error", st.Message())
}
