package server_test

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/server"
)

type stubDAVService struct {
	agentv1.UnimplementedAgentDAVServiceServer
}

func (s *stubDAVService) Snapshot(req *agentv1.SnapshotRequest, stream grpc.ServerStreamingServer[agentv1.SnapshotRecord]) error {
	return stream.Send(&agentv1.SnapshotRecord{
		Kind: req.GetKind(),
		Metadata: map[string]string{
			"registered": "true",
		},
	})
}

type stubWebmailImportService struct {
	agentv1.UnimplementedAgentWebmailImportServiceServer
}

func (s *stubWebmailImportService) CreateAddressBook(context.Context, *agentv1.CreateAddressBookRequest) (*agentv1.CreateAddressBookResponse, error) {
	return &agentv1.CreateAddressBookResponse{Slug: "registered"}, nil
}

func TestHealthServiceCheck(t *testing.T) {
	srv := server.NewInsecure(server.Info{
		AgentID:  "test-agent",
		Hostname: "test-host",
		OS:       "debian-12",
		Version:  "dev",
	}, nil)
	conn, cleanup := startBufconnServer(t, srv)
	defer cleanup()

	client := agentv1.NewHealthServiceClient(conn)

	resp, err := client.Check(context.Background(), &agentv1.HealthCheckRequest{})
	require.NoError(t, err)
	assert.Equal(t, agentv1.HealthCheckResponse_SERVING, resp.Status)
}

func TestHealthServiceServerStatus(t *testing.T) {
	srv := server.NewInsecure(server.Info{
		AgentID:  "agent-abc",
		Hostname: "server1.example.com",
		OS:       "rhel-9",
		Version:  "1.0.0",
	}, nil)
	conn, cleanup := startBufconnServer(t, srv)
	defer cleanup()

	client := agentv1.NewHealthServiceClient(conn)
	resp, err := client.ServerStatus(context.Background(), &agentv1.ServerStatusRequest{})
	require.NoError(t, err)
	assert.Equal(t, "agent-abc", resp.AgentId)
	assert.Equal(t, "server1.example.com", resp.Hostname)
	assert.Equal(t, "rhel-9", resp.Os)
}

func TestNewInsecureRegistersDAVService(t *testing.T) {
	srv := server.NewInsecure(server.Info{
		AgentID:  "agent-abc",
		Hostname: "server1.example.com",
		OS:       "rhel-9",
		Version:  "1.0.0",
	}, &server.Services{DAV: &stubDAVService{}})
	conn, cleanup := startBufconnServer(t, srv)
	defer cleanup()

	client := agentv1.NewAgentDAVServiceClient(conn)
	stream, err := client.Snapshot(context.Background(), &agentv1.SnapshotRequest{
		TenantId:       "tenant-1",
		MailboxAddress: "alice@example.com",
		Kind:           agentv1.SnapshotKind_SNAPSHOT_KIND_CONTACT,
	})
	require.NoError(t, err)
	rec, err := stream.Recv()
	require.NoError(t, err)
	assert.Equal(t, "true", rec.GetMetadata()["registered"])
}

func TestNewInsecureDoesNotRegisterWebmailImportService(t *testing.T) {
	srv := server.NewInsecure(server.Info{
		AgentID:  "agent-abc",
		Hostname: "server1.example.com",
		OS:       "rhel-9",
		Version:  "1.0.0",
	}, &server.Services{WebmailImport: &stubWebmailImportService{}})
	conn, cleanup := startBufconnServer(t, srv)
	defer cleanup()

	client := agentv1.NewAgentWebmailImportServiceClient(conn)
	_, err := client.CreateAddressBook(context.Background(), &agentv1.CreateAddressBookRequest{
		TenantId:       "tenant-1",
		MailboxAddress: "alice@example.com",
		Slug:           "contacts",
	})
	require.Error(t, err)
	assert.Equal(t, codes.Unimplemented, status.Code(err))
}

func TestNewInsecureWithProvisioningAppliesUnaryInterceptors(t *testing.T) {
	var called atomic.Bool
	interceptor := func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		called.Store(true)
		return handler(ctx, req)
	}
	srv := server.NewInsecureWithProvisioning(server.Info{
		AgentID:  "test-agent",
		Hostname: "test-host",
		OS:       "debian-12",
		Version:  "dev",
	}, nil, nil, nil, server.WithUnaryInterceptor(interceptor))
	conn, cleanup := startBufconnServer(t, srv)
	defer cleanup()

	client := agentv1.NewHealthServiceClient(conn)
	_, err := client.Check(context.Background(), &agentv1.HealthCheckRequest{})
	require.NoError(t, err)
	assert.True(t, called.Load())
}
