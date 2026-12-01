package logs

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

// Exercise serialization and the client's default receive limit, which a
// fake stream cannot check. Every complete line allowed by the tail window
// must fit together with the LogEntry timestamp and protobuf overhead.
func TestTailLogsLargestLineFitsGRPC(t *testing.T) {
	for _, tt := range []struct {
		name   string
		ending string
	}{
		{name: "unterminated"},
		{name: "LF", ending: "\n"},
		{name: "CRLF", ending: "\r\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			svc, _, logDir := newTestService(t)
			line := strings.Repeat("x", tailMaxBytes-len(tt.ending))
			require.NoError(t, os.WriteFile(filepath.Join(logDir, "example.com-error.log"), []byte(line+tt.ending), 0o600))

			listener := bufconn.Listen(1 << 20)
			srv := grpc.NewServer()
			agentv1.RegisterLogServiceServer(srv, svc)
			t.Cleanup(srv.Stop)
			go srv.Serve(listener)

			conn, err := grpc.NewClient("passthrough:///logs",
				grpc.WithTransportCredentials(insecure.NewCredentials()),
				grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
					return listener.DialContext(ctx)
				}),
			)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, conn.Close()) })
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			stream, err := agentv1.NewLogServiceClient(conn).TailLogs(ctx, &agentv1.TailLogsRequest{
				TenantId: "tenant-1", LogType: "error", Domain: "example.com", Lines: 1,
			})
			require.NoError(t, err)
			entry, err := stream.Recv()
			require.NoError(t, err)
			assert.Equal(t, line, entry.GetLine())
			require.NotNil(t, entry.GetTimestamp())
			_, err = stream.Recv()
			require.ErrorIs(t, err, io.EOF)
		})
	}
}
