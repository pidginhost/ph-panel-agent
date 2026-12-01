package server

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/mail"
)

func TestMailServiceImportReturnsExtractionErrors(t *testing.T) {
	for _, kind := range []string{"unprovisioned", "symlink", "invalid gzip"} {
		t.Run(kind, func(t *testing.T) {
			dataDir, tenantHome := t.TempDir(), t.TempDir()
			if kind != "unprovisioned" {
				writeServerDovecotPasswd(t, dataDir, tenantHome, "alice@example.com")
			}
			if kind == "symlink" {
				require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(tenantHome, "Maildir")))
			}
			archive := makeServerMailboxArchive(t, map[string]string{"cur/message": "mail"})
			if kind == "invalid gzip" {
				archive = bytes.Repeat([]byte("invalid gzip"), 1000)
			}
			client := startMailServiceClient(t, NewMailService(mail.NewProvisioner(nil, dataDir, testMailArchiveWorker()), nil, aliceMailStore(t)))
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			stream, err := client.ImportMailbox(ctx)
			require.NoError(t, err)
			require.NoError(t, stream.Send(&agentv1.ImportMailboxRequest{
				Payload: &agentv1.ImportMailboxRequest_Metadata{Metadata: &agentv1.ImportMailboxMetadata{Address: "alice@example.com"}},
			}))
			err = stream.Send(&agentv1.ImportMailboxRequest{Payload: &agentv1.ImportMailboxRequest_Data{Data: archive}})
			require.True(t, err == nil || err == io.EOF, "send: %v", err)

			_, err = stream.CloseAndRecv()

			assert.Equal(t, codes.InvalidArgument, status.Code(err), "extraction must terminate the pipe writer without waiting for the RPC deadline: %v", err)
		})
	}
}
