package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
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
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/mail"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

func TestMailService_ManageMailQueueMapsPostsuperFlags(t *testing.T) {
	cases := []struct {
		name   string
		action agentv1.MailQueueAction
		flag   string
	}{
		{"hold", agentv1.MailQueueAction_MAIL_QUEUE_ACTION_HOLD, "-h"},
		{"release", agentv1.MailQueueAction_MAIL_QUEUE_ACTION_RELEASE, "-H"},
		{"delete", agentv1.MailQueueAction_MAIL_QUEUE_ACTION_DELETE, "-d"},
		{"requeue", agentv1.MailQueueAction_MAIL_QUEUE_ACTION_REQUEUE, "-r"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.Register("postsuper", platform.CmdResult{Stdout: "ok\n", ExitCode: 0}, nil)
			svc := NewMailService(nil, exec, nil)

			res, err := svc.ManageMailQueue(context.Background(), &agentv1.ManageMailQueueRequest{
				QueueId: "ab12c",
				Action:  tc.action,
			})
			require.NoError(t, err)
			require.NotNil(t, res)
			assert.True(t, res.GetSuccess())
			assert.Equal(t, "ok\n", res.GetStdout())

			history := exec.History()
			require.Len(t, history, 1)
			assert.Equal(t, "postsuper", history[0].Command)
			assert.Equal(t, []string{tc.flag, "AB12C"}, history[0].Args)
		})
	}
}

func TestMailService_ManageMailQueueRejectsUnsafeQueueID(t *testing.T) {
	exec := platform.NewMockExecutor()
	svc := NewMailService(nil, exec, nil)

	res, err := svc.ManageMailQueue(context.Background(), &agentv1.ManageMailQueueRequest{
		QueueId: "AB12C;postsuper -d ALL",
		Action:  agentv1.MailQueueAction_MAIL_QUEUE_ACTION_DELETE,
	})
	require.Error(t, err)
	assert.Nil(t, res)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Empty(t, exec.History())
}

func TestMailService_LearnQueuedMessageFeedsPostcatOutputToRspamc(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("postcat", platform.CmdResult{Stdout: "Subject: offer\r\n\r\nbody", ExitCode: 0}, nil)
	exec.Register("rspamc", platform.CmdResult{Stdout: "learned\n", ExitCode: 0}, nil)
	svc := NewMailService(nil, exec, nil)

	res, err := svc.LearnQueuedMessage(context.Background(), &agentv1.LearnQueuedMessageRequest{
		QueueId:    "AB12C",
		LearnClass: agentv1.RspamdLearnClass_RSPAMD_LEARN_CLASS_SPAM,
	})
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.True(t, res.GetSuccess())
	assert.Equal(t, "learned\n", res.GetStdout())

	history := exec.History()
	require.Len(t, history, 2)
	assert.Equal(t, "postcat", history[0].Command)
	assert.Equal(t, []string{"-q", "AB12C"}, history[0].Args)
	assert.Equal(t, "rspamc", history[1].Command)
	assert.Equal(t, []string{"learn_spam"}, history[1].Args)
	assert.Equal(t, "Subject: offer\r\n\r\nbody", history[1].Stdin)
}

func TestMailService_ManageMailQueueReturnsCommandFailure(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("postsuper", platform.CmdResult{
		Stderr:   "not found\n",
		ExitCode: 1,
	}, nil)
	svc := NewMailService(nil, exec, nil)

	res, err := svc.ManageMailQueue(context.Background(), &agentv1.ManageMailQueueRequest{
		QueueId: "AB12C",
		Action:  agentv1.MailQueueAction_MAIL_QUEUE_ACTION_HOLD,
	})
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.False(t, res.GetSuccess())
	assert.Contains(t, res.GetMessage(), "exit code 1")
	assert.Equal(t, "not found\n", res.GetStderr())
}

func TestMailService_ExportMailboxStreamsArchive(t *testing.T) {
	dataDir := t.TempDir()
	tenantHome := t.TempDir()
	vmailHome := t.TempDir()
	writeServerDovecotPasswd(t, dataDir, tenantHome, "alice@example.com")
	mp := mail.NewProvisioner(nil, dataDir, testMailArchiveWorker(), mail.WithVmailHome(vmailHome))
	home := filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir")
	require.NoError(t, os.MkdirAll(filepath.Join(home, "cur"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(home, "cur", "message.eml"), []byte("Subject: hello\n\nbody\n"), 0o640))
	handServerMailboxToOwner(t, tenantHome)
	client := startMailServiceClient(t, NewMailService(mp, nil, aliceMailStore(t)))

	stream, err := client.ExportMailbox(context.Background(), &agentv1.ExportMailboxRequest{Address: "alice@example.com"})
	require.NoError(t, err)
	var archive bytes.Buffer
	for {
		chunk, err := stream.Recv()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		_, _ = archive.Write(chunk.GetData())
	}

	files := readServerMailboxArchive(t, archive.Bytes())
	assert.Equal(t, "Subject: hello\n\nbody\n", files["cur/message.eml"])
}

func TestMailService_ImportMailboxStreamsArchive(t *testing.T) {
	dataDir := t.TempDir()
	tenantHome := t.TempDir()
	vmailHome := t.TempDir()
	writeServerDovecotPasswd(t, dataDir, tenantHome, "alice@example.com")
	mp := mail.NewProvisioner(nil, dataDir, testMailArchiveWorker(), mail.WithVmailHome(vmailHome))
	client := startMailServiceClient(t, NewMailService(mp, nil, aliceMailStore(t)))
	archive := makeServerMailboxArchive(t, map[string]string{"cur/message.eml": "Subject: imported\n\nbody\n"})

	stream, err := client.ImportMailbox(context.Background())
	require.NoError(t, err)
	require.NoError(t, stream.Send(&agentv1.ImportMailboxRequest{
		Payload: &agentv1.ImportMailboxRequest_Metadata{Metadata: &agentv1.ImportMailboxMetadata{Address: "alice@example.com", Filename: "maildir.tar.gz"}},
	}))
	require.NoError(t, stream.Send(&agentv1.ImportMailboxRequest{
		Payload: &agentv1.ImportMailboxRequest_Data{Data: archive[:len(archive)/2]},
	}))
	require.NoError(t, stream.Send(&agentv1.ImportMailboxRequest{
		Payload: &agentv1.ImportMailboxRequest_Data{Data: archive[len(archive)/2:]},
	}))
	resp, err := stream.CloseAndRecv()
	require.NoError(t, err)

	assert.True(t, resp.GetSuccess())
	assert.Equal(t, int64(len(archive)), resp.GetBytesImported())
	body, err := os.ReadFile(filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir", "cur", "message.eml"))
	require.NoError(t, err)
	assert.Equal(t, "Subject: imported\n\nbody\n", string(body))
	require.NoFileExists(t, filepath.Join(vmailHome, "example.com", "alice", "cur", "message.eml"))
}

// The mailbox RPCs work in a tenant's mail storage, so they hold the lock of
// the tenant whose desired state lists the address, as provisioning and
// deprovision do. Other tenants stay independent.
func TestMailServiceMailboxRPCsHoldTheTenantLock(t *testing.T) {
	dataDir, tenantHome := t.TempDir(), t.TempDir()
	writeServerDovecotPasswd(t, dataDir, tenantHome, "alice@example.com")
	store := newMailServiceStore(t,
		&agentv1.Tenant{Id: "t1", Username: "alice", Status: "active", Emails: []*agentv1.EmailAccount{{Address: "Alice@Example.com"}}},
		&agentv1.Tenant{Id: "t2", Username: "bob", Status: "suspended", Emails: []*agentv1.EmailAccount{{Address: "bob@example.com"}}},
	)
	client := startMailServiceClient(t, NewMailService(mail.NewProvisioner(nil, dataDir, testMailArchiveWorker()), nil, store))
	unlock, err := store.TenantLocks().Lock(context.Background(), "t1")
	require.NoError(t, err)

	calls := map[string]func(context.Context, string) error{
		"usage": func(ctx context.Context, address string) error {
			_, err := client.GetMailboxUsage(ctx, &agentv1.GetMailboxUsageRequest{Address: address})
			return err
		},
		"cleanup": func(ctx context.Context, address string) error {
			_, err := client.CleanupMailbox(ctx, &agentv1.CleanupMailboxRequest{
				Address: address, Action: agentv1.MailboxCleanupAction_MAILBOX_CLEANUP_ACTION_EMPTY_FOLDER, Folder: "Trash",
			})
			return err
		},
		"export": func(ctx context.Context, address string) error {
			stream, err := client.ExportMailbox(ctx, &agentv1.ExportMailboxRequest{Address: address})
			if err != nil {
				return err
			}
			_, err = stream.Recv()
			return err
		},
		"import": func(ctx context.Context, address string) error {
			stream, err := client.ImportMailbox(ctx)
			if err != nil {
				return err
			}
			if err := stream.Send(&agentv1.ImportMailboxRequest{
				Payload: &agentv1.ImportMailboxRequest_Metadata{Metadata: &agentv1.ImportMailboxMetadata{Address: address}},
			}); err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			_, err = stream.CloseAndRecv()
			return err
		},
	}
	for name, call := range calls {
		for address, blocked := range map[string]bool{"alice@example.com": true, "bob@example.com": false} {
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			err := call(ctx, address)
			cancel()
			// bob has no passwd row, so a call that reaches the provisioner fails fast.
			require.Error(t, err, "%s %s", name, address)
			assert.Equal(t, blocked, status.Code(err) == codes.DeadlineExceeded,
				"%s %s: only the held tenant's mailbox waits for the lock: %v", name, address, err)
		}
	}
	unlock()

	_, err = client.GetMailboxUsage(context.Background(), &agentv1.GetMailboxUsageRequest{Address: " alice@example.com "})
	require.NoError(t, err)
	waitCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	unlock, err = store.TenantLocks().Lock(waitCtx, "t1")
	require.NoError(t, err, "the call must release the tenant lock")
	unlock()
}

// The streaming RPCs hold the tenant lock only while they resolve the
// mailbox and open its Maildir. A client that reads or sends slowly must not
// hold up the tenant's provisioning or the drift reconciler.
func TestMailServiceStreamsReleaseTheTenantLock(t *testing.T) {
	dataDir, tenantHome := t.TempDir(), t.TempDir()
	writeServerDovecotPasswd(t, dataDir, tenantHome, "alice@example.com")
	maildir := filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir")
	require.NoError(t, os.MkdirAll(filepath.Join(maildir, "cur"), 0o750))
	// Incompressible and larger than every flow-control window, so the
	// export is still sending when the test stops reading.
	big := make([]byte, 8<<20)
	_, err := rand.Read(big)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(maildir, "cur", "big"), big, 0o640))
	handServerMailboxToOwner(t, tenantHome)
	store := aliceMailStore(t)
	client := startMailServiceClient(t, NewMailService(mail.NewProvisioner(nil, dataDir, testMailArchiveWorker()), nil, store))
	lockFree := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		unlock, err := store.TenantLocks().Lock(ctx, "t1")
		if err == nil {
			unlock()
		}
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	export, err := client.ExportMailbox(ctx, &agentv1.ExportMailboxRequest{Address: "alice@example.com"})
	require.NoError(t, err)
	_, err = export.Recv()
	require.NoError(t, err)
	require.NoError(t, lockFree(), "an export the client is not reading must not hold the tenant lock")
	var archive bytes.Buffer
	for {
		chunk, err := export.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		archive.Write(chunk.GetData())
	}

	upload := makeServerMailboxArchive(t, map[string]string{"cur/imported": "Subject: imported\n\nbody\n"})
	imp, err := client.ImportMailbox(ctx)
	require.NoError(t, err)
	require.NoError(t, imp.Send(&agentv1.ImportMailboxRequest{
		Payload: &agentv1.ImportMailboxRequest_Metadata{Metadata: &agentv1.ImportMailboxMetadata{Address: "alice@example.com"}},
	}))
	require.NoError(t, imp.Send(&agentv1.ImportMailboxRequest{Payload: &agentv1.ImportMailboxRequest_Data{Data: upload[:len(upload)/2]}}))
	require.Eventually(t, func() bool {
		_, err := os.Stat(filepath.Join(maildir, "tmp"))
		return err == nil
	}, 2*time.Second, 10*time.Millisecond, "the import opens the Maildir before it reads the archive")
	require.NoError(t, lockFree(), "an import waiting for its client must not hold the tenant lock")
	require.NoError(t, imp.Send(&agentv1.ImportMailboxRequest{Payload: &agentv1.ImportMailboxRequest_Data{Data: upload[len(upload)/2:]}}))
	resp, err := imp.CloseAndRecv()
	require.NoError(t, err)
	assert.True(t, resp.GetSuccess())
	assert.FileExists(t, filepath.Join(maildir, "cur", "imported"))
}

// Without a desired-state owner there is no tenant lock to hold, so the
// call is refused even when a stale passwd row still names the mailbox.
func TestMailServiceMailboxRPCsRefuseMailboxWithoutSingleOwner(t *testing.T) {
	for _, tc := range []struct {
		name    string
		tenants []*agentv1.Tenant
		code    codes.Code
	}{
		{name: "no owner", tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "active"}}, code: codes.InvalidArgument},
		{name: "two owners", tenants: []*agentv1.Tenant{
			{Id: "t1", Username: "alice", Status: "active", Emails: []*agentv1.EmailAccount{{Address: "alice@example.com"}}},
			{Id: "t2", Username: "bob", Status: "active", Emails: []*agentv1.EmailAccount{{Address: "ALICE@example.com"}}},
		}, code: codes.FailedPrecondition},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			writeServerDovecotPasswd(t, dataDir, t.TempDir(), "alice@example.com")
			client := startMailServiceClient(t, NewMailService(mail.NewProvisioner(nil, dataDir, testMailArchiveWorker()), nil, newMailServiceStore(t, tc.tenants...)))

			_, err := client.GetMailboxUsage(context.Background(), &agentv1.GetMailboxUsageRequest{Address: "alice@example.com"})

			assert.Equal(t, tc.code, status.Code(err), "%v", err)
		})
	}
}

func TestMailServiceRefusesPublishedMailboxOfAnotherTenant(t *testing.T) {
	for _, operation := range []string{"usage", "cleanup", "export", "import"} {
		t.Run(operation, func(t *testing.T) {
			dataDir, publishedHome, desiredHome := t.TempDir(), t.TempDir(), t.TempDir()
			writeServerDovecotPasswd(t, dataDir, publishedHome, "alice@example.com")
			// A failed owner transfer leaves the aggregate pointing at the old
			// tenant while the new tenant's own fragment describes its home.
			uid, gid := serverMailboxOwner()
			row := fmt.Sprintf("alice@example.com:unused:%d:%d::%s::\n", uid, gid,
				filepath.Join(desiredHome, "Maildir", "example.com", "alice"))
			require.NoError(t, os.WriteFile(filepath.Join(dataDir, "tenants", "alice", "dovecot-users"), []byte(row), 0o600))
			message := filepath.Join(publishedHome, "Maildir", "example.com", "alice", "Maildir", ".Trash", "cur", "mail")
			require.NoError(t, os.MkdirAll(filepath.Dir(message), 0o750))
			require.NoError(t, os.WriteFile(message, []byte("private mail"), 0o640))
			handServerMailboxToOwner(t, publishedHome)
			client := startMailServiceClient(t, NewMailService(mail.NewProvisioner(nil, dataDir, testMailArchiveWorker()), nil, aliceMailStore(t)))
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			var err error
			switch operation {
			case "usage":
				_, err = client.GetMailboxUsage(ctx, &agentv1.GetMailboxUsageRequest{Address: "alice@example.com"})
			case "cleanup":
				_, err = client.CleanupMailbox(ctx, &agentv1.CleanupMailboxRequest{
					Address: "alice@example.com", Folder: "Trash", Action: agentv1.MailboxCleanupAction_MAILBOX_CLEANUP_ACTION_EMPTY_FOLDER,
				})
			case "export":
				stream, openErr := client.ExportMailbox(ctx, &agentv1.ExportMailboxRequest{Address: "alice@example.com"})
				require.NoError(t, openErr)
				_, err = stream.Recv()
			case "import":
				stream, openErr := client.ImportMailbox(ctx)
				require.NoError(t, openErr)
				require.NoError(t, stream.Send(&agentv1.ImportMailboxRequest{
					Payload: &agentv1.ImportMailboxRequest_Metadata{Metadata: &agentv1.ImportMailboxMetadata{Address: "alice@example.com"}},
				}))
				_, err = stream.CloseAndRecv()
			}
			require.ErrorContains(t, err, "does not belong")
			assert.FileExists(t, message)
			assert.NoDirExists(t, filepath.Join(publishedHome, "Maildir", "example.com", "alice", "Maildir", "tmp"), "import must not touch the old owner's storage")
		})
	}
}

func newMailServiceStore(t *testing.T, tenants ...*agentv1.Tenant) *state.Store {
	t.Helper()
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: tenants}))
	return store
}

// aliceMailStore records alice@example.com as tenant t1's mailbox.
func aliceMailStore(t *testing.T) *state.Store {
	t.Helper()
	return newMailServiceStore(t, &agentv1.Tenant{
		Id: "t1", Username: "alice", Status: "active",
		Emails: []*agentv1.EmailAccount{{Address: "alice@example.com"}},
	})
}

func startMailServiceClient(t *testing.T, svc agentv1.MailServiceServer) agentv1.MailServiceClient {
	t.Helper()
	lis := bufconn.Listen(1 << 16)
	srv := grpc.NewServer()
	agentv1.RegisterMailServiceServer(srv, svc)
	go func() {
		_ = srv.Serve(lis)
	}()
	t.Cleanup(func() {
		srv.Stop()
		_ = lis.Close()
	})
	conn, err := grpc.NewClient(
		"passthrough:///mail-agent",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return agentv1.NewMailServiceClient(conn)
}

func makeServerMailboxArchive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body))}))
		_, err := tw.Write([]byte(body))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return out.Bytes()
}

// serverMailboxOwner is the uid/gid the test mailbox is recorded under. The
// agent only exports a Maildir owned by its mailbox uid, so an unprivileged
// run records its own identity; a root run records 1001 and hands the
// fixture over with handServerMailboxToOwner.
func serverMailboxOwner() (int, int) {
	if os.Geteuid() == 0 {
		return 1001, 1001
	}
	return os.Getuid(), os.Getgid()
}

func handServerMailboxToOwner(t *testing.T, tenantHome string) {
	t.Helper()
	if os.Geteuid() != 0 {
		return
	}
	uid, gid := serverMailboxOwner()
	require.NoError(t, filepath.WalkDir(filepath.Join(tenantHome, "Maildir"), func(path string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(path, uid, gid)
	}))
}

func writeServerDovecotPasswd(t *testing.T, dataDir, tenantHome, address string) {
	t.Helper()
	user := strings.ToLower(strings.TrimSpace(address))
	local, domain, ok := strings.Cut(user, "@")
	require.True(t, ok)
	home := filepath.Join(tenantHome, "Maildir", domain, local)
	uid, gid := serverMailboxOwner()
	body := fmt.Sprintf("%s:{BLF-CRYPT}$2y$10$abcdefghijklmnopqrstuu:%d:%d::%s::\n", user, uid, gid, home)
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "passwd"), []byte(body), 0o640))
	td := filepath.Join(dataDir, "tenants", "alice")
	require.NoError(t, os.MkdirAll(td, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(td, "dovecot-users"), []byte(body), 0o640))
}

func readServerMailboxArchive(t *testing.T, data []byte) map[string]string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(data))
	require.NoError(t, err)
	defer gz.Close() //nolint:errcheck
	tr := tar.NewReader(gz)
	out := map[string]string{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		body, err := io.ReadAll(tr)
		require.NoError(t, err)
		out[hdr.Name] = string(body)
	}
	return out
}

// testMailArchiveWorker extracts mailbox imports in the test process, as the
// file worker does as the mailbox owner; internal/files tests the drop.
func testMailArchiveWorker() mail.Option {
	return mail.WithArchiveWorker(func(ctx context.Context, maildir *os.File, _ string, uid, gid int, archive io.Reader, limits mail.ArchiveLimits) error {
		dir, err := tenantfs.FromFile(maildir)
		if err != nil {
			return err
		}
		defer dir.Close() //nolint:errcheck
		return mail.ExtractMaildirArchive(ctx, dir, uid, gid, archive, limits)
	})
}
