package snapshot

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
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

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/dav/store"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

type stubIdentityResolver struct {
	id  state.TenantIdentity
	err error
}

func (s *stubIdentityResolver) LoadTenantIdentity(_, _ string) (state.TenantIdentity, error) {
	return s.id, s.err
}

type stubOwner struct {
	username string
	err      error
}

func (s *stubOwner) OwnerUsername(_ context.Context, _, _ string) (string, error) {
	return s.username, s.err
}

type stubDraftIndexer struct {
	records []DraftIndexRecord
	err     error
}

func (s *stubDraftIndexer) IndexDrafts(_ context.Context, _ state.TenantIdentity, _ string) ([]DraftIndexRecord, error) {
	return s.records, s.err
}

func newTestServer(t *testing.T, server *Server) agentv1.AgentDAVServiceClient {
	t.Helper()
	lis := bufconn.Listen(1 << 16)
	s := grpc.NewServer()
	agentv1.RegisterAgentDAVServiceServer(s, server)
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(func() {
		s.Stop()
		_ = lis.Close()
	})

	conn, err := grpc.NewClient(
		"passthrough:///snapshot-agent",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return agentv1.NewAgentDAVServiceClient(conn)
}

func seedAddressbook(t *testing.T, home, slug string, cards map[string]string) {
	t.Helper()
	dir := filepath.Join(home, ".dav", "addressbooks", slug)
	require.NoError(t, os.MkdirAll(dir, 0700))
	for name, body := range cards {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0600))
	}
}

func recvSnapshotRecords(t *testing.T, stream grpc.ServerStreamingClient[agentv1.SnapshotRecord]) []*agentv1.SnapshotRecord {
	t.Helper()
	var records []*agentv1.SnapshotRecord
	for {
		rec, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return records
		}
		require.NoError(t, err)
		records = append(records, rec)
	}
}

func openSnapshotState(t *testing.T) *state.Store {
	t.Helper()
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	return store
}

func TestSnapshotAddressbookListsCollections(t *testing.T) {
	home := t.TempDir()
	seedAddressbook(t, home, "contacts", nil)
	seedAddressbook(t, home, "team", nil)

	server := New(
		&stubIdentityResolver{id: state.TenantIdentity{TenantID: "t1", Username: "alice@example.org", HomeDir: home, UID: 1, GID: 1}},
		&stubOwner{username: "alice@example.org"},
		nil,
	)
	client := newTestServer(t, server)

	stream, err := client.Snapshot(context.Background(), &agentv1.SnapshotRequest{
		TenantId:       "t1",
		MailboxAddress: "alice@example.org",
		Kind:           agentv1.SnapshotKind_SNAPSHOT_KIND_ADDRESSBOOK,
	})
	require.NoError(t, err)

	seen := map[string]bool{}
	for _, rec := range recvSnapshotRecords(t, stream) {
		seen[rec.GetMetadata()["slug"]] = true
	}
	assert.True(t, seen["contacts"])
	assert.True(t, seen["team"])
}

func TestSnapshotContactStreamsVCards(t *testing.T) {
	home := t.TempDir()
	body := "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:alice\r\nFN:Alice\r\nEMAIL:alice@example.org\r\nEND:VCARD\r\n"
	seedAddressbook(t, home, "contacts", map[string]string{"alice.vcf": body})

	server := New(
		&stubIdentityResolver{id: state.TenantIdentity{TenantID: "t1", Username: "alice@example.org", HomeDir: home, UID: 1, GID: 1}},
		&stubOwner{username: "alice@example.org"},
		nil,
	)
	client := newTestServer(t, server)

	stream, err := client.Snapshot(context.Background(), &agentv1.SnapshotRequest{
		TenantId:       "t1",
		MailboxAddress: "alice@example.org",
		Kind:           agentv1.SnapshotKind_SNAPSHOT_KIND_CONTACT,
	})
	require.NoError(t, err)
	rec, err := stream.Recv()
	require.NoError(t, err)
	meta := rec.GetMetadata()
	assert.Equal(t, "alice", meta["uid"])
	assert.Equal(t, "Alice", meta["formatted_name"])
	assert.Equal(t, "alice@example.org", meta["primary_email"])
	assert.Equal(t, "contacts", meta["addressbook_slug"])
	assert.NotEmpty(t, meta["etag"])
}

func TestSnapshotListsContactsUnderAnyClientName(t *testing.T) {
	home := t.TempDir()
	files := map[string]string{}
	for _, name := range []string{"plain", "mixed.VCF", "usual.vcf", ".hidden.vcf"} {
		files[name] = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:" + name + "\r\nFN:Alice\r\nEND:VCARD\r\n"
	}
	seedAddressbook(t, home, "contacts", files)
	client := newTestServer(t, New(
		&stubIdentityResolver{id: state.TenantIdentity{TenantID: "t1", Username: "alice@example.org", HomeDir: home, UID: 1, GID: 1}},
		&stubOwner{username: "alice@example.org"},
		nil,
	))
	stream, err := client.Snapshot(t.Context(), &agentv1.SnapshotRequest{
		TenantId:       "t1",
		MailboxAddress: "alice@example.org",
		Kind:           agentv1.SnapshotKind_SNAPSHOT_KIND_CONTACT,
	})
	require.NoError(t, err)
	var uids []string
	for {
		rec, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		uids = append(uids, rec.GetMetadata()["uid"])
	}
	assert.ElementsMatch(t, []string{"plain", "mixed.VCF", "usual.vcf"}, uids)
}

func TestSnapshotContactDoesNotLeakFoldedPhotoIntoMetadata(t *testing.T) {
	home := t.TempDir()
	body := "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:alice\r\nFN:Alice\r\n PHOTO;ENCODING=b;TYPE=JPEG:SECRET-PHOTO-BYTES\r\nEMAIL:alice@example.org\r\nEND:VCARD\r\n"
	seedAddressbook(t, home, "contacts", map[string]string{"alice.vcf": body})

	server := New(
		&stubIdentityResolver{id: state.TenantIdentity{TenantID: "t1", Username: "alice@example.org", HomeDir: home, UID: 1, GID: 1}},
		&stubOwner{username: "alice@example.org"},
		nil,
	)
	client := newTestServer(t, server)

	stream, err := client.Snapshot(context.Background(), &agentv1.SnapshotRequest{
		TenantId:       "t1",
		MailboxAddress: "alice@example.org",
		Kind:           agentv1.SnapshotKind_SNAPSHOT_KIND_CONTACT,
	})
	require.NoError(t, err)
	rec, err := stream.Recv()
	require.NoError(t, err)
	meta := rec.GetMetadata()
	assert.Equal(t, "Alice", meta["formatted_name"])
	for _, value := range meta {
		assert.NotContains(t, value, "SECRET-PHOTO-BYTES")
		assert.NotContains(t, value, "PHOTO")
	}
}

func TestSnapshotRecipientStreamsHistoryLines(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".dav")
	require.NoError(t, os.MkdirAll(dir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "recipient-history.ndjson"),
		[]byte(`{"email":"bob@example.org","hit_count":3}`+"\n"+`{"email":"carol@example.org","hit_count":1}`+"\n"),
		0600))

	server := New(
		&stubIdentityResolver{id: state.TenantIdentity{TenantID: "t1", Username: "alice@example.org", HomeDir: home, UID: 1, GID: 1}},
		&stubOwner{username: "alice@example.org"},
		nil,
	)
	client := newTestServer(t, server)

	stream, err := client.Snapshot(context.Background(), &agentv1.SnapshotRequest{
		TenantId:       "t1",
		MailboxAddress: "alice@example.org",
		Kind:           agentv1.SnapshotKind_SNAPSHOT_KIND_RECIPIENT,
	})
	require.NoError(t, err)
	emails := map[string]bool{}
	for _, rec := range recvSnapshotRecords(t, stream) {
		emails[rec.GetMetadata()["email"]] = true
	}
	assert.True(t, emails["bob@example.org"])
	assert.True(t, emails["carol@example.org"])
}

func TestSnapshotDraftStreamsMetadataFromIndexer(t *testing.T) {
	home := t.TempDir()
	paths, err := store.PathsFor(home)
	require.NoError(t, err)
	currentSeq, err := store.NewSeq(paths).Increment(context.Background(), "alice@example.org", store.SeqKindDraft)
	require.NoError(t, err)
	updated := time.Date(2026, 5, 26, 16, 30, 0, 0, time.UTC)
	hash := strings.Repeat("a", 64)

	server := New(
		&stubIdentityResolver{id: state.TenantIdentity{TenantID: "t1", Username: "alice@example.org", HomeDir: home, UID: 1, GID: 1}},
		&stubOwner{username: "alice@example.org"},
		&stubDraftIndexer{records: []DraftIndexRecord{
			{
				TenantID:         "wrong-tenant",
				Mailbox:          "other@example.org",
				DraftID:          "draft-1",
				Revision:         "10:42",
				Subject:          "Proposal",
				ToPreview:        "bob@example.org",
				CcPreview:        "carol@example.org",
				AttachmentCount:  1,
				AttachmentHashes: []string{hash},
				UpdatedAt:        updated,
			},
			{
				DraftID:         "draft-empty",
				Revision:        "10:43",
				AttachmentCount: 0,
				UpdatedAt:       updated.Add(time.Minute),
			},
		}},
	)
	client := newTestServer(t, server)

	stream, err := client.Snapshot(context.Background(), &agentv1.SnapshotRequest{
		TenantId:       "t1",
		MailboxAddress: "Alice@Example.ORG",
		Kind:           agentv1.SnapshotKind_SNAPSHOT_KIND_DRAFT,
	})
	require.NoError(t, err)
	records := recvSnapshotRecords(t, stream)
	require.Len(t, records, 2)

	meta := records[0].GetMetadata()
	assert.Equal(t, agentv1.SnapshotKind_SNAPSHOT_KIND_DRAFT, records[0].GetKind())
	assert.Equal(t, currentSeq, records[0].GetSeq())
	assert.Equal(t, "draft", meta["kind"])
	assert.Equal(t, "t1", meta["tenant_id"])
	assert.Equal(t, "alice@example.org", meta["mailbox"])
	assert.Equal(t, "draft-1", meta["draft_id"])
	assert.Equal(t, "10:42", meta["revision"])
	assert.Equal(t, "Proposal", meta["subject"])
	assert.Equal(t, "bob@example.org", meta["to_preview"])
	assert.Equal(t, "carol@example.org", meta["cc_preview"])
	assert.Equal(t, "1", meta["attachment_count"])
	assert.Equal(t, updated.Format(time.RFC3339), meta["updated_at"])
	assert.Equal(t, "1", meta["seq"])
	var hashes []string
	require.NoError(t, json.Unmarshal([]byte(meta["attachment_hashes_json"]), &hashes))
	assert.Equal(t, []string{hash}, hashes)

	emptyMeta := records[1].GetMetadata()
	assert.Equal(t, "[]", emptyMeta["attachment_hashes_json"])
	assert.Equal(t, "0", emptyMeta["attachment_count"])
}

func TestSnapshotDraftRequiresIndexerEvenWhenSinceSeqWouldSkip(t *testing.T) {
	home := t.TempDir()
	server := New(
		&stubIdentityResolver{id: state.TenantIdentity{TenantID: "t1", Username: "alice@example.org", HomeDir: home, UID: 1, GID: 1}},
		&stubOwner{username: "alice@example.org"},
		nil,
	)
	client := newTestServer(t, server)

	stream, err := client.Snapshot(context.Background(), &agentv1.SnapshotRequest{
		TenantId:       "t1",
		MailboxAddress: "alice@example.org",
		Kind:           agentv1.SnapshotKind_SNAPSHOT_KIND_DRAFT,
		SinceSeq:       1,
	})
	require.NoError(t, err)
	_, err = stream.Recv()
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
}

func TestSnapshotDraftMapsIndexerNotConfigured(t *testing.T) {
	home := t.TempDir()
	server := New(
		&stubIdentityResolver{id: state.TenantIdentity{TenantID: "t1", Username: "alice@example.org", HomeDir: home, UID: 1, GID: 1}},
		&stubOwner{username: "alice@example.org"},
		&stubDraftIndexer{err: ErrDraftIndexerNotConfigured},
	)
	client := newTestServer(t, server)

	stream, err := client.Snapshot(context.Background(), &agentv1.SnapshotRequest{
		TenantId:       "t1",
		MailboxAddress: "alice@example.org",
		Kind:           agentv1.SnapshotKind_SNAPSHOT_KIND_DRAFT,
	})
	require.NoError(t, err)
	_, err = stream.Recv()
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
}

func TestSnapshotDraftSkipsMalformedRecords(t *testing.T) {
	home := t.TempDir()
	updated := time.Date(2026, 5, 26, 16, 30, 0, 0, time.UTC)
	server := New(
		&stubIdentityResolver{id: state.TenantIdentity{TenantID: "t1", Username: "alice@example.org", HomeDir: home, UID: 1, GID: 1}},
		&stubOwner{username: "alice@example.org"},
		&stubDraftIndexer{records: []DraftIndexRecord{
			{DraftID: "", Revision: "10:1", UpdatedAt: updated},
			{DraftID: "draft-no-revision", UpdatedAt: updated},
			{DraftID: "draft-zero-updated", Revision: "10:2"},
			{DraftID: "draft-negative-count", Revision: "10:3", AttachmentCount: -1, UpdatedAt: updated},
			{DraftID: "draft-invalid-hash", Revision: "10:4", AttachmentHashes: []string{"not-a-hash"}, UpdatedAt: updated},
			{DraftID: "draft-valid", Revision: "10:5", UpdatedAt: updated},
		}},
	)
	client := newTestServer(t, server)

	stream, err := client.Snapshot(context.Background(), &agentv1.SnapshotRequest{
		TenantId:       "t1",
		MailboxAddress: "alice@example.org",
		Kind:           agentv1.SnapshotKind_SNAPSHOT_KIND_DRAFT,
	})
	require.NoError(t, err)
	records := recvSnapshotRecords(t, stream)
	require.Len(t, records, 1)
	assert.Equal(t, "draft-valid", records[0].GetMetadata()["draft_id"])
}

func TestDraftIMAPIndexerReadsDraftRefs(t *testing.T) {
	home := t.TempDir()
	paths, err := store.PathsFor(home)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(paths.MetaDir, 0700))
	hash := strings.Repeat("b", 64)
	updated := time.Date(2026, 5, 26, 17, 45, 0, 0, time.UTC)
	require.NoError(t, os.WriteFile(paths.DraftBlobRefsFile, []byte(`{
  "draft-2": {
    "revision": "11:8",
    "attachments": ["`+hash+`"],
    "updated_at": "`+updated.Format(time.RFC3339)+`",
    "subject": "Later"
  },
  "draft-1": {
    "revision": "11:7",
    "attachments": [],
    "updated_at": "`+updated.Add(time.Minute).Format(time.RFC3339)+`",
    "subject": "Soon"
  }
}`), 0600))

	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 {
		uid = 1
	}
	if gid == 0 {
		gid = 1
	}
	indexer := NewDraftIMAPIndexer()
	records, err := indexer.IndexDrafts(context.Background(), state.TenantIdentity{
		TenantID: "t1",
		HomeDir:  home,
		UID:      uid,
		GID:      gid,
	}, "alice@example.org")
	require.NoError(t, err)
	require.Len(t, records, 2)

	assert.Equal(t, "draft-1", records[0].DraftID)
	assert.Equal(t, "11:7", records[0].Revision)
	assert.Equal(t, "Soon", records[0].Subject)
	assert.Equal(t, "alice@example.org", records[0].Mailbox)
	assert.Equal(t, "t1", records[0].TenantID)
	assert.Equal(t, "draft-2", records[1].DraftID)
	assert.Equal(t, []string{hash}, records[1].AttachmentHashes)
}

func TestSnapshotRejectsMissingTenantID(t *testing.T) {
	server := New(&stubIdentityResolver{}, &stubOwner{}, nil)
	client := newTestServer(t, server)
	stream, err := client.Snapshot(context.Background(), &agentv1.SnapshotRequest{
		MailboxAddress: "alice@example.org",
		Kind:           agentv1.SnapshotKind_SNAPSHOT_KIND_ADDRESSBOOK,
	})
	require.NoError(t, err)
	_, err = stream.Recv()
	require.Error(t, err)
}

func TestSnapshotRejectsUnsafeMailboxAddress(t *testing.T) {
	home := t.TempDir()
	server := New(
		&stubIdentityResolver{id: state.TenantIdentity{TenantID: "t1", Username: "alice@example.org", HomeDir: home, UID: 1, GID: 1}},
		&stubOwner{username: "alice@example.org"},
		nil,
	)
	client := newTestServer(t, server)

	tests := []struct {
		name    string
		mailbox string
	}{
		{name: "encoded slash", mailbox: "alice%2froot@example.org"},
		{name: "encoded nul", mailbox: "alice%00root@example.org"},
		{name: "unicode whitespace", mailbox: "ali\u2003ce@example.org"},
		{name: "oversized", mailbox: strings.Repeat("a", maxMailboxAddressBytes+1) + "@example.org"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stream, err := client.Snapshot(context.Background(), &agentv1.SnapshotRequest{
				TenantId:       "t1",
				MailboxAddress: tc.mailbox,
				Kind:           agentv1.SnapshotKind_SNAPSHOT_KIND_ADDRESSBOOK,
			})
			require.NoError(t, err)
			_, err = stream.Recv()
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
		})
	}
}

func TestSnapshotRejectsOwnerMismatch(t *testing.T) {
	server := New(
		&stubIdentityResolver{},
		&stubOwner{err: errors.New("no such tenant")},
		nil,
	)
	client := newTestServer(t, server)
	stream, err := client.Snapshot(context.Background(), &agentv1.SnapshotRequest{
		TenantId:       "t1",
		MailboxAddress: "alice@example.org",
		Kind:           agentv1.SnapshotKind_SNAPSHOT_KIND_ADDRESSBOOK,
	})
	require.NoError(t, err)
	_, err = stream.Recv()
	require.Error(t, err)
}

func TestSnapshotRejectsUnsupportedKindBeforeSinceSeqSkip(t *testing.T) {
	home := t.TempDir()
	server := New(
		&stubIdentityResolver{id: state.TenantIdentity{TenantID: "t1", Username: "alice@example.org", HomeDir: home, UID: 1, GID: 1}},
		&stubOwner{username: "alice@example.org"},
		nil,
	)
	client := newTestServer(t, server)

	stream, err := client.Snapshot(context.Background(), &agentv1.SnapshotRequest{
		TenantId:       "t1",
		MailboxAddress: "alice@example.org",
		Kind:           agentv1.SnapshotKind(999),
		SinceSeq:       1,
	})
	require.NoError(t, err)
	_, err = stream.Recv()
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestSnapshotWithStateMailboxOwnerRejectsCrossTenantMailbox(t *testing.T) {
	stateStore := openSnapshotState(t)
	home1 := t.TempDir()
	home2 := t.TempDir()
	require.NoError(t, stateStore.SaveTenantIdentity(state.TenantIdentity{
		TenantID: "tenant-1",
		Username: "alice",
		HomeDir:  home1,
		UID:      1001,
		GID:      1001,
	}))
	require.NoError(t, stateStore.SaveTenantIdentity(state.TenantIdentity{
		TenantID: "tenant-2",
		Username: "bob",
		HomeDir:  home2,
		UID:      1002,
		GID:      1002,
	}))
	require.NoError(t, orchestrator.SaveDesiredState(stateStore, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "tenant-1", Username: "alice", Status: "active"},
			{
				Id:       "tenant-2",
				Username: "bob",
				Status:   "active",
				Emails:   []*agentv1.EmailAccount{{Address: "alice@example.com"}},
			},
		},
	}))

	server := New(stateStore, NewStateMailboxOwner(stateStore), nil)
	client := newTestServer(t, server)

	stream, err := client.Snapshot(context.Background(), &agentv1.SnapshotRequest{
		TenantId:       "tenant-1",
		MailboxAddress: "alice@example.com",
		Kind:           agentv1.SnapshotKind_SNAPSHOT_KIND_ADDRESSBOOK,
	})
	require.NoError(t, err)
	_, err = stream.Recv()
	require.Error(t, err)
}

func TestSnapshotContactStreamsAllRecordsWhenPageSizeSet(t *testing.T) {
	home := t.TempDir()
	cards := map[string]string{}
	for i := 0; i < 8; i++ {
		uid := "uid-" + string(rune('a'+i))
		cards[uid+".vcf"] = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:" + uid + "\r\nFN:Person\r\nEND:VCARD\r\n"
	}
	seedAddressbook(t, home, "contacts", cards)

	server := New(
		&stubIdentityResolver{id: state.TenantIdentity{TenantID: "t1", Username: "alice@example.org", HomeDir: home, UID: 1, GID: 1}},
		&stubOwner{username: "alice@example.org"},
		nil,
	)
	client := newTestServer(t, server)

	stream, err := client.Snapshot(context.Background(), &agentv1.SnapshotRequest{
		TenantId:       "t1",
		MailboxAddress: "alice@example.org",
		Kind:           agentv1.SnapshotKind_SNAPSHOT_KIND_CONTACT,
		PageSize:       3,
	})
	require.NoError(t, err)
	assert.Len(t, recvSnapshotRecords(t, stream), 8)
}

func TestSnapshotSkipsWhenSinceSeqMatchesCurrentAddressbookSeq(t *testing.T) {
	home := t.TempDir()
	seedAddressbook(t, home, "contacts", map[string]string{
		"alice.vcf": "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:alice\r\nFN:Alice\r\nEND:VCARD\r\n",
	})
	paths, err := store.PathsFor(home)
	require.NoError(t, err)
	currentSeq, err := store.NewSeq(paths).Increment(context.Background(), "alice@example.org", store.SeqKindAddressbook)
	require.NoError(t, err)

	server := New(
		&stubIdentityResolver{id: state.TenantIdentity{TenantID: "t1", Username: "alice@example.org", HomeDir: home, UID: 1, GID: 1}},
		&stubOwner{username: "alice@example.org"},
		nil,
	)
	client := newTestServer(t, server)

	stream, err := client.Snapshot(context.Background(), &agentv1.SnapshotRequest{
		TenantId:       "t1",
		MailboxAddress: "alice@example.org",
		Kind:           agentv1.SnapshotKind_SNAPSHOT_KIND_CONTACT,
		SinceSeq:       currentSeq,
	})
	require.NoError(t, err)
	assert.Empty(t, recvSnapshotRecords(t, stream))
}

func TestSnapshotAttachesCurrentAddressbookSeq(t *testing.T) {
	home := t.TempDir()
	seedAddressbook(t, home, "contacts", map[string]string{
		"alice.vcf": "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:alice\r\nFN:Alice\r\nEND:VCARD\r\n",
	})
	paths, err := store.PathsFor(home)
	require.NoError(t, err)
	currentSeq, err := store.NewSeq(paths).Increment(context.Background(), "alice@example.org", store.SeqKindAddressbook)
	require.NoError(t, err)

	server := New(
		&stubIdentityResolver{id: state.TenantIdentity{TenantID: "t1", Username: "alice@example.org", HomeDir: home, UID: 1, GID: 1}},
		&stubOwner{username: "alice@example.org"},
		nil,
	)
	client := newTestServer(t, server)

	stream, err := client.Snapshot(context.Background(), &agentv1.SnapshotRequest{
		TenantId:       "t1",
		MailboxAddress: "alice@example.org",
		Kind:           agentv1.SnapshotKind_SNAPSHOT_KIND_CONTACT,
	})
	require.NoError(t, err)
	records := recvSnapshotRecords(t, stream)
	require.Len(t, records, 1)
	assert.Equal(t, currentSeq, records[0].GetSeq())
}

func TestSnapshotRejectsSymlinkedContactFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on some Windows hosts")
	}
	home := t.TempDir()
	seedAddressbook(t, home, "contacts", nil)
	secret := filepath.Join(t.TempDir(), "secret.vcf")
	require.NoError(t, os.WriteFile(secret, []byte("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:secret\r\nFN:Secret\r\nEND:VCARD\r\n"), 0600))
	require.NoError(t, os.Symlink(secret, filepath.Join(home, ".dav", "addressbooks", "contacts", "secret.vcf")))

	server := New(
		&stubIdentityResolver{id: state.TenantIdentity{TenantID: "t1", Username: "alice@example.org", HomeDir: home, UID: 1, GID: 1}},
		&stubOwner{username: "alice@example.org"},
		nil,
	)
	client := newTestServer(t, server)

	stream, err := client.Snapshot(context.Background(), &agentv1.SnapshotRequest{
		TenantId:       "t1",
		MailboxAddress: "alice@example.org",
		Kind:           agentv1.SnapshotKind_SNAPSHOT_KIND_CONTACT,
	})
	require.NoError(t, err)
	_, err = stream.Recv()
	require.Error(t, err)
}

func TestSnapshotRejectsOversizedContactFile(t *testing.T) {
	home := t.TempDir()
	seedAddressbook(t, home, "contacts", map[string]string{
		"huge.vcf": strings.Repeat("A", int(maxSnapshotContactBytes)+1),
	})

	server := New(
		&stubIdentityResolver{id: state.TenantIdentity{TenantID: "t1", Username: "alice@example.org", HomeDir: home, UID: 1, GID: 1}},
		&stubOwner{username: "alice@example.org"},
		nil,
	)
	client := newTestServer(t, server)

	stream, err := client.Snapshot(context.Background(), &agentv1.SnapshotRequest{
		TenantId:       "t1",
		MailboxAddress: "alice@example.org",
		Kind:           agentv1.SnapshotKind_SNAPSHOT_KIND_CONTACT,
	})
	require.NoError(t, err)
	_, err = stream.Recv()
	require.Error(t, err)
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))
}

func TestStateMailboxOwnerResolvesActiveMailboxForTenant(t *testing.T) {
	store := openSnapshotState(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "tenant-1",
			Username: "alice",
			Status:   "active",
			Emails:   []*agentv1.EmailAccount{{Address: "Alice@Example.COM"}},
		}},
	}))

	owner := NewStateMailboxOwner(store)
	username, err := owner.OwnerUsername(context.Background(), "tenant-1", " alice@example.com ")
	require.NoError(t, err)
	assert.Equal(t, "alice", username)
}

func TestStateMailboxOwnerRejectsCrossTenantMailbox(t *testing.T) {
	store := openSnapshotState(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "tenant-1", Username: "alice", Status: "active"},
			{
				Id:       "tenant-2",
				Username: "bob",
				Status:   "active",
				Emails:   []*agentv1.EmailAccount{{Address: "alice@example.com"}},
			},
		},
	}))

	owner := NewStateMailboxOwner(store)
	_, err := owner.OwnerUsername(context.Background(), "tenant-1", "alice@example.com")
	require.ErrorIs(t, err, ErrMailboxOwnerNotFound)
}
