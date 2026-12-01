package importsvc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-ical"
	"github.com/emersion/go-vcard"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/backend"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/recipient"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/store"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func encodeICal(t *testing.T, uid, summary string) []byte {
	t.Helper()
	cal := ical.NewCalendar()
	cal.Props.SetText(ical.PropProductID, "-//phpanel test//EN")
	cal.Props.SetText(ical.PropVersion, "2.0")
	event := ical.NewEvent()
	event.Props.SetText(ical.PropUID, uid)
	event.Props.SetText(ical.PropSummary, summary)
	start := time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)
	event.Props.SetDateTime(ical.PropDateTimeStamp, start.Add(-time.Hour).UTC())
	event.Props.SetDateTime(ical.PropDateTimeStart, start.UTC())
	event.Props.SetDateTime(ical.PropDateTimeEnd, start.Add(time.Hour).UTC())
	cal.Children = append(cal.Children, event.Component)
	var buf strings.Builder
	require.NoError(t, ical.NewEncoder(&buf).Encode(cal))
	return []byte(buf.String())
}

type stubIdentity struct {
	id  state.TenantIdentity
	err error
}

func (s stubIdentity) LoadTenantIdentity(_, _ string) (state.TenantIdentity, error) {
	return s.id, s.err
}

type stubOwner struct {
	username string
	err      error
}

func (s stubOwner) OwnerUsername(_ context.Context, _, _ string) (string, error) {
	return s.username, s.err
}

func nonRootUID() int {
	uid := os.Getuid()
	if uid == 0 {
		return 1
	}
	return uid
}

func nonRootGID() int {
	gid := os.Getgid()
	if gid == 0 {
		return 1
	}
	return gid
}

func newTestServer(t *testing.T, home string) (*Server, state.TenantIdentity) {
	t.Helper()
	id := state.TenantIdentity{
		TenantID:   "tenant-1",
		Username:   "alice@example.org",
		HomeDir:    home,
		UID:        nonRootUID(),
		GID:        nonRootGID(),
		ResolvedAt: time.Now().UTC(),
	}
	recorder := func(paths store.Paths, ident state.TenantIdentity) (*recipient.Recorder, error) {
		return recipient.New(recipient.Config{Paths: paths, Identity: ident})
	}
	srv, err := New(stubIdentity{id: id}, stubOwner{username: "alice@example.org"}, backend.New(), recorder)
	require.NoError(t, err)
	return srv, id
}

func newTestServerWithIdentity(t *testing.T, id state.TenantIdentity, ownerUsername string) *Server {
	t.Helper()
	recorder := func(paths store.Paths, ident state.TenantIdentity) (*recipient.Recorder, error) {
		return recipient.New(recipient.Config{Paths: paths, Identity: ident})
	}
	srv, err := New(stubIdentity{id: id}, stubOwner{username: ownerUsername}, backend.New(), recorder)
	require.NoError(t, err)
	return srv
}

func encodeVCard(t *testing.T, uid, fn, email string) []byte {
	t.Helper()
	card := vcard.Card{}
	card.SetValue(vcard.FieldVersion, "4.0")
	card.SetValue(vcard.FieldUID, uid)
	card.SetValue(vcard.FieldFormattedName, fn)
	card.AddValue(vcard.FieldEmail, email)
	var buf strings.Builder
	require.NoError(t, vcard.NewEncoder(&buf).Encode(card))
	return []byte(buf.String())
}

func TestCreateAddressBookHappyPath(t *testing.T) {
	home := t.TempDir()
	srv, id := newTestServer(t, home)

	resp, err := srv.CreateAddressBook(context.Background(), &agentv1.CreateAddressBookRequest{
		TenantId:       id.TenantID,
		MailboxAddress: "alice@example.org",
		Slug:           "team",
	})
	require.NoError(t, err)
	assert.Equal(t, "team", resp.GetSlug())
	assert.False(t, resp.GetAlreadyExisted())

	paths, err := store.PathsFor(home)
	require.NoError(t, err)
	_, err = os.Stat(filepath.Join(paths.AddressbooksDir, "team"))
	require.NoError(t, err)
}

func TestCreateAddressBookIsIdempotent(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	req := &agentv1.CreateAddressBookRequest{
		TenantId:       id.TenantID,
		MailboxAddress: "alice@example.org",
		Slug:           "team",
	}
	first, err := srv.CreateAddressBook(context.Background(), req)
	require.NoError(t, err)
	assert.False(t, first.GetAlreadyExisted())

	second, err := srv.CreateAddressBook(context.Background(), req)
	require.NoError(t, err)
	assert.True(t, second.GetAlreadyExisted(), "re-import must report already_existed=true")
}

func TestCreateAddressBookAdvancesMailboxSeqWhenTenantUsernameDiffers(t *testing.T) {
	home := t.TempDir()
	id := state.TenantIdentity{
		TenantID:   "tenant-1",
		Username:   "alice",
		HomeDir:    home,
		UID:        nonRootUID(),
		GID:        nonRootGID(),
		ResolvedAt: time.Now().UTC(),
	}
	srv := newTestServerWithIdentity(t, id, "alice")

	_, err := srv.CreateAddressBook(context.Background(), &agentv1.CreateAddressBookRequest{
		TenantId:       id.TenantID,
		MailboxAddress: "alice@example.org",
		Slug:           "team",
	})
	require.NoError(t, err)

	paths, err := store.PathsFor(home)
	require.NoError(t, err)
	seqStore := store.NewSeq(paths)
	mailboxSeq, err := seqStore.Read(context.Background(), "alice@example.org", store.SeqKindAddressbook)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), mailboxSeq)
}

func TestCreateAddressBookRejectsMissingTenantOrMailbox(t *testing.T) {
	srv, _ := newTestServer(t, t.TempDir())
	cases := []struct {
		name string
		req  *agentv1.CreateAddressBookRequest
		want codes.Code
	}{
		{"missing tenant", &agentv1.CreateAddressBookRequest{MailboxAddress: "alice@example.org", Slug: "x"}, codes.InvalidArgument},
		{"missing mailbox", &agentv1.CreateAddressBookRequest{TenantId: "t", Slug: "x"}, codes.InvalidArgument},
		{"missing slug", &agentv1.CreateAddressBookRequest{TenantId: "t", MailboxAddress: "alice@example.org"}, codes.InvalidArgument},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := srv.CreateAddressBook(context.Background(), tc.req)
			require.Error(t, err)
			st, ok := status.FromError(err)
			require.True(t, ok)
			assert.Equal(t, tc.want, st.Code())
		})
	}
}

func TestCreateAddressBookRejectsBadSlug(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	_, err := srv.CreateAddressBook(context.Background(), &agentv1.CreateAddressBookRequest{
		TenantId:       id.TenantID,
		MailboxAddress: "alice@example.org",
		Slug:           "../escape",
	})
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
}

func TestCreateAddressBookSurfacesOwnerLookupFailure(t *testing.T) {
	id := state.TenantIdentity{TenantID: "t", Username: "alice@example.org", HomeDir: t.TempDir(), UID: 1, GID: 1}
	recorder := func(paths store.Paths, ident state.TenantIdentity) (*recipient.Recorder, error) {
		return recipient.New(recipient.Config{Paths: paths, Identity: ident})
	}
	srv, err := New(stubIdentity{id: id}, stubOwner{err: errors.New("not found")}, backend.New(), recorder)
	require.NoError(t, err)
	_, err = srv.CreateAddressBook(context.Background(), &agentv1.CreateAddressBookRequest{
		TenantId: "t", MailboxAddress: "alice@example.org", Slug: "team",
	})
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.PermissionDenied, st.Code())
}

func TestPutContactWritesBody(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	_, err := srv.CreateAddressBook(context.Background(), &agentv1.CreateAddressBookRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", Slug: "team",
	})
	require.NoError(t, err)
	body := encodeVCard(t, "bob-uid", "Bob", "bob@example.org")

	resp, err := srv.PutContact(context.Background(), &agentv1.PutContactRequest{
		TenantId:        id.TenantID,
		MailboxAddress:  "alice@example.org",
		AddressbookSlug: "team",
		ResourceName:    "bob.vcf",
		Vcard:           body,
	})
	require.NoError(t, err)
	assert.NotEmpty(t, resp.GetEtag())
	assert.False(t, resp.GetAlreadyExisted())
}

func TestPutContactConflictReturnsFailedPrecondition(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	_, err := srv.CreateAddressBook(context.Background(), &agentv1.CreateAddressBookRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", Slug: "team",
	})
	require.NoError(t, err)
	first := encodeVCard(t, "bob-uid", "Bob", "bob@example.org")
	second := encodeVCard(t, "bob-uid", "Bob Renamed", "bob@example.org")

	_, err = srv.PutContact(context.Background(), &agentv1.PutContactRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", AddressbookSlug: "team", ResourceName: "bob.vcf", Vcard: first,
	})
	require.NoError(t, err)

	_, err = srv.PutContact(context.Background(), &agentv1.PutContactRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", AddressbookSlug: "team", ResourceName: "bob.vcf", Vcard: second,
	})
	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.FailedPrecondition, st.Code())
	assert.Contains(t, st.Message(), "contact body mismatch")
}

func TestPutContactMissingAddressBookReturnsFailedPrecondition(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	_, err := srv.PutContact(context.Background(), &agentv1.PutContactRequest{
		TenantId:        id.TenantID,
		MailboxAddress:  "alice@example.org",
		AddressbookSlug: "missing",
		ResourceName:    "bob.vcf",
		Vcard:           encodeVCard(t, "bob-uid", "Bob", "bob@example.org"),
	})
	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.FailedPrecondition, st.Code())
	assert.Contains(t, st.Message(), "addressbook collection missing")
}

func TestPutContactIdempotentOnSameBody(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	_, err := srv.CreateAddressBook(context.Background(), &agentv1.CreateAddressBookRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", Slug: "team",
	})
	require.NoError(t, err)
	body := encodeVCard(t, "bob-uid", "Bob", "bob@example.org")
	req := &agentv1.PutContactRequest{TenantId: id.TenantID, MailboxAddress: "alice@example.org", AddressbookSlug: "team", ResourceName: "bob.vcf", Vcard: body}

	first, err := srv.PutContact(context.Background(), req)
	require.NoError(t, err)
	assert.False(t, first.GetAlreadyExisted())

	second, err := srv.PutContact(context.Background(), req)
	require.NoError(t, err)
	assert.True(t, second.GetAlreadyExisted(), "identical body must report already_existed=true")
	assert.Equal(t, first.GetEtag(), second.GetEtag())
}

func TestPutContactAdvancesMailboxSeqWhenTenantUsernameDiffers(t *testing.T) {
	home := t.TempDir()
	id := state.TenantIdentity{
		TenantID:   "tenant-1",
		Username:   "alice",
		HomeDir:    home,
		UID:        nonRootUID(),
		GID:        nonRootGID(),
		ResolvedAt: time.Now().UTC(),
	}
	srv := newTestServerWithIdentity(t, id, "alice")

	_, err := srv.CreateAddressBook(context.Background(), &agentv1.CreateAddressBookRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", Slug: "team",
	})
	require.NoError(t, err)
	_, err = srv.PutContact(context.Background(), &agentv1.PutContactRequest{
		TenantId:        id.TenantID,
		MailboxAddress:  "alice@example.org",
		AddressbookSlug: "team",
		ResourceName:    "bob.vcf",
		Vcard:           encodeVCard(t, "bob-uid", "Bob", "bob@example.org"),
	})
	require.NoError(t, err)

	paths, err := store.PathsFor(home)
	require.NoError(t, err)
	seqStore := store.NewSeq(paths)
	mailboxSeq, err := seqStore.Read(context.Background(), "alice@example.org", store.SeqKindAddressbook)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), mailboxSeq)
}

func TestPutContactRejectsMalformedBody(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	_, err := srv.CreateAddressBook(context.Background(), &agentv1.CreateAddressBookRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", Slug: "team",
	})
	require.NoError(t, err)
	_, err = srv.PutContact(context.Background(), &agentv1.PutContactRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", AddressbookSlug: "team", ResourceName: "bob.vcf", Vcard: []byte("not a vcard"),
	})
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
}

func TestPutContactRejectsOversizedBodyBeforeParse(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	_, err := srv.CreateAddressBook(context.Background(), &agentv1.CreateAddressBookRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", Slug: "team",
	})
	require.NoError(t, err)
	huge := make([]byte, 4*1024*1024+1)
	for i := range huge {
		huge[i] = 'x'
	}
	_, err = srv.PutContact(context.Background(), &agentv1.PutContactRequest{
		TenantId:        id.TenantID,
		MailboxAddress:  "alice@example.org",
		AddressbookSlug: "team",
		ResourceName:    "bob.vcf",
		Vcard:           huge,
	})
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
	assert.Contains(t, st.Message(), "exceeds")
}

func TestPutContactRejectsMissingFields(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	cases := []struct {
		name string
		req  *agentv1.PutContactRequest
	}{
		{"missing slug", &agentv1.PutContactRequest{TenantId: id.TenantID, MailboxAddress: "alice@example.org", ResourceName: "bob.vcf", Vcard: []byte("BEGIN:VCARD\nEND:VCARD\n")}},
		{"missing resource", &agentv1.PutContactRequest{TenantId: id.TenantID, MailboxAddress: "alice@example.org", AddressbookSlug: "team", Vcard: []byte("BEGIN:VCARD\nEND:VCARD\n")}},
		{"empty body", &agentv1.PutContactRequest{TenantId: id.TenantID, MailboxAddress: "alice@example.org", AddressbookSlug: "team", ResourceName: "bob.vcf"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := srv.PutContact(context.Background(), tc.req)
			require.Error(t, err)
			st, _ := status.FromError(err)
			assert.Equal(t, codes.InvalidArgument, st.Code())
		})
	}
}

func TestPutContactRejectsResourceNameInvisibleToSnapshots(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	_, err := srv.CreateAddressBook(context.Background(), &agentv1.CreateAddressBookRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", Slug: "team",
	})
	require.NoError(t, err)
	_, err = srv.PutContact(context.Background(), &agentv1.PutContactRequest{
		TenantId:        id.TenantID,
		MailboxAddress:  "alice@example.org",
		AddressbookSlug: "team",
		ResourceName:    "bob",
		Vcard:           encodeVCard(t, "bob-uid", "Bob", "bob@example.org"),
	})
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
	assert.Contains(t, st.Message(), ".vcf")
}

func TestAppendRecipientHistoryImportsAndIsIdempotent(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	stamp := time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)
	req := &agentv1.AppendRecipientHistoryRequest{
		TenantId:       id.TenantID,
		MailboxAddress: "alice@example.org",
		Entries: []*agentv1.RecipientEntry{
			{EmailLower: "bob@example.org", DisplayName: "Bob", HitCount: 5, LastSeenAt: timestamppb.New(stamp)},
			{EmailLower: "carol@example.org", HitCount: 2, LastSeenAt: timestamppb.New(stamp)},
		},
	}
	first, err := srv.AppendRecipientHistory(context.Background(), req)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), first.GetImported())
	assert.Equal(t, uint64(0), first.GetSkipped())

	second, err := srv.AppendRecipientHistory(context.Background(), req)
	require.NoError(t, err)
	assert.Equal(t, uint64(0), second.GetImported(), "re-import must noop")
	assert.Equal(t, uint64(2), second.GetSkipped())
}

func TestAppendRecipientHistoryEmptyBatchIsNoOp(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	resp, err := srv.AppendRecipientHistory(context.Background(), &agentv1.AppendRecipientHistoryRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org",
	})
	require.NoError(t, err)
	assert.Equal(t, uint64(0), resp.GetImported())
	assert.Equal(t, uint64(0), resp.GetSkipped())
}

func TestAppendRecipientHistoryRejectsBadAddress(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	stamp := time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)
	_, err := srv.AppendRecipientHistory(context.Background(), &agentv1.AppendRecipientHistoryRequest{
		TenantId:       id.TenantID,
		MailboxAddress: "alice@example.org",
		Entries: []*agentv1.RecipientEntry{
			{EmailLower: "not-an-address", HitCount: 1, LastSeenAt: timestamppb.New(stamp)},
		},
	})
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
}

func TestAppendRecipientHistoryRejectsMissingTimestamp(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	_, err := srv.AppendRecipientHistory(context.Background(), &agentv1.AppendRecipientHistoryRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org",
		Entries: []*agentv1.RecipientEntry{
			{EmailLower: "bob@example.org", HitCount: 1},
		},
	})
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
}

func TestAppendRecipientHistoryRejectsMalformedTimestamp(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	_, err := srv.AppendRecipientHistory(context.Background(), &agentv1.AppendRecipientHistoryRequest{
		TenantId:       id.TenantID,
		MailboxAddress: "alice@example.org",
		Entries: []*agentv1.RecipientEntry{
			{
				EmailLower: "bob@example.org",
				HitCount:   1,
				LastSeenAt: &timestamppb.Timestamp{Seconds: 1_767_605_400, Nanos: 1_000_000_000},
			},
		},
	})
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
	assert.Contains(t, st.Message(), "invalid last_seen_at")
}

func TestCreateAddressBookCanceledContextReturnsCanceled(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := srv.CreateAddressBook(ctx, &agentv1.CreateAddressBookRequest{
		TenantId:       id.TenantID,
		MailboxAddress: "alice@example.org",
		Slug:           "team",
	})
	require.Error(t, err)
	assert.Equal(t, codes.Canceled, status.Code(err))
}

func TestCreateCalendarHappyPath(t *testing.T) {
	home := t.TempDir()
	srv, id := newTestServer(t, home)

	resp, err := srv.CreateCalendar(context.Background(), &agentv1.CreateCalendarRequest{
		TenantId:       id.TenantID,
		MailboxAddress: "alice@example.org",
		Slug:           "team",
	})
	require.NoError(t, err)
	assert.Equal(t, "team", resp.GetSlug())
	assert.False(t, resp.GetAlreadyExisted())

	paths, err := store.PathsFor(home)
	require.NoError(t, err)
	_, err = os.Stat(filepath.Join(paths.CalendarsDir, "team"))
	require.NoError(t, err)
}

func TestCreateCalendarIsIdempotent(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	req := &agentv1.CreateCalendarRequest{
		TenantId:       id.TenantID,
		MailboxAddress: "alice@example.org",
		Slug:           "team",
	}
	first, err := srv.CreateCalendar(context.Background(), req)
	require.NoError(t, err)
	assert.False(t, first.GetAlreadyExisted())

	second, err := srv.CreateCalendar(context.Background(), req)
	require.NoError(t, err)
	assert.True(t, second.GetAlreadyExisted(), "re-import must report already_existed=true")
}

func TestCreateCalendarAdvancesMailboxSeqWhenTenantUsernameDiffers(t *testing.T) {
	home := t.TempDir()
	id := state.TenantIdentity{
		TenantID:   "tenant-1",
		Username:   "alice",
		HomeDir:    home,
		UID:        nonRootUID(),
		GID:        nonRootGID(),
		ResolvedAt: time.Now().UTC(),
	}
	srv := newTestServerWithIdentity(t, id, "alice")

	_, err := srv.CreateCalendar(context.Background(), &agentv1.CreateCalendarRequest{
		TenantId:       id.TenantID,
		MailboxAddress: "alice@example.org",
		Slug:           "team",
	})
	require.NoError(t, err)

	paths, err := store.PathsFor(home)
	require.NoError(t, err)
	seqStore := store.NewSeq(paths)
	mailboxSeq, err := seqStore.Read(context.Background(), "alice@example.org", store.SeqKindCalendar)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), mailboxSeq)
}

func TestCreateCalendarRejectsMissingTenantOrMailbox(t *testing.T) {
	srv, _ := newTestServer(t, t.TempDir())
	cases := []struct {
		name string
		req  *agentv1.CreateCalendarRequest
		want codes.Code
	}{
		{"missing tenant", &agentv1.CreateCalendarRequest{MailboxAddress: "alice@example.org", Slug: "x"}, codes.InvalidArgument},
		{"missing mailbox", &agentv1.CreateCalendarRequest{TenantId: "t", Slug: "x"}, codes.InvalidArgument},
		{"missing slug", &agentv1.CreateCalendarRequest{TenantId: "t", MailboxAddress: "alice@example.org"}, codes.InvalidArgument},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := srv.CreateCalendar(context.Background(), tc.req)
			require.Error(t, err)
			st, ok := status.FromError(err)
			require.True(t, ok)
			assert.Equal(t, tc.want, st.Code())
		})
	}
}

func TestCreateCalendarRejectsBadSlug(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	_, err := srv.CreateCalendar(context.Background(), &agentv1.CreateCalendarRequest{
		TenantId:       id.TenantID,
		MailboxAddress: "alice@example.org",
		Slug:           "../escape",
	})
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
}

func TestPutEventWritesBody(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	_, err := srv.CreateCalendar(context.Background(), &agentv1.CreateCalendarRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", Slug: "team",
	})
	require.NoError(t, err)
	body := encodeICal(t, "evt-uid", "Standup")

	resp, err := srv.PutEvent(context.Background(), &agentv1.PutEventRequest{
		TenantId:       id.TenantID,
		MailboxAddress: "alice@example.org",
		CalendarSlug:   "team",
		ResourceName:   "evt.ics",
		Ical:           body,
	})
	require.NoError(t, err)
	assert.NotEmpty(t, resp.GetEtag())
	assert.False(t, resp.GetAlreadyExisted())
}

func TestPutEventConflictReturnsFailedPrecondition(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	_, err := srv.CreateCalendar(context.Background(), &agentv1.CreateCalendarRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", Slug: "team",
	})
	require.NoError(t, err)
	first := encodeICal(t, "evt-uid", "Standup")
	second := encodeICal(t, "evt-uid", "Standup Renamed")

	_, err = srv.PutEvent(context.Background(), &agentv1.PutEventRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", CalendarSlug: "team", ResourceName: "evt.ics", Ical: first,
	})
	require.NoError(t, err)

	_, err = srv.PutEvent(context.Background(), &agentv1.PutEventRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", CalendarSlug: "team", ResourceName: "evt.ics", Ical: second,
	})
	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.FailedPrecondition, st.Code())
	assert.Contains(t, st.Message(), "event body mismatch")
}

func TestPutEventMissingCalendarReturnsFailedPrecondition(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	_, err := srv.PutEvent(context.Background(), &agentv1.PutEventRequest{
		TenantId:       id.TenantID,
		MailboxAddress: "alice@example.org",
		CalendarSlug:   "missing",
		ResourceName:   "evt.ics",
		Ical:           encodeICal(t, "evt-uid", "Standup"),
	})
	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.FailedPrecondition, st.Code())
	assert.Contains(t, st.Message(), "calendar collection missing")
}

func TestPutEventIdempotentOnSameBody(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	_, err := srv.CreateCalendar(context.Background(), &agentv1.CreateCalendarRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", Slug: "team",
	})
	require.NoError(t, err)
	body := encodeICal(t, "evt-uid", "Standup")
	req := &agentv1.PutEventRequest{TenantId: id.TenantID, MailboxAddress: "alice@example.org", CalendarSlug: "team", ResourceName: "evt.ics", Ical: body}

	first, err := srv.PutEvent(context.Background(), req)
	require.NoError(t, err)
	assert.False(t, first.GetAlreadyExisted())

	second, err := srv.PutEvent(context.Background(), req)
	require.NoError(t, err)
	assert.True(t, second.GetAlreadyExisted(), "identical body must report already_existed=true")
	assert.Equal(t, first.GetEtag(), second.GetEtag())
}

func TestPutEventRejectsMalformedBody(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	_, err := srv.CreateCalendar(context.Background(), &agentv1.CreateCalendarRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", Slug: "team",
	})
	require.NoError(t, err)
	_, err = srv.PutEvent(context.Background(), &agentv1.PutEventRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", CalendarSlug: "team", ResourceName: "evt.ics", Ical: []byte("not an ical"),
	})
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
}

func TestPutEventRejectsICalWithoutMasterEvent(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	_, err := srv.CreateCalendar(context.Background(), &agentv1.CreateCalendarRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", Slug: "team",
	})
	require.NoError(t, err)
	_, err = srv.PutEvent(context.Background(), &agentv1.PutEventRequest{
		TenantId:       id.TenantID,
		MailboxAddress: "alice@example.org",
		CalendarSlug:   "team",
		ResourceName:   "evt.ics",
		Ical:           []byte("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n"),
	})
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
	assert.Contains(t, st.Message(), "no master VEVENT")
}

func TestPutEventRejectsOversizedBodyBeforeParse(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	_, err := srv.CreateCalendar(context.Background(), &agentv1.CreateCalendarRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", Slug: "team",
	})
	require.NoError(t, err)
	huge := make([]byte, 1*1024*1024+1)
	for i := range huge {
		huge[i] = 'x'
	}
	_, err = srv.PutEvent(context.Background(), &agentv1.PutEventRequest{
		TenantId:       id.TenantID,
		MailboxAddress: "alice@example.org",
		CalendarSlug:   "team",
		ResourceName:   "evt.ics",
		Ical:           huge,
	})
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
	assert.Contains(t, st.Message(), "exceeds")
}

func TestPutEventRejectsMissingFields(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	cases := []struct {
		name string
		req  *agentv1.PutEventRequest
	}{
		{"missing slug", &agentv1.PutEventRequest{TenantId: id.TenantID, MailboxAddress: "alice@example.org", ResourceName: "evt.ics", Ical: []byte("BEGIN:VCALENDAR\nEND:VCALENDAR\n")}},
		{"missing resource", &agentv1.PutEventRequest{TenantId: id.TenantID, MailboxAddress: "alice@example.org", CalendarSlug: "team", Ical: []byte("BEGIN:VCALENDAR\nEND:VCALENDAR\n")}},
		{"empty body", &agentv1.PutEventRequest{TenantId: id.TenantID, MailboxAddress: "alice@example.org", CalendarSlug: "team", ResourceName: "evt.ics"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := srv.PutEvent(context.Background(), tc.req)
			require.Error(t, err)
			st, _ := status.FromError(err)
			assert.Equal(t, codes.InvalidArgument, st.Code())
		})
	}
}

func TestPutEventRejectsResourceNameInvisibleToSnapshots(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	_, err := srv.CreateCalendar(context.Background(), &agentv1.CreateCalendarRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", Slug: "team",
	})
	require.NoError(t, err)
	_, err = srv.PutEvent(context.Background(), &agentv1.PutEventRequest{
		TenantId:       id.TenantID,
		MailboxAddress: "alice@example.org",
		CalendarSlug:   "team",
		ResourceName:   "evt",
		Ical:           encodeICal(t, "evt-uid", "Standup"),
	})
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
	assert.Contains(t, st.Message(), ".ics")
}

func TestNewValidatesDependencies(t *testing.T) {
	rec := func(store.Paths, state.TenantIdentity) (*recipient.Recorder, error) { return nil, nil }
	_, err := New(nil, stubOwner{}, backend.New(), rec)
	require.Error(t, err)
	_, err = New(stubIdentity{}, nil, backend.New(), rec)
	require.Error(t, err)
	_, err = New(stubIdentity{}, stubOwner{}, nil, rec)
	require.Error(t, err)
	_, err = New(stubIdentity{}, stubOwner{}, backend.New(), nil)
	require.Error(t, err)
}
