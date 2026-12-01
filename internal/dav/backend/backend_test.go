package backend

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-ical"
	"github.com/emersion/go-vcard"
	"github.com/emersion/go-webdav"
	wcaldav "github.com/emersion/go-webdav/caldav"
	wcarddav "github.com/emersion/go-webdav/carddav"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/dav/store"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func testIdentity(t *testing.T, home string) state.TenantIdentity {
	t.Helper()
	uid := os.Getuid()
	if uid == 0 {
		uid = 1
	}
	gid := os.Getgid()
	if gid == 0 {
		gid = 1
	}
	return state.TenantIdentity{
		TenantID:   "tenant-1",
		Username:   "alice@example.org",
		HomeDir:    home,
		UID:        uid,
		GID:        gid,
		ResolvedAt: time.Now().UTC(),
	}
}

func authCtx(t *testing.T, home string) context.Context {
	t.Helper()
	return ContextWithAuth(context.Background(), testIdentity(t, home))
}

func testCalendar(uid, summary string, start, end time.Time) *ical.Calendar {
	cal := ical.NewCalendar()
	cal.Props.SetText(ical.PropProductID, "-//phpanel test//EN")
	cal.Props.SetText(ical.PropVersion, "2.0")
	event := ical.NewEvent()
	event.Props.SetText(ical.PropUID, uid)
	event.Props.SetText(ical.PropSummary, summary)
	event.Props.SetDateTime(ical.PropDateTimeStamp, start.Add(-time.Hour).UTC())
	event.Props.SetDateTime(ical.PropDateTimeStart, start.UTC())
	event.Props.SetDateTime(ical.PropDateTimeEnd, end.UTC())
	cal.Children = append(cal.Children, event.Component)
	return cal
}

func testCard(uid, name string, emails ...string) vcard.Card {
	card := vcard.Card{}
	card.SetValue(vcard.FieldVersion, "4.0")
	card.SetValue(vcard.FieldUID, uid)
	card.SetValue(vcard.FieldFormattedName, name)
	for _, email := range emails {
		card.AddValue(vcard.FieldEmail, email)
	}
	return card
}

func quotedETag(t *testing.T, etag string) webdav.ConditionalMatch {
	t.Helper()
	require.NotEmpty(t, etag)
	require.NotContains(t, etag, `"`, "go-webdav backends must return unquoted ETag values")
	return webdav.ConditionalMatch(strconv.Quote(etag))
}

func TestPrincipalAndHomeSetPaths(t *testing.T) {
	b := New()
	ctx := authCtx(t, t.TempDir())
	p, err := b.CurrentUserPrincipal(ctx)
	require.NoError(t, err)
	assert.Equal(t, "/dav/principals/alice@example.org/", p)
	cal, err := b.CalendarHomeSetPath(ctx)
	require.NoError(t, err)
	assert.Equal(t, "/dav/calendar/alice@example.org/", cal)
	ab, err := b.AddressBookHomeSetPath(ctx)
	require.NoError(t, err)
	assert.Equal(t, "/dav/contacts/alice@example.org/", ab)
}

func TestPrincipalRequiresAuth(t *testing.T) {
	b := New()
	_, err := b.CurrentUserPrincipal(context.Background())
	require.ErrorIs(t, err, ErrAuthMissing)
}

func TestListCalendarsSeedsDefaultAndReturnsCollection(t *testing.T) {
	home := t.TempDir()
	b := New()
	cals, err := b.ListCalendars(authCtx(t, home))
	require.NoError(t, err)
	require.Len(t, cals, 1)
	assert.Equal(t, "default", cals[0].Name)
	assert.Equal(t, "/dav/calendar/alice@example.org/default/", cals[0].Path)
}

func TestListAddressBooksSeedsDefault(t *testing.T) {
	home := t.TempDir()
	b := New()
	books, err := b.ListAddressBooks(authCtx(t, home))
	require.NoError(t, err)
	require.Len(t, books, 1)
	assert.Equal(t, "contacts", books[0].Name)
}

func TestPutAndGetCalendarObjectRoundTrip(t *testing.T) {
	home := t.TempDir()
	b := New()
	ctx := authCtx(t, home)

	url := "/dav/calendar/alice@example.org/default/evt-1.ics"
	got, err := b.PutCalendarObject(ctx, url, testCalendar("evt-1@example.org", "Hello", time.Now(), time.Now().Add(time.Hour)), &wcaldav.PutCalendarObjectOptions{})
	require.NoError(t, err)
	require.NotEmpty(t, got.ETag)
	assert.NotContains(t, got.ETag, `"`)

	loaded, err := b.GetCalendarObject(ctx, url, &wcaldav.CalendarCompRequest{})
	require.NoError(t, err)
	assert.Equal(t, got.ETag, loaded.ETag)
	assert.NotNil(t, loaded.Data)
}

func TestPutAndGetAddressObjectRoundTrip(t *testing.T) {
	home := t.TempDir()
	b := New()
	ctx := authCtx(t, home)

	url := "/dav/contacts/alice@example.org/contacts/alice.vcf"
	got, err := b.PutAddressObject(ctx, url, testCard("alice@example.org", "Alice Example", "alice@example.org"), &wcarddav.PutAddressObjectOptions{})
	require.NoError(t, err)
	require.NotEmpty(t, got.ETag)
	assert.NotContains(t, got.ETag, `"`)

	loaded, err := b.GetAddressObject(ctx, url, &wcarddav.AddressDataRequest{})
	require.NoError(t, err)
	assert.Equal(t, got.ETag, loaded.ETag)
	assert.NotNil(t, loaded.Card)
}

func TestGetMissingObjectReturns404(t *testing.T) {
	home := t.TempDir()
	b := New()
	ctx := authCtx(t, home)
	_, err := b.GetCalendarObject(ctx, "/dav/calendar/alice@example.org/default/missing.ics", &wcaldav.CalendarCompRequest{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "resource missing")
}

func TestParseResourcePathRejectsCrossUser(t *testing.T) {
	home := t.TempDir()
	b := New()
	ctx := authCtx(t, home)
	_, err := b.GetCalendarObject(ctx, "/dav/calendar/bob@example.org/default/evt.ics", &wcaldav.CalendarCompRequest{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "scope mismatch")
}

func TestParseResourcePathRejectsTraversal(t *testing.T) {
	home := t.TempDir()
	b := New()
	ctx := authCtx(t, home)
	_, err := b.GetCalendarObject(ctx, "/dav/calendar/alice@example.org/default/../passwd", &wcaldav.CalendarCompRequest{})
	require.Error(t, err)
}

func TestParseResourcePathRejectsNestedResource(t *testing.T) {
	home := t.TempDir()
	b := New()
	ctx := authCtx(t, home)
	_, err := b.PutAddressObject(ctx, "/dav/contacts/alice@example.org/contacts/nested/a.vcf", testCard("alice", "Alice"), &wcarddav.PutAddressObjectOptions{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid resource")
}

func TestPutObjectRequiresExistingCollection(t *testing.T) {
	home := t.TempDir()
	b := New()
	ctx := authCtx(t, home)

	_, err := b.PutCalendarObject(
		ctx,
		"/dav/calendar/alice@example.org/missing/evt.ics",
		testCalendar("evt-1@example.org", "Missing collection", time.Now(), time.Now().Add(time.Hour)),
		&wcaldav.PutCalendarObjectOptions{},
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "collection missing")

	_, statErr := os.Stat(filepath.Join(home, ".dav", "calendars", "missing"))
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

func TestListObjectsMissingCollectionReturns404(t *testing.T) {
	home := t.TempDir()
	b := New()
	ctx := authCtx(t, home)
	_, err := b.ListCalendars(ctx)
	require.NoError(t, err)
	_, err = b.ListAddressBooks(ctx)
	require.NoError(t, err)

	_, err = b.QueryCalendarObjects(ctx, "/dav/calendar/alice@example.org/missing/", &wcaldav.CalendarQuery{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "calendar collection missing")

	_, err = b.QueryAddressObjects(ctx, "/dav/contacts/alice@example.org/missing/", &wcarddav.AddressBookQuery{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "addressbook collection missing")
}

func TestDeleteObjectMissingReturns404(t *testing.T) {
	home := t.TempDir()
	b := New()
	ctx := authCtx(t, home)
	// Seed the collection
	_, _ = b.ListCalendars(ctx)
	err := b.DeleteCalendarObject(ctx, "/dav/calendar/alice@example.org/default/never.ics")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "calendar object")
}

func TestDeleteAddressBookMissingReturns404(t *testing.T) {
	home := t.TempDir()
	b := New()
	ctx := authCtx(t, home)
	_, err := b.ListAddressBooks(ctx)
	require.NoError(t, err)

	err = b.DeleteAddressBook(ctx, "/dav/contacts/alice@example.org/missing/")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "addressbook collection missing")
}

func TestPutAddressObjectWritesFileUnderTenantHome(t *testing.T) {
	home := t.TempDir()
	b := New()
	ctx := authCtx(t, home)

	_, err := b.PutAddressObject(ctx, "/dav/contacts/alice@example.org/contacts/a.vcf", testCard("alice", "Alice"), &wcarddav.PutAddressObjectOptions{})
	require.NoError(t, err)

	file := filepath.Join(home, ".dav", "addressbooks", "contacts", "a.vcf")
	body, err := os.ReadFile(file)
	require.NoError(t, err)
	assert.True(t, strings.Contains(string(body), "Alice"))
}

func TestPutCalendarObjectHonorsConditionalHeaders(t *testing.T) {
	home := t.TempDir()
	b := New()
	ctx := authCtx(t, home)
	url := "/dav/calendar/alice@example.org/default/evt-1.ics"
	start := time.Date(2026, 5, 25, 10, 0, 0, 0, time.UTC)

	created, err := b.PutCalendarObject(ctx, url, testCalendar("evt-1@example.org", "Initial", start, start.Add(time.Hour)), nil)
	require.NoError(t, err)

	tests := []struct {
		name string
		opts *wcaldav.PutCalendarObjectOptions
		want string
	}{
		{
			name: "if none match blocks existing",
			opts: &wcaldav.PutCalendarObjectOptions{IfNoneMatch: webdav.ConditionalMatch("*")},
			want: "If-None-Match condition failed",
		},
		{
			name: "stale if match blocks overwrite",
			opts: &wcaldav.PutCalendarObjectOptions{IfMatch: webdav.ConditionalMatch(strconv.Quote("stale"))},
			want: "If-Match condition failed",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := b.PutCalendarObject(ctx, url, testCalendar("evt-1@example.org", "Blocked", start, start.Add(time.Hour)), tc.opts)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)

			loaded, loadErr := b.GetCalendarObject(ctx, url, &wcaldav.CalendarCompRequest{})
			require.NoError(t, loadErr)
			summary, summaryErr := loaded.Data.Children[0].Props.Text(ical.PropSummary)
			require.NoError(t, summaryErr)
			assert.Equal(t, "Initial", summary)
		})
	}

	updated, err := b.PutCalendarObject(
		ctx,
		url,
		testCalendar("evt-1@example.org", "Updated", start, start.Add(time.Hour)),
		&wcaldav.PutCalendarObjectOptions{IfMatch: quotedETag(t, created.ETag)},
	)
	require.NoError(t, err)
	assert.NotEqual(t, created.ETag, updated.ETag)
}

func TestPutAddressObjectHonorsConditionalHeaders(t *testing.T) {
	home := t.TempDir()
	b := New()
	ctx := authCtx(t, home)
	url := "/dav/contacts/alice@example.org/contacts/alice.vcf"

	created, err := b.PutAddressObject(ctx, url, testCard("alice", "Alice Initial", "alice@example.org"), nil)
	require.NoError(t, err)

	_, err = b.PutAddressObject(
		ctx,
		url,
		testCard("alice", "Alice Blocked", "alice@example.org"),
		&wcarddav.PutAddressObjectOptions{IfMatch: webdav.ConditionalMatch(strconv.Quote("stale"))},
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "If-Match condition failed")

	loaded, err := b.GetAddressObject(ctx, url, &wcarddav.AddressDataRequest{})
	require.NoError(t, err)
	assert.Equal(t, "Alice Initial", loaded.Card.Value(vcard.FieldFormattedName))

	_, err = b.PutAddressObject(
		ctx,
		"/dav/contacts/alice@example.org/contacts/bob.vcf",
		testCard("bob", "Bob", "bob@example.org"),
		&wcarddav.PutAddressObjectOptions{IfNoneMatch: webdav.ConditionalMatch("*")},
	)
	require.NoError(t, err)

	updated, err := b.PutAddressObject(
		ctx,
		url,
		testCard("alice", "Alice Updated", "alice@example.org"),
		&wcarddav.PutAddressObjectOptions{IfMatch: quotedETag(t, created.ETag)},
	)
	require.NoError(t, err)
	assert.NotEqual(t, created.ETag, updated.ETag)
}

func TestQueryCalendarObjectsHonorsVEVENTTimeRange(t *testing.T) {
	home := t.TempDir()
	b := New()
	ctx := authCtx(t, home)
	base := time.Date(2026, 5, 25, 0, 0, 0, 0, time.UTC)

	_, err := b.PutCalendarObject(ctx, "/dav/calendar/alice@example.org/default/in-range.ics", testCalendar("in-range", "Inside", base.Add(10*time.Hour), base.Add(11*time.Hour)), nil)
	require.NoError(t, err)
	_, err = b.PutCalendarObject(ctx, "/dav/calendar/alice@example.org/default/out-of-range.ics", testCalendar("out-of-range", "Outside", base.Add(48*time.Hour), base.Add(49*time.Hour)), nil)
	require.NoError(t, err)

	got, err := b.QueryCalendarObjects(ctx, "/dav/calendar/alice@example.org/default/", &wcaldav.CalendarQuery{
		CompFilter: wcaldav.CompFilter{
			Name: "VCALENDAR",
			Comps: []wcaldav.CompFilter{{
				Name:  ical.CompEvent,
				Start: base,
				End:   base.Add(24 * time.Hour),
			}},
		},
	})
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "/dav/calendar/alice@example.org/default/in-range.ics", got[0].Path)
}

func TestQueryAddressObjectsHonorsFNAndEmailTextMatch(t *testing.T) {
	home := t.TempDir()
	b := New()
	ctx := authCtx(t, home)

	_, err := b.PutAddressObject(ctx, "/dav/contacts/alice@example.org/contacts/alice.vcf", testCard("alice", "Alice Example", "alice@example.org"), nil)
	require.NoError(t, err)
	_, err = b.PutAddressObject(ctx, "/dav/contacts/alice@example.org/contacts/bob.vcf", testCard("bob", "Bob Example", "bob@example.org", "team@corp.example"), nil)
	require.NoError(t, err)

	tests := []struct {
		name  string
		query *wcarddav.AddressBookQuery
		want  []string
	}{
		{
			name: "formatted name case-insensitive",
			query: &wcarddav.AddressBookQuery{PropFilters: []wcarddav.PropFilter{{
				Name:        vcard.FieldFormattedName,
				TextMatches: []wcarddav.TextMatch{{Text: "alice"}},
			}}},
			want: []string{"/dav/contacts/alice@example.org/contacts/alice.vcf"},
		},
		{
			name: "any email value",
			query: &wcarddav.AddressBookQuery{PropFilters: []wcarddav.PropFilter{{
				Name:        vcard.FieldEmail,
				TextMatches: []wcarddav.TextMatch{{Text: "corp.example"}},
			}}},
			want: []string{"/dav/contacts/alice@example.org/contacts/bob.vcf"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := b.QueryAddressObjects(ctx, "/dav/contacts/alice@example.org/contacts/", tc.query)
			require.NoError(t, err)
			paths := make([]string, 0, len(got))
			for _, obj := range got {
				paths = append(paths, obj.Path)
			}
			sort.Strings(paths)
			assert.Equal(t, tc.want, paths)
		})
	}
}

type captureDAVSink struct {
	events []Event
}

func (s *captureDAVSink) EmitDAVEvent(_ context.Context, event Event) {
	s.events = append(s.events, event)
}

func TestBackendExposesEventSinkForObjectChanges(t *testing.T) {
	home := t.TempDir()
	sink := &captureDAVSink{}
	b := New(WithEventSink(sink))
	ctx := authCtx(t, home)
	start := time.Date(2026, 5, 25, 10, 0, 0, 0, time.UTC)

	_, err := b.PutCalendarObject(ctx, "/dav/calendar/alice@example.org/default/evt.ics", testCalendar("evt", "Event", start, start.Add(time.Hour)), nil)
	require.NoError(t, err)
	require.NoError(t, b.DeleteCalendarObject(ctx, "/dav/calendar/alice@example.org/default/evt.ics"))
	_, err = b.PutAddressObject(ctx, "/dav/contacts/alice@example.org/contacts/alice.vcf", testCard("alice", "Alice", "alice@example.org"), nil)
	require.NoError(t, err)
	require.NoError(t, b.DeleteAddressObject(ctx, "/dav/contacts/alice@example.org/contacts/alice.vcf"))

	require.Len(t, sink.events, 4)
	assert.Equal(t, []string{"calendar.changed", "calendar.deleted", "contact.changed", "contact.deleted"}, []string{
		sink.events[0].Type,
		sink.events[1].Type,
		sink.events[2].Type,
		sink.events[3].Type,
	})
	assert.Equal(t, "tenant-1", sink.events[0].TenantID)
	assert.Equal(t, "default", sink.events[0].Collection)
	assert.Equal(t, "evt.ics", sink.events[0].Resource)
	assert.Equal(t, uint64(1), sink.events[0].Seq)
	assert.Equal(t, uint64(2), sink.events[1].Seq)
	assert.Equal(t, uint64(1), sink.events[2].Seq)
	assert.Equal(t, uint64(2), sink.events[3].Seq)
	assert.Equal(t, "contacts", sink.events[2].Metadata["addressbook_slug"])
	assert.Equal(t, "alice.vcf", sink.events[2].Metadata["resource_name"])
	assert.Equal(t, "alice", sink.events[2].Metadata["uid"])
	assert.NotEmpty(t, sink.events[2].Metadata["etag"])

	paths, err := store.PathsFor(home)
	require.NoError(t, err)
	calendarSeq, err := store.NewSeq(paths).Read(context.Background(), "alice@example.org", store.SeqKindCalendar)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), calendarSeq)
	addressbookSeq, err := store.NewSeq(paths).Read(context.Background(), "alice@example.org", store.SeqKindAddressbook)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), addressbookSeq)
}

func TestBackendContactEventMetadataRejectsUnsafeFields(t *testing.T) {
	home := t.TempDir()
	sink := &captureDAVSink{}
	b := New(WithEventSink(sink))
	ctx := authCtx(t, home)
	card := testCard("alice", "Alice\r\nX-Injected: yes", "alice@example.org\r\nBcc: hidden@example.org")

	_, err := b.PutAddressObject(ctx, "/dav/contacts/alice@example.org/contacts/alice.vcf", card, nil)
	require.NoError(t, err)

	require.Len(t, sink.events, 1)
	meta := sink.events[0].Metadata
	assert.Equal(t, "alice", meta["uid"])
	assert.NotContains(t, meta, "formatted_name")
	assert.NotContains(t, meta, "primary_email")
}
