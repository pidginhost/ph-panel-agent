package backend

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	wcaldav "github.com/emersion/go-webdav/caldav"
	wcarddav "github.com/emersion/go-webdav/carddav"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	limitsCalendarURL = CalendarPrefix + "/alice@example.org/default/"
	limitsContactsURL = AddressbookPrefix + "/alice@example.org/contacts/"

	calendarQuery = `<c:calendar-query xmlns="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><prop><getetag/><c:calendar-data/></prop><c:filter><c:comp-filter name="VCALENDAR"/></c:filter></c:calendar-query>`
	etagPropFind  = `<propfind xmlns="DAV:"><prop><getetag/><resourcetype/></prop></propfind>`
)

func cardHandler(b *Backend) http.Handler {
	return b.LimitRequests(&wcarddav.Handler{Backend: b, Prefix: Prefix})
}

func limitedRequest(ctx context.Context, b *Backend, method, path, body string) *httptest.ResponseRecorder {
	h := b.LimitRequests(&wcaldav.Handler{Backend: b, Prefix: Prefix})
	if strings.HasPrefix(path, AddressbookPrefix) {
		h = cardHandler(b)
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
	r.Header.Set("Content-Type", "application/xml")
	r.Header.Set("Depth", "1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// peakHeap returns the most heap fn had in use above what was there before.
func peakHeap(fn func()) uint64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	start, peak := m.HeapAlloc, m.HeapAlloc
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				runtime.ReadMemStats(&m)
				peak = max(peak, m.HeapAlloc)
			}
		}
	}()
	fn()
	close(stop)
	<-done
	return peak - start
}

// denseEvent is valid and close to the size limit, with as many properties as
// fit: it takes far more memory decoded than on disk.
func denseEvent() []byte {
	var b strings.Builder
	b.WriteString("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260101T000000Z\r\n")
	for b.Len() < maxResourceBytes-100 {
		b.WriteString("X:\r\n")
	}
	b.WriteString("END:VEVENT\r\nEND:VCALENDAR\r\n")
	return []byte(b.String())
}

func TestCollectionRequestsBoundMemory(t *testing.T) {
	home := t.TempDir()
	ctx := authCtx(t, home)
	b := New()
	_, err := b.ListCalendars(ctx)
	require.NoError(t, err)
	dir := filepath.Join(home, ".dav/calendars/default")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "f0.ics"), denseEvent(), 0o600))
	var hrefs strings.Builder
	for i := range 30 {
		if i > 0 {
			require.NoError(t, os.Link(filepath.Join(dir, "f0.ics"), filepath.Join(dir, fmt.Sprintf("f%d.ics", i))))
		}
		fmt.Fprintf(&hrefs, "<href>%sf%d.ics</href>", limitsCalendarURL, i)
	}
	multiget := `<c:calendar-multiget xmlns="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><prop><getetag/><c:calendar-data/></prop>` + hrefs.String() + `</c:calendar-multiget>`

	for _, tc := range []struct {
		name, method, body string
		parallel           int
		status             []int
		contains           string
	}{
		{"query", "REPORT", calendarQuery, 1, []int{507}, "too much data"},
		{"propfind without a body", "PROPFIND", "", 1, []int{507}, "too much data"},
		{"parallel queries", "REPORT", calendarQuery, 4, []int{503, 507}, "dav/backend"},
		{"multiget reports each object", "REPORT", multiget, 1, []int{207}, "507 Insufficient Storage"},
		{"etags stay available", "PROPFIND", etagPropFind, 1, []int{207}, "f29.ics"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			responses := make([]*httptest.ResponseRecorder, tc.parallel)
			peak := peakHeap(func() {
				var wg sync.WaitGroup
				for i := range responses {
					wg.Go(func() { responses[i] = limitedRequest(ctx, b, tc.method, limitsCalendarURL, tc.body) })
				}
				wg.Wait()
			})
			for _, w := range responses {
				assert.Contains(t, tc.status, w.Code)
				assert.Contains(t, w.Body.String(), tc.contains)
			}
			t.Logf("peak heap %d MiB", peak>>20)
			assert.Less(t, peak, uint64(2*maxTenantReadBytes))
			assert.Zero(t, b.tenant(testIdentity(t, home)).readBytes.Load(), "the reservation must end with the request")
		})
	}
}

func TestLargeCalendarIsListedCompletely(t *testing.T) {
	home := t.TempDir()
	ctx := authCtx(t, home)
	b := New()
	_, err := b.ListCalendars(ctx)
	require.NoError(t, err)
	dir := filepath.Join(home, ".dav/calendars/default")
	const events = 10_000
	attendee := "ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=ACCEPTED;CN=Bob Example;X-NUM-GUESTS=0:mailto:bob@example.net\r\n"
	for i := range events {
		body := fmt.Sprintf("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:%d\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260101T000000Z\r\nSUMMARY:Weekly meeting\r\n%sDESCRIPTION:%s\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
			i, strings.Repeat(attendee, 8), strings.Repeat("agenda\\, notes ", 60))
		require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("e%d.ics", i)), []byte(body), 0o600))
	}
	for name, tc := range map[string]struct{ method, body string }{
		"query": {"REPORT", calendarQuery},
		"etags": {"PROPFIND", etagPropFind},
	} {
		t.Run(name, func(t *testing.T) {
			w := limitedRequest(ctx, b, tc.method, limitsCalendarURL, tc.body)
			require.Equal(t, http.StatusMultiStatus, w.Code)
			assert.Equal(t, events, strings.Count(w.Body.String(), ".ics</href>"))
		})
	}
}

func TestRequestsForManyPropertiesAreRefused(t *testing.T) {
	ctx := authCtx(t, t.TempDir())
	b := New()
	prop := func(inner string) string {
		return `<propfind xmlns="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><prop>` + inner + `</prop></propfind>`
	}
	for name, tc := range map[string]struct {
		body string
		want int
	}{
		"ordinary":                {prop("<getetag/><c:calendar-data/>"), 207},
		"many properties":         {prop(strings.Repeat("<a/>", 300)), 400},
		"hrefs in place of props": {prop(strings.Repeat("<href/>", 300)), 400},
		"repeated object data":    {prop("<c:calendar-data/><c:calendar-data/>"), 400},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, limitedRequest(ctx, b, "PROPFIND", limitsCalendarURL, tc.body).Code)
		})
	}
	hrefs := strings.Repeat("<href>"+limitsContactsURL+"x.vcf</href>", 3000)
	multiget := `<c:addressbook-multiget xmlns="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav"><prop><getetag/><c:address-data/></prop>` + hrefs + `</c:addressbook-multiget>`
	w := limitedRequest(ctx, b, "REPORT", limitsContactsURL, multiget)
	assert.Equal(t, http.StatusMultiStatus, w.Code)
	assert.Equal(t, 3000, strings.Count(w.Body.String(), "404 Not Found: "))
}
