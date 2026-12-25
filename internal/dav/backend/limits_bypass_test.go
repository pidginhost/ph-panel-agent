package backend

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	wcaldav "github.com/emersion/go-webdav/caldav"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// guarded ends the test process when fn takes over a minute or 1 GiB of new
// heap: nothing else stops a decoder that runs away.
func guarded(t *testing.T, fn func()) {
	t.Helper()
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	start, limit := time.Now(), m.HeapAlloc+1<<30
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	for {
		select {
		case <-done:
			return
		case <-time.After(5 * time.Millisecond):
			if runtime.ReadMemStats(&m); m.HeapAlloc > limit || time.Since(start) > time.Minute {
				panic(fmt.Sprintf("%s: heap %d MiB after %s", t.Name(), m.HeapAlloc>>20, time.Since(start)))
			}
		}
	}
}

// davDirs returns the default calendar and address book directory.
func davDirs(t *testing.T) (ctx context.Context, b *Backend, calendar, contacts string) {
	t.Helper()
	home := t.TempDir()
	ctx, b = authCtx(t, home), New()
	_, err := b.ListCalendars(ctx)
	require.NoError(t, err)
	return ctx, b, filepath.Join(home, ".dav/calendars/default"), filepath.Join(home, ".dav/addressbooks/contacts")
}

func event(lines string) string {
	return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:1\r\nDTSTAMP:20260101T000000Z\r\n" + lines + "END:VEVENT\r\nEND:VCALENDAR\r\n"
}

func timeRangeQuery(start, end string) string {
	if end != "" {
		end = ` end="` + end + `T000000Z"`
	}
	return `<c:calendar-query xmlns="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><prop><getetag/></prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:time-range start="` + start + `T000000Z"` + end + `/></c:comp-filter></c:comp-filter></c:filter></c:calendar-query>`
}

func calendarMultiget(names ...string) string {
	var hrefs strings.Builder
	for _, name := range names {
		hrefs.WriteString("<href>" + limitsCalendarURL + name + "</href>")
	}
	return `<c:calendar-multiget xmlns="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><prop><getetag/><c:calendar-data/></prop>` + hrefs.String() + `</c:calendar-multiget>`
}

func contactsMultiget(names ...string) string {
	var hrefs strings.Builder
	for _, name := range names {
		hrefs.WriteString("<href>" + limitsContactsURL + name + "</href>")
	}
	return `<c:addressbook-multiget xmlns="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav"><prop><getetag/><c:address-data/></prop>` + hrefs.String() + `</c:addressbook-multiget>`
}

func TestEscapedSeparatorsInCardParametersAreCounted(t *testing.T) {
	ctx, b, _, dir := davDirs(t)
	for name, separator := range map[string]string{"hex": `\x2c`, "octal": `\054`, "unicode": `\u002c`} {
		t.Run(name, func(t *testing.T) {
			line := "NOTE;" + strings.Repeat("N", 5000) + `="` + strings.Repeat(separator, 30_000) + `":v`
			card := "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Bob\r\n" + line + "\r\nEND:VCARD\r\n"
			require.NoError(t, os.WriteFile(filepath.Join(dir, "x.vcf"), []byte(card), 0o600))
			guarded(t, func() {
				w := limitedRequest(ctx, b, "REPORT", limitsContactsURL, contactsMultiget("x.vcf"))
				assert.Contains(t, w.Body.String(), "too many property parameters")
				w = limitedRequest(ctx, b, "PUT", limitsContactsURL+"y.vcf", card)
				assert.Equal(t, http.StatusRequestEntityTooLarge, w.Code)
			})
		})
	}
}

func TestParametersOfTheLastLineAreCounted(t *testing.T) {
	ctx, b, dir, _ := davDirs(t)
	body := strings.TrimSuffix(event("DTSTART:20260101T000000Z\r\n"), "END:VCALENDAR\r\n") +
		`END;P="` + strings.Repeat("a", 3<<20) + `":VCALENDAR` + "\r\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "x.ics"), []byte(body), 0o600))
	guarded(t, func() {
		w := limitedRequest(ctx, b, "REPORT", limitsCalendarURL, calendarMultiget("x.ics"))
		assert.Contains(t, w.Body.String(), "property parameters too long")
		w = limitedRequest(ctx, b, "PUT", limitsCalendarURL+"y.ics", body)
		assert.Equal(t, http.StatusRequestEntityTooLarge, w.Code)
	})
}

// A series that costs too much to evaluate is returned rather than hidden.
func TestTimeRangeQueryBoundsRecurrence(t *testing.T) {
	const start = "DTSTART:20200101T000000Z\r\n"
	list := func(limit int) string {
		var values []string
		for i := range limit {
			values = append(values, fmt.Sprint(i))
		}
		return strings.Join(values, ",")
	}
	for name, tc := range map[string]struct{ body, start, end string }{
		"every second":      {event(start + "RRULE:FREQ=SECONDLY\r\n"), "20200101", "21200101"},
		"every second set":  {event(start + "RRULE:FREQ=YEARLY;BYHOUR=" + list(24) + ";BYMINUTE=" + list(60) + ";BYSECOND=" + list(60) + "\r\n"), "20200101", "20210101"},
		"wide range":        {event(start + "RRULE:FREQ=DAILY;BYHOUR=" + list(24) + "\r\n"), "20200101", "99990101"},
		"distant range":     {event("DTSTART:00020101T000000Z\r\nRRULE:FREQ=DAILY;BYHOUR=" + list(24) + "\r\n"), "99980101", "99990101"},
		"endless loop":      {event(start + "RRULE:FREQ=MONTHLY;BYDAY=20MO\r\n"), "20200101", "20210101"},
		"many series":       {event(start + strings.Repeat("RRULE:FREQ=DAILY\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\n"+start, 20_000)), "20250101", "20250201"},
		"many exceptions":   {event(start + "RRULE:FREQ=DAILY\r\n" + strings.Repeat("EXDATE;TZID=Europe/Bucharest:20200101T000000\r\n", 80_000)), "20250101", "20250201"},
		"yearless birthday": {event("DTSTART;VALUE=DATE:16040615\r\nRRULE:FREQ=YEARLY\r\n"), "20260601", "20260701"},
		"broken date":       {event("DTSTART:sometime\r\n"), "20260601", "20260701"},
		"range without end": {event(start + "RRULE:FREQ=DAILY\r\n"), "20250101", ""},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, b, dir, _ := davDirs(t)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "x.ics"), []byte(tc.body), 0o600))
			guarded(t, func() {
				w := limitedRequest(ctx, b, "REPORT", limitsCalendarURL, timeRangeQuery(tc.start, tc.end))
				assert.Equal(t, http.StatusMultiStatus, w.Code)
				assert.Contains(t, w.Body.String(), "x.ics")
			})
		})
	}

	// Each of these is evaluated, but takes a while and finds nothing.
	t.Run("many costly events", func(t *testing.T) {
		ctx, b, dir, _ := davDirs(t)
		for i := range 500 {
			// Give each series a distinct ETag so the deadline still applies.
			body := event(fmt.Sprintf("SUMMARY:Series %d\r\n", i) + start + "RRULE:FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30\r\n")
			require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("e%d.ics", i)), []byte(body), 0o600))
		}
		guarded(t, func() {
			w := limitedRequest(ctx, b, "REPORT", limitsCalendarURL, timeRangeQuery("20250101", "20250201"))
			assert.Equal(t, http.StatusMultiStatus, w.Code)
		})
	})
}

func TestRefusedObjectsAreCharged(t *testing.T) {
	ctx, b, dir, contacts := davDirs(t)
	slow := event("X-A;P=" + strings.Repeat("a", 100_000) + ":v\r\nX-B:" + strings.Repeat("b", 3<<20) + "\r\nDTSTART:20260101T000000Z\r\n")
	card := "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Bob\r\nX-B:" + strings.Repeat("b", 3<<20) + "\r\nNOTE;A=" + strings.Repeat("1,", 100_000) + ":v\r\nEND:VCARD\r\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "x.ics"), []byte(slow), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(contacts, "x.vcf"), []byte(card), 0o600))
	const hrefs = 1000
	for name, tc := range map[string]struct{ url, body string }{
		"calendar": {limitsCalendarURL, calendarMultiget(strings.Fields(strings.Repeat("x.ics ", hrefs))...)},
		"contacts": {limitsContactsURL, contactsMultiget(strings.Fields(strings.Repeat("x.vcf ", hrefs))...)},
	} {
		t.Run(name, func(t *testing.T) {
			guarded(t, func() {
				w := limitedRequest(ctx, b, "REPORT", tc.url, tc.body)
				assert.Equal(t, http.StatusMultiStatus, w.Code)
				assert.Greater(t, strings.Count(w.Body.String(), "507 Insufficient Storage"), hrefs*3/4)
			})
		})
	}
	t.Run("client gone", func(t *testing.T) {
		gone, cancel := context.WithCancel(ctx)
		cancel()
		_, err := b.GetCalendarObject(gone, limitsCalendarURL+"x.ics", nil)
		assert.ErrorIs(t, err, context.Canceled)
	})
}

func TestLongXMLNamesAreRefused(t *testing.T) {
	ctx, b, dir, _ := davDirs(t)
	for i := range 200 {
		require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("e%d.ics", i)), []byte(event("DTSTART:20260101T000000Z\r\n")), 0o600))
	}
	long := strings.Repeat("n", 100_000)
	for name, body := range map[string]string{
		"namespace behind a prefix": `<propfind xmlns="DAV:" xmlns:p="` + long + `"><prop>` + strings.Repeat("<p:a/>", 200) + `</prop></propfind>`,
		"default namespace":         `<D:propfind xmlns:D="DAV:"><D:prop xmlns="` + long + `">` + strings.Repeat("<a/>", 200) + `</D:prop></D:propfind>`,
		"unknown prefix":            `<propfind xmlns="DAV:"><prop><` + long + `:a/></prop></propfind>`,
		"name":                      `<propfind xmlns="DAV:"><prop><` + long + `/></prop></propfind>`,
	} {
		t.Run(name, func(t *testing.T) {
			guarded(t, func() {
				assert.Equal(t, http.StatusBadRequest, limitedRequest(ctx, b, "PROPFIND", limitsCalendarURL, body).Code)
			})
		})
	}
}

// What ordinary clients do with a large calendar and address book.
func TestOrdinaryClientsStayInsideTheLimits(t *testing.T) {
	ctx, b, dir, contacts := davDirs(t)
	const objects = 3000
	attendee := "ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=ACCEPTED;CN=\"Example, Bob\":mailto:bob@example.net\r\n"
	photo := strings.Repeat(" "+strings.Repeat("QUJD", 18)+"\r\n", 200)
	var events, cards []string
	for i := range objects {
		lines := "SUMMARY:Meeting\\, weekly\r\n" + strings.Repeat(attendee, 5)
		switch i % 3 {
		case 0:
			lines += "DTSTART;TZID=Europe/Bucharest:20240103T090000\r\nDTEND;TZID=Europe/Bucharest:20240103T100000\r\nRRULE:FREQ=WEEKLY;BYDAY=WE\r\nEXDATE;TZID=Europe/Bucharest:20240110T090000\r\n"
		case 1:
			lines += "DTSTART;VALUE=DATE:19840615\r\nRRULE:FREQ=YEARLY;BYMONTH=6;BYMONTHDAY=15\r\n"
		default:
			lines += "DTSTART:20260610T090000Z\r\nDTEND:20260610T100000Z\r\n"
		}
		events = append(events, fmt.Sprintf("e%d.ics", i))
		require.NoError(t, os.WriteFile(filepath.Join(dir, events[i]), []byte(event(lines)), 0o600))
		cards = append(cards, fmt.Sprintf("c%d.vcf", i))
		card := "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Bob\r\nN:Example;Bob;;;\r\nTEL;TYPE=CELL,VOICE:+100\r\nitem1.ADR;TYPE=\"home,pref\";LABEL=\"1 Main St\\nTown\":;;1 Main St\\, Flat 2;Town;;;\r\nNOTE;LANGUAGE=en:" +
			strings.Repeat("one\\, two\\; three\\n", 200) + "\r\nPHOTO;ENCODING=b;TYPE=JPEG:QUJD\r\n" + photo + "END:VCARD\r\n"
		require.NoError(t, os.WriteFile(filepath.Join(contacts, cards[i]), []byte(card), 0o600))
	}
	for _, tc := range []struct {
		name, method, url, body string
		suffix                  string
		want                    int
	}{
		{"calendar etags", "PROPFIND", limitsCalendarURL, etagPropFind, ".ics</href>", objects},
		{"calendar query", "REPORT", limitsCalendarURL, calendarQuery, ".ics</href>", objects},
		{"calendar multiget", "REPORT", limitsCalendarURL, calendarMultiget(events[:1000]...), "END:VCALENDAR", 1000},
		{"week with yearly series", "REPORT", limitsCalendarURL, timeRangeQuery("20260614", "20260617"), ".ics</href>", objects / 3},
		{"week with single events", "REPORT", limitsCalendarURL, timeRangeQuery("20260610", "20260611"), ".ics</href>", objects * 2 / 3},
		{"skipped occurrence", "REPORT", limitsCalendarURL, timeRangeQuery("20240110", "20240111"), ".ics</href>", 0},
		{"contact etags", "PROPFIND", limitsContactsURL, etagPropFind, ".vcf</href>", objects},
		{"contact multiget", "REPORT", limitsContactsURL, contactsMultiget(cards[:1000]...), "END:VCARD", 1000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var w *httptest.ResponseRecorder
			guarded(t, func() { w = limitedRequest(ctx, b, tc.method, tc.url, tc.body) })
			require.Equal(t, http.StatusMultiStatus, w.Code, w.Body.String()[:min(300, w.Body.Len())])
			assert.Equal(t, tc.want, strings.Count(w.Body.String(), tc.suffix))
			assert.NotContains(t, w.Body.String(), "507 ")
		})
	}
	card, err := os.ReadFile(filepath.Join(contacts, cards[0]))
	require.NoError(t, err)
	big := strings.Replace(string(card), photo, strings.Repeat(photo, 100), 1)
	r := httptest.NewRequest("PUT", limitsContactsURL+"new.vcf", strings.NewReader(big)).WithContext(ctx)
	r.Header.Set("Content-Type", "text/vcard")
	w := httptest.NewRecorder()
	cardHandler(b).ServeHTTP(w, r)
	assert.Equal(t, http.StatusCreated, w.Code, w.Body.String())
}

func TestCardWorkIncludesUnfoldedPropertyAndGroup(t *testing.T) {
	for name, line := range map[string]string{
		"property":      strings.Repeat("X", 500000) + ";P=" + strings.Repeat("a,", 10000) + ":v",
		"group":         strings.Repeat("g", 500000) + ".NOTE;P=" + strings.Repeat("a,", 10000) + ":v",
		"folded quotes": "NOTE;" + strings.Repeat("X", 5000) + "=\r\r\n \"a;" + strings.Repeat("a,", 30000) + "\":v",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := checkVCard([]byte(line))
			assert.ErrorIs(t, err, errResourceContent)
		})
	}
}

func TestDAVListsClientResourceNames(t *testing.T) {
	ctx, b, _, _ := davDirs(t)
	for _, name := range []string{"without-extension", "mixed.ICS"} {
		_, err := b.PutCalendarObject(ctx, limitsCalendarURL+name, testCalendar(name, "summary", time.Now(), time.Now().Add(time.Hour)), nil)
		require.NoError(t, err)
		_, err = b.PutAddressObject(ctx, limitsContactsURL+name, testCard(name, "Bob"), nil)
		require.NoError(t, err)
		for _, path := range []string{limitsCalendarURL, limitsContactsURL} {
			w := limitedRequest(ctx, b, "PROPFIND", path, etagPropFind)
			require.Equal(t, http.StatusMultiStatus, w.Code)
			assert.Contains(t, w.Body.String(), path+name)
		}
	}
}

func TestDAVRefusesUnreadableWrites(t *testing.T) {
	ctx, b, calendar, contacts := davDirs(t)
	id, err := AuthFromContext(ctx)
	require.NoError(t, err)
	cal := testCalendar("evt", "summary", time.Now(), time.Now().Add(time.Hour))
	cal.Children[0].Props["SUMMARY"][0].Params = map[string][]string{"LANGUAGE": {strings.Repeat("x", 70000)}}
	_, err = b.PutCalendarObject(ctx, limitsCalendarURL+"bad.ics", cal, nil)
	assert.ErrorContains(t, err, "413")
	assert.NoFileExists(t, filepath.Join(calendar, "bad.ics"))

	// Removing quotes exposes semicolons as parameter separators
	// to the next reader.
	line := "NOTE;P=\"a;" + strings.Repeat("X=1;", 50000) + "b\":text"
	body := []byte("BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Bob\r\n" + line + "\r\nEND:VCARD\r\n")
	card, err := ValidateContactBody(body)
	require.NoError(t, err)
	_, err = b.PutAddressObject(ctx, limitsContactsURL+"bad.vcf", card, nil)
	assert.ErrorContains(t, err, "413")
	assert.NoFileExists(t, filepath.Join(contacts, "bad.vcf"))

	raw := []byte("BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Bob\r\nNOTE;P=" + strings.Repeat("a,", 50000) + ":v\r\nEND:VCARD\r\n")
	_, _, err = b.ImportContact(ctx, id, "contacts", "import.vcf", raw)
	assert.ErrorIs(t, err, errResourceContent)
	assert.NoFileExists(t, filepath.Join(contacts, "import.vcf"))
}

func TestDAVChargeStopsAtFirstRefusal(t *testing.T) {
	tenant := new(tenantState)
	r := &request{tenant: tenant, perObject: 1}
	require.NoError(t, r.charge(1))
	require.ErrorContains(t, r.charge(maxTenantReadBytes), "507")
	require.ErrorContains(t, r.chargeObject(), "507")
	assert.EqualValues(t, 1, tenant.readBytes.Load())
	assert.NoError(t, (&request{tenant: tenant}).charge(1))
}

func TestDAVBodyReservation(t *testing.T) {
	ctx, b, _, _ := davDirs(t)
	id, err := AuthFromContext(ctx)
	require.NoError(t, err)
	tenant := b.tenant(id)
	for _, method := range []string{"PROPFIND", "PUT"} {
		t.Run(method, func(t *testing.T) {
			h := b.LimitRequests(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
				assert.Positive(t, tenant.readBytes.Load())
				panic("handler")
			}))
			body := etagPropFind
			if method == "PUT" {
				body = event("")
			}
			r := httptest.NewRequestWithContext(ctx, method, limitsCalendarURL, strings.NewReader(body))
			assert.Panics(t, func() { h.ServeHTTP(httptest.NewRecorder(), r) })
			assert.Zero(t, tenant.readBytes.Load())
			tenant.readBytes.Store(maxTenantReadBytes)
			w := limitedRequest(ctx, b, method, limitsCalendarURL, body)
			assert.Equal(t, http.StatusServiceUnavailable, w.Code)
			assert.EqualValues(t, maxTenantReadBytes, tenant.readBytes.Swap(0))
		})
	}
}

func TestXMLInspectionValidatesStructure(t *testing.T) {
	for _, raw := range []string{
		"<propfind><prop></propfind>",
		"<propfind>" + strings.Repeat("<href/>", maxXMLElements) + "</propfind>",
		"<propfind><prop><prop-filter name=\"" + strings.Repeat("a", maxXMLNameBytes+1) + "\"/></prop></propfind>",
	} {
		_, _, _, err := inspectXML([]byte(raw))
		assert.Error(t, err)
	}
}

func TestCalendarQueryIncludesRangeBoundaryEvents(t *testing.T) {
	ctx, b, dir, _ := davDirs(t)
	for name, lines := range map[string]string{
		"all-day": "DTSTART;VALUE=DATE:20260601\r\n",
		"instant": "DTSTART:20260601T000000Z\r\n",
		"spans":   "DTSTART:20260531T220000Z\r\nDTEND:20260602T000000Z\r\n",
		"prior":   "DTSTART:20260531T220000Z\r\nDTEND:20260601T000000Z\r\n",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name+".ics"), []byte(event(lines)), 0o600))
	}
	w := limitedRequest(ctx, b, "REPORT", limitsCalendarURL, timeRangeQuery("20260601", "20260602"))
	require.Equal(t, http.StatusMultiStatus, w.Code)
	for _, name := range []string{"all-day", "instant", "spans"} {
		assert.Contains(t, w.Body.String(), name+".ics")
	}
	assert.NotContains(t, w.Body.String(), "prior.ics")
}

func TestCalendarRecurringOverlap(t *testing.T) {
	ctx, b, dir, _ := davDirs(t)
	for name, lines := range map[string]string{
		"overnight": "DTSTART:20260525T230000Z\r\nDTEND:20260526T010000Z\r\n",
		"duration":  "DTSTART:20260525T230000Z\r\nDURATION:PT2H\r\n",
		"excluded":  "DTSTART:20260525T230000Z\r\nDURATION:PT2H\r\nEXDATE:20260601T230000Z\r\n",
		"ended":     "DTSTART:20260525T230000Z\r\nDURATION:PT1H\r\n",
		"later":     "DTSTART:20260527T000000Z\r\nDURATION:PT2H\r\n",
	} {
		body := event(lines + "RRULE:FREQ=WEEKLY\r\n")
		require.NoError(t, os.WriteFile(filepath.Join(dir, name+".ics"), []byte(body), 0o600))
	}
	w := limitedRequest(ctx, b, "REPORT", limitsCalendarURL, timeRangeQuery("20260602", "20260603"))
	require.Equal(t, http.StatusMultiStatus, w.Code)
	for _, name := range []string{"overnight", "duration"} {
		assert.Contains(t, w.Body.String(), name+".ics")
	}
	for _, name := range []string{"excluded", "ended", "later"} {
		assert.NotContains(t, w.Body.String(), name+".ics")
	}
}

func TestCalendarQueryKeepsExplicitDatesAndTasks(t *testing.T) {
	ctx, b, dir, _ := davDirs(t)
	for _, tc := range []struct {
		name, component, lines string
	}{
		{"extra", "VEVENT", "DTSTART:20260501T080000Z\r\nRDATE:20260601T080000Z\r\n"},
		{"task", "VTODO", "DUE:20260601T120000Z\r\n"},
	} {
		body := strings.ReplaceAll(event(tc.lines), "VEVENT", tc.component)
		require.NoError(t, os.WriteFile(filepath.Join(dir, tc.name+".ics"), []byte(body), 0o600))
	}
	for _, tc := range []struct{ component, want, other string }{
		{"VEVENT", "extra.ics", "task.ics"},
		{"VTODO", "task.ics", "extra.ics"},
	} {
		query := strings.ReplaceAll(timeRangeQuery("20260601", "20260602"), "VEVENT", tc.component)
		w := limitedRequest(ctx, b, "REPORT", limitsCalendarURL, query)
		require.Equal(t, http.StatusMultiStatus, w.Code)
		assert.Contains(t, w.Body.String(), tc.want)
		assert.NotContains(t, w.Body.String(), tc.other)
	}
}

func TestCardParameterWorkCountsOnlyDecodedSeparators(t *testing.T) {
	// Escaped line breaks and backslashes do not split a quoted parameter.
	for _, escape := range []string{`\n`, `\\`, `\u00e9`} {
		body := []byte("BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Bob\r\nNOTE;LABEL=\"" +
			strings.Repeat("Main Street"+escape, 20000) + "\":home\r\nEND:VCARD\r\n")
		card, err := ValidateContactBody(body)
		require.NoError(t, err)
		require.Len(t, card["NOTE"], 1)
		assert.Len(t, card["NOTE"][0].Params["LABEL"], 1)
	}
}

func TestCalendarQueryPropertyRangeBoundaries(t *testing.T) {
	ctx, b, dir, _ := davDirs(t)
	for _, date := range []string{"20260531", "20260601", "20260602"} {
		body := event("DTSTART:" + date + "T000000Z\r\n")
		require.NoError(t, os.WriteFile(filepath.Join(dir, date+".ics"), []byte(body), 0o600))
	}
	for _, tc := range []struct {
		name, filter string
		before       bool
	}{
		{"property", `<c:prop-filter name="DTSTART"><c:time-range start="20260601T000000Z" end="20260602T000000Z"/></c:prop-filter>`, false},
		{"property end only", `<c:prop-filter name="DTSTART"><c:time-range end="20260602T000000Z"/></c:prop-filter>`, true},
		{"event end only", `<c:time-range end="20260602T000000Z"/>`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := strings.Replace(timeRangeQuery("20260601", ""), `<c:time-range start="20260601T000000Z"/>`, tc.filter, 1)
			w := limitedRequest(ctx, b, "REPORT", limitsCalendarURL, query)
			require.Equal(t, http.StatusMultiStatus, w.Code)
			assert.Equal(t, tc.before, strings.Contains(w.Body.String(), "20260531.ics"))
			assert.Contains(t, w.Body.String(), "20260601.ics")
			assert.NotContains(t, w.Body.String(), "20260602.ics")
		})
	}
}

func TestDAVDirectoryNamesShareRequestBudget(t *testing.T) {
	ctx, b, calendar, _ := davDirs(t)
	id, err := AuthFromContext(ctx)
	require.NoError(t, err)
	tenant := b.tenant(id)
	require.NoError(t, os.WriteFile(filepath.Join(calendar, "event.ics"), []byte(event("DTSTART:20260601T000000Z\r\n")), 0o600))
	for _, tc := range []struct{ path, dir string }{
		{limitsCalendarURL, calendar},
		{strings.TrimSuffix(limitsCalendarURL, "default/"), filepath.Dir(calendar)},
	} {
		t.Run(tc.path, func(t *testing.T) {
			// Non-resource names still occupy the sorted directory listing.
			for i := range 500 {
				name := fmt.Sprintf(".hidden-%d-%s", i, strings.Repeat("x", 200))
				require.NoError(t, os.WriteFile(filepath.Join(tc.dir, name), nil, 0o600))
			}
			held := maxTenantReadBytes - decodedBytesPerByte*(int64(len(etagPropFind))+maxResourceBytes) - 32768
			tenant.readBytes.Store(held)
			w := limitedRequest(ctx, b, "PROPFIND", tc.path, etagPropFind)
			assert.Equal(t, http.StatusServiceUnavailable, w.Code)
			assert.EqualValues(t, held, tenant.readBytes.Swap(0))
			assert.Equal(t, http.StatusMultiStatus, limitedRequest(ctx, b, "PROPFIND", tc.path, etagPropFind).Code)
		})
	}
}

func TestDAVConditionalWritesReserveReadSpace(t *testing.T) {
	ctx, b, calendar, _ := davDirs(t)
	id, err := AuthFromContext(ctx)
	require.NoError(t, err)
	tenant := b.tenant(id)
	body := []byte(event("DTSTART:20260601T000000Z\r\n"))
	file := filepath.Join(calendar, "event.ics")
	require.NoError(t, os.WriteFile(file, body, 0o600))
	tag := `"` + resourceETag(body) + `"`
	for _, tc := range []struct {
		method, tag, upload string
		space               int64
		status              int
	}{
		{"PUT", tag, event("DTSTART:20260602T000000Z\r\n"), decodedBytesPerByte * maxResourceBytes, http.StatusServiceUnavailable},
		{"DELETE", tag, "", decodedBytesPerByte * maxXMLBodyBytes, http.StatusServiceUnavailable},
		{"DELETE", "*", "", decodedBytesPerByte * maxXMLBodyBytes, http.StatusNoContent},
	} {
		held := maxTenantReadBytes - tc.space
		tenant.readBytes.Store(held)
		r := httptest.NewRequestWithContext(ctx, tc.method, limitsCalendarURL+"event.ics", strings.NewReader(tc.upload))
		r.Header.Set("If-Match", tc.tag)
		r.Header.Set("Content-Type", "text/calendar")
		w := httptest.NewRecorder()
		b.LimitRequests(&wcaldav.Handler{Backend: b, Prefix: Prefix}).ServeHTTP(w, r)
		assert.Equal(t, tc.status, w.Code)
		assert.Equal(t, held, tenant.readBytes.Swap(0))
		if tc.status == http.StatusServiceUnavailable {
			got, err := os.ReadFile(file)
			require.NoError(t, err)
			assert.Equal(t, body, got)
		}
	}
	assert.NoFileExists(t, file)
}

// Many small uploads over slow connections are ordinary use: a body of known
// size must not reserve the space of the largest one.
func TestSmallUploadsReserveTheirOwnSize(t *testing.T) {
	ctx, b, _, _ := davDirs(t)
	const uploads = 100
	reading := make(chan struct{}, uploads)
	release := make(chan struct{})
	h := b.LimitRequests(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	codes := make(chan int, uploads)
	for range uploads {
		go func() {
			body := event("DTSTART:20260101T000000Z\r\n")
			slow := readerFunc(func() { reading <- struct{}{}; <-release })
			r := httptest.NewRequestWithContext(ctx, http.MethodPut, limitsCalendarURL+"1.ics", io.MultiReader(slow, strings.NewReader(body)))
			r.ContentLength = int64(len(body))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			codes <- w.Code
			if w.Code != http.StatusCreated {
				reading <- struct{}{}
			}
		}()
	}
	for range uploads {
		<-reading
	}
	close(release)
	refused := 0
	for range uploads {
		if <-codes != http.StatusCreated {
			refused++
		}
	}
	assert.Zero(t, refused, "of %d small uploads", uploads)
}

type readerFunc func()

func (f readerFunc) Read([]byte) (int, error) {
	f()
	return 0, io.EOF
}
