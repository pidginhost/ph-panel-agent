package listener

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The decoders recurse per nesting level, and a stack overflow ends the whole
// agent. A small maximum stack makes any recursion on these bodies fatal.
func TestDAVRequestsRefuseNestedAndOversizedBodies(t *testing.T) {
	const mailbox = "a@example.com"
	s, _ := davTestServer(t, mailbox)
	defer debug.SetMaxStack(debug.SetMaxStack(4 << 20))
	home, contacts := "/dav/calendar/"+mailbox+"/", "/dav/contacts/"+mailbox+"/"
	xmlOf := func(size int) string {
		return (`<propfind xmlns="DAV:"><prop>` + strings.Repeat("<a>", size/3))[:size]
	}
	for _, tc := range []struct {
		name, method, path, contentType, body string
		want                                  int
	}{
		{"nested components at the size limit", "PUT", home + "default/x.ics", "text/calendar", strings.Repeat("BEGIN:\n", 4<<20/7), 413},
		{"nested components folded", "PUT", home + "default/x.ics", "text/calendar", strings.Repeat("BE\n GIN:X\n", 4<<20/10), 413},
		{"nested components in other letters", "PUT", home + "default/x.ics", "text/calendar", strings.Repeat("beg\u0131n:X\n", 4<<20/9), 413},
		{"calendar over the size limit", "PUT", home + "default/x.ics", "text/calendar", strings.Repeat("X", 4<<20+1), 413},
		{"contact over the size limit", "PUT", contacts + "contacts/x.vcf", "text/vcard", strings.Repeat("X", 4<<20+1), 413},
		{"nested propfind at the size limit", "PROPFIND", home, "application/xml", xmlOf(256 << 10), 400},
		{"nested contacts propfind", "PROPFIND", contacts, "application/xml", xmlOf(256 << 10), 400},
		{"nested proppatch", "PROPPATCH", home + "default/", "application/xml", xmlOf(256 << 10), 400},
		{"nested report", "REPORT", home + "default/", "application/xml", xmlOf(256 << 10), 400},
		{"nested mkcol", "MKCOL", home + "new/", "application/xml", xmlOf(256 << 10), 400},
		{"propfind over the size limit", "PROPFIND", home, "application/xml", xmlOf(256<<10 + 1), 413},
		{"unknown method", "FOO", home, "application/xml", xmlOf(256<<10 + 1), 413},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := davRequest(t.Context(), s, mailbox, tc.method, tc.path, tc.contentType, strings.NewReader(tc.body))
			assert.Equal(t, tc.want, w.Code, w.Body.String())
		})
	}
	// The limits must not refuse an ordinary request afterwards.
	assert.Equal(t, http.StatusCreated, davRequest(t.Context(), s, mailbox, "PUT", home+"default/x.ics", "text/calendar", strings.NewReader(testEvent)).Code)
	w := davRequest(t.Context(), s, mailbox, "PROPFIND", home+"default/", "", http.NoBody)
	assert.Equal(t, http.StatusMultiStatus, w.Code)
	assert.Contains(t, w.Body.String(), "x.ics")
}

func TestDAVPutRefusesQuadraticParameters(t *testing.T) {
	const mailbox = "a@example.com"
	s, homes := davTestServer(t, mailbox)
	calendar := func(line string) string {
		return strings.Replace(testEvent, "UID:1\r\n", "UID:1\r\n"+line+"\r\n", 1)
	}
	card := func(line string) string {
		return "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Bob\r\n" + line + "\r\nEND:VCARD\r\n"
	}
	long := strings.Repeat("a", 1_000_000)
	for _, tc := range []struct {
		name, path, contentType, body string
		want                          int
	}{
		{"plain value", "calendar/%s/default/x.ics", "text/calendar", calendar("X-A;P=" + long + ":v"), 413},
		{"quoted value", "calendar/%s/default/x.ics", "text/calendar", calendar(`X-A;P="` + long + `":v`), 413},
		{"unterminated value", "calendar/%s/default/x.ics", "text/calendar", calendar(`X-A;P="` + long), 413},
		{"value behind a colon", "calendar/%s/default/x.ics", "text/calendar", calendar("X-A;P:v=" + long + ":v"), 413},
		{"folded value", "calendar/%s/default/x.ics", "text/calendar", calendar("X-A;P=" + strings.Repeat(strings.Repeat("a", 70)+"\r\n ", 14_000) + ":v"), 413},
		{"contact parameters", "contacts/%s/contacts/x.vcf", "text/vcard", card("NOTE;A=" + strings.Repeat("1,", 500_000) + ":v"), 413},
		{"long plain property", "calendar/%s/default/x.ics", "text/calendar", calendar("DESCRIPTION;LANGUAGE=en:" + long), 201},
		{"rich text description", "calendar/%s/default/x.ics", "text/calendar", calendar(`DESCRIPTION;ALTREP="data:text/html,` + long[:60_000] + `":v`), 201},
		{"contact photo", "contacts/%s/contacts/x.vcf", "text/vcard", card("PHOTO;ENCODING=b;TYPE=JPEG:" + strings.Repeat(long, 4)), 201},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			w := davRequest(t.Context(), s, mailbox, "PUT", "/dav/"+fmt.Sprintf(tc.path, mailbox), tc.contentType, strings.NewReader(tc.body))
			assert.Equal(t, tc.want, w.Code, w.Body.String())
			assert.Less(t, time.Since(start), 10*time.Second)
			if tc.want == 201 {
				w = davRequest(t.Context(), s, mailbox, "GET", "/dav/"+fmt.Sprintf(tc.path, mailbox), "", nil)
				assert.Equal(t, http.StatusOK, w.Code)
			}
		})
	}

	// The tenant can also place such a file in its home directly.
	dir := filepath.Join(homes[mailbox], ".dav/calendars/default")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "good.ics"), []byte(testEvent), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "slow.ics"), []byte(calendar("X-A;P="+long+":v")), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "deep.ics"), []byte(strings.Repeat("BEGIN:X\n", 1000)), 0o600))
	base := "/dav/calendar/" + mailbox + "/default/"
	assert.Equal(t, http.StatusInternalServerError, davRequest(t.Context(), s, mailbox, "GET", base+"slow.ics", "", nil).Code)
	for name, body := range map[string]string{
		"with data": `<propfind xmlns="DAV:"><prop><getetag/><c:calendar-data xmlns:c="urn:ietf:params:xml:ns:caldav"/></prop></propfind>`,
		"etags":     `<propfind xmlns="DAV:"><prop><getetag/></prop></propfind>`,
	} {
		w := davRequest(t.Context(), s, mailbox, "PROPFIND", base, "application/xml", strings.NewReader(body))
		assert.Equal(t, http.StatusMultiStatus, w.Code, name)
		assert.Contains(t, w.Body.String(), "good.ics", name)
		assert.NotContains(t, w.Body.String(), "slow.ics", name)
		assert.NotContains(t, w.Body.String(), "deep.ics", name)
	}
}
