package listener

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDAVRepeatedIfMatch(t *testing.T) {
	const mailbox = "a@example.com"
	const path = "/dav/calendar/" + mailbox + "/default/x.ics"
	s, _ := davTestServer(t, mailbox)
	var current string
	for _, method := range []string{"PUT", "PUT", "DELETE"} {
		body := testEvent
		if method == "DELETE" {
			body = ""
		}
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", basicHeader(mailbox, "pw"))
		r.Header.Set("Content-Type", "text/calendar")
		if current != "" {
			r.Header.Add("If-Match", `"old"`)
			r.Header.Add("If-Match", current)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		require.True(t, w.Code >= 200 && w.Code < 300, "%s returned %d", method, w.Code)
		if method == "PUT" {
			current = w.Header().Get("ETag")
			require.NotEmpty(t, current)
		}
	}
}

func TestDAVDeleteHonorsIfMatch(t *testing.T) {
	const mailbox = "a@example.com"
	card := "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Bob\r\nEND:VCARD\r\n"
	for _, kind := range []struct{ name, path, contentType, body, changed string }{
		{"event", "/dav/calendar/" + mailbox + "/default/x.ics", "text/calendar", testEvent, strings.Replace(testEvent, "UID:1", "UID:1\r\nSUMMARY:moved", 1)},
		{"contact", "/dav/contacts/" + mailbox + "/contacts/x.vcf", "text/vcard", card, strings.Replace(card, "Bob", "Rob", 1)},
	} {
		for _, tc := range []struct {
			name, ifMatch string // OLD and NEW stand for the ETags of the two versions
			want          int
		}{
			{"no header", "", http.StatusNoContent},
			{"any version", "*", http.StatusNoContent},
			{"current version", "NEW", http.StatusNoContent},
			{"changed since", "OLD", http.StatusPreconditionFailed},
			{"one of several versions", "OLD, NEW", http.StatusNoContent},
			{"quoted comma", `"old,tag", NEW`, http.StatusNoContent},
			{"weak", "W/NEW", http.StatusPreconditionFailed},
			{"weak among stale", "OLD, W/NEW", http.StatusPreconditionFailed},
			{"malformed list", "NEW, invalid", http.StatusBadRequest},
			{"malformed", "unquoted", http.StatusBadRequest},
		} {
			t.Run(kind.name+" "+tc.name, func(t *testing.T) {
				s, homes := davTestServer(t, mailbox)
				do := func(method, contentType, ifMatch, body string) *httptest.ResponseRecorder {
					r := httptest.NewRequest(method, kind.path, strings.NewReader(body))
					r.Header.Set("Authorization", basicHeader(mailbox, "pw"))
					if contentType != "" {
						r.Header.Set("Content-Type", contentType)
					}
					if ifMatch != "" {
						r.Header.Set("If-Match", ifMatch)
					}
					w := httptest.NewRecorder()
					s.Handler().ServeHTTP(w, r)
					return w
				}
				first := do("PUT", kind.contentType, "", kind.body)
				require.Equal(t, http.StatusCreated, first.Code)
				second := do("PUT", kind.contentType, "", kind.changed)
				require.NotEqual(t, first.Header().Get("ETag"), second.Header().Get("ETag"))
				seqFile := filepath.Join(homes[mailbox], ".dav/.meta/seq.json")
				before, err := os.ReadFile(seqFile)
				require.NoError(t, err)

				ifMatch := strings.NewReplacer("OLD", first.Header().Get("ETag"), "NEW", second.Header().Get("ETag")).Replace(tc.ifMatch)
				w := do("DELETE", "", ifMatch, "")
				assert.Equal(t, tc.want, w.Code, w.Body.String())

				left := do("GET", "", "", "").Code
				after, err := os.ReadFile(seqFile)
				require.NoError(t, err)
				if tc.want == http.StatusNoContent {
					assert.Equal(t, http.StatusNotFound, left)
					assert.NotEqual(t, before, after)
				} else {
					assert.Equal(t, http.StatusOK, left)
					assert.Equal(t, before, after, "a refused delete must not advance the sequence")
				}
			})
		}
	}
}

func TestDAVConditionalWritesKeepCurrentResource(t *testing.T) {
	const mailbox = "a@example.com"
	const book = "/dav/contacts/" + mailbox + "/contacts/"
	const path = book + "item"
	const card = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Bob\r\nEND:VCARD\r\n"
	for _, tc := range []struct {
		name, method, target, header string
		values                       []string
		status                       int
	}{
		{"stale collection", "DELETE", book, "If-Match", []string{`"old"`}, 412},
		{"empty match", "DELETE", path, "If-Match", []string{""}, 400},
		{"empty put match", "PUT", path, "If-Match", []string{""}, 400},
		{"existing collection", "DELETE", book, "If-None-Match", []string{"*"}, 412},
		{"existing contact", "DELETE", path, "If-None-Match", []string{"*"}, 412},
		{"weak comparison", "DELETE", path, "If-None-Match", []string{`"old", W/CURRENT`}, 412},
		{"repeated header", "PUT", path, "If-None-Match", []string{`"old"`, "CURRENT"}, 412},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, homes := davTestServer(t, mailbox)
			first := davRequest(t.Context(), s, mailbox, "PUT", path, "text/vcard", strings.NewReader(card))
			require.Equal(t, http.StatusCreated, first.Code)
			seq := filepath.Join(homes[mailbox], ".dav/.meta/seq.json")
			before, err := os.ReadFile(seq)
			require.NoError(t, err)
			var body string
			if tc.method == "PUT" {
				body = strings.Replace(card, "Bob", "Rob", 1)
			}
			r := httptest.NewRequest(tc.method, tc.target, strings.NewReader(body))
			r.Header.Set("Authorization", basicHeader(mailbox, "pw"))
			r.Header.Set("Content-Type", "text/vcard")
			for _, value := range tc.values {
				r.Header.Add(tc.header, strings.ReplaceAll(value, "CURRENT", first.Header().Get("ETag")))
			}
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			assert.Equal(t, tc.status, w.Code)
			after, err := os.ReadFile(seq)
			require.NoError(t, err)
			assert.Equal(t, before, after)
			assert.Equal(t, http.StatusOK, davRequest(t.Context(), s, mailbox, "GET", path, "", nil).Code)
		})
	}
}
