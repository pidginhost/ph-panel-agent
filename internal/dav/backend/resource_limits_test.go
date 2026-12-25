package backend

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-vcard"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/state"
)

const testedResourceLimit = 4 << 20

type resourceLimitCase struct {
	name     string
	dir      string
	resource string
	body     []byte
	put      func(context.Context, *Backend, string) error
	get      func(context.Context, *Backend) error
	list     func(context.Context, *Backend) error
	imported func(context.Context, *Backend, state.TenantIdentity, []byte) error
}

func resourceLimitCases() []resourceLimitCase {
	const calendarURL = CalendarPrefix + "/alice@example.org/default/"
	const addressURL = AddressbookPrefix + "/alice@example.org/contacts/"
	return []resourceLimitCase{
		{
			name: "calendar", dir: "calendars/default", resource: "evt.ics",
			body: []byte("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\nUID:evt\r\nDTSTAMP:20260105T080000Z\r\nDTSTART:20260105T090000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"),
			put: func(ctx context.Context, b *Backend, text string) error {
				_, err := b.PutCalendarObject(ctx, calendarURL+"evt.ics", testCalendar("evt", text, time.Now(), time.Now().Add(time.Hour)), nil)
				return err
			},
			get: func(ctx context.Context, b *Backend) error {
				_, err := b.GetCalendarObject(ctx, calendarURL+"evt.ics", nil)
				return err
			},
			list: func(ctx context.Context, b *Backend) error {
				_, err := b.ListCalendarObjects(ctx, calendarURL, nil)
				return err
			},
			imported: func(ctx context.Context, b *Backend, id state.TenantIdentity, body []byte) error {
				_, _, err := b.ImportEvent(ctx, id, "default", "evt.ics", body)
				return err
			},
		},
		{
			name: "addressbook", dir: "addressbooks/contacts", resource: "bob.vcf",
			body: []byte("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:bob\r\nFN:Bob\r\nEND:VCARD\r\n"),
			put: func(ctx context.Context, b *Backend, text string) error {
				_, err := b.PutAddressObject(ctx, addressURL+"bob.vcf", testCard("bob", text), nil)
				return err
			},
			get: func(ctx context.Context, b *Backend) error {
				_, err := b.GetAddressObject(ctx, addressURL+"bob.vcf", nil)
				return err
			},
			list: func(ctx context.Context, b *Backend) error {
				_, err := b.ListAddressObjects(ctx, addressURL, nil)
				return err
			},
			imported: func(ctx context.Context, b *Backend, id state.TenantIdentity, body []byte) error {
				_, _, err := b.ImportContact(ctx, id, "contacts", "bob.vcf", body)
				return err
			},
		},
	}
}

func paddedResource(body []byte, size int) []byte {
	end := bytes.Index(body, []byte("END:"))
	padding := "X-PADDING:" + strings.Repeat("x", size-len(body)-len("X-PADDING:\r\n")) + "\r\n"
	return []byte(string(body[:end]) + padding + string(body[end:]))
}

// Tenant shell access bypasses the HTTP/import body limits. Every operation
// that reads an existing resource must still bound its memory use, including
// the PUT precondition and import comparisons under the backend-wide lock.
func TestOversizedStoredResources(t *testing.T) {
	for _, tc := range resourceLimitCases() {
		t.Run(tc.name, func(t *testing.T) {
			for _, operation := range []string{"get", "list", "put", "import"} {
				t.Run(operation, func(t *testing.T) {
					home := t.TempDir()
					id := testIdentity(t, home)
					ctx := ContextWithAuth(context.Background(), id)
					b := New()
					require.NoError(t, tc.put(ctx, b, "original"))
					file := filepath.Join(home, ".dav", tc.dir, tc.resource)
					// A padding property keeps the object valid. A parser
					// error must not accidentally satisfy the size rejection.
					body := paddedResource(tc.body, testedResourceLimit+1)
					require.NoError(t, os.WriteFile(file, body, 0o600))
					seqFile := filepath.Join(home, ".dav", ".meta", "seq.json")
					seqBefore, err := os.ReadFile(seqFile)
					require.NoError(t, err)

					switch operation {
					case "get":
						err = tc.get(ctx, b)
					case "list":
						err = tc.list(ctx, b)
					case "put":
						err = tc.put(ctx, b, "replacement")
					case "import":
						err = tc.imported(ctx, b, id, tc.body)
					}
					if operation == "list" {
						// One file must not make the collection unreadable.
						assert.NoError(t, err)
					} else {
						assert.ErrorContains(t, err, "resource exceeds 4194304 bytes")
					}
					seqAfter, err := os.ReadFile(seqFile)
					require.NoError(t, err)
					assert.Equal(t, seqBefore, seqAfter, "rejected input must not advance the sequence")
					after, err := os.ReadFile(file)
					require.NoError(t, err)
					assert.True(t, bytes.Equal(body, after), "rejected input must not replace the resource")

					// Prove the backend released its lock and can recover once
					// the tenant removes the oversized file.
					require.NoError(t, os.Remove(file))
					require.NoError(t, tc.put(ctx, b, "recovered"))
				})
			}
		})
	}
}

func TestStoredResourceAtSizeLimit(t *testing.T) {
	for _, tc := range resourceLimitCases() {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			ctx := authCtx(t, home)
			b := New()
			require.NoError(t, tc.put(ctx, b, "original"))
			body := paddedResource(tc.body, testedResourceLimit)
			require.NoError(t, os.WriteFile(filepath.Join(home, ".dav", tc.dir, tc.resource), body, 0o600))
			require.NoError(t, tc.get(ctx, b))
			require.NoError(t, tc.list(ctx, b))
			require.NoError(t, tc.put(ctx, b, "replacement"))
		})
	}
}

func TestOversizedPutLeavesResourceAndSequenceUnchanged(t *testing.T) {
	for _, tc := range resourceLimitCases() {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			ctx := authCtx(t, home)
			b := New()
			require.NoError(t, tc.put(ctx, b, "original"))
			file := filepath.Join(home, ".dav", tc.dir, tc.resource)
			before, err := os.ReadFile(file)
			require.NoError(t, err)
			seqFile := filepath.Join(home, ".dav", ".meta", "seq.json")
			seqBefore, err := os.ReadFile(seqFile)
			require.NoError(t, err)

			err = tc.put(ctx, b, strings.Repeat("x", testedResourceLimit))
			assert.ErrorContains(t, err, "413")
			assert.ErrorContains(t, err, "resource exceeds 4194304 bytes")
			after, err := os.ReadFile(file)
			require.NoError(t, err)
			assert.True(t, bytes.Equal(before, after))
			seqAfter, err := os.ReadFile(seqFile)
			require.NoError(t, err)
			assert.Equal(t, seqBefore, seqAfter)
		})
	}
}

func TestPutContactSizeBoundary(t *testing.T) {
	var empty bytes.Buffer
	require.NoError(t, vcard.NewEncoder(&empty).Encode(testCard("bob", "")))
	for _, tc := range []struct {
		name  string
		extra int
	}{
		{"below limit", -1},
		{"at limit", 0},
		{"above limit", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			ctx := authCtx(t, home)
			b := New()
			card := testCard("bob", strings.Repeat("x", testedResourceLimit-empty.Len()+tc.extra))
			url := AddressbookPrefix + "/alice@example.org/contacts/bob.vcf"
			_, err := b.PutAddressObject(ctx, url, card, nil)
			if tc.extra > 0 {
				require.ErrorContains(t, err, "413")
				return
			}
			require.NoError(t, err)
			got, err := b.GetAddressObject(ctx, url, nil)
			require.NoError(t, err)
			assert.EqualValues(t, testedResourceLimit+tc.extra, got.ContentLength)
			assert.True(t, card.Value(vcard.FieldFormattedName) == got.Card.Value(vcard.FieldFormattedName))
		})
	}
}

func TestCollectionsAdvertiseResourceLimit(t *testing.T) {
	ctx := authCtx(t, t.TempDir())
	b := New()
	for _, tc := range []struct {
		name string
		read func(t *testing.T) (int64, int64, error)
	}{
		{"calendar", func(t *testing.T) (int64, int64, error) {
			collections, err := b.ListCalendars(ctx)
			if err != nil {
				return 0, 0, err
			}
			require.Len(t, collections, 1)
			collection, err := b.GetCalendar(ctx, collections[0].Path)
			if err != nil {
				return 0, 0, err
			}
			return collections[0].MaxResourceSize, collection.MaxResourceSize, nil
		}},
		{"addressbook", func(t *testing.T) (int64, int64, error) {
			collections, err := b.ListAddressBooks(ctx)
			if err != nil {
				return 0, 0, err
			}
			require.Len(t, collections, 1)
			collection, err := b.GetAddressBook(ctx, collections[0].Path)
			if err != nil {
				return 0, 0, err
			}
			return collections[0].MaxResourceSize, collection.MaxResourceSize, nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listed, fetched, err := tc.read(t)
			require.NoError(t, err)
			assert.EqualValues(t, testedResourceLimit, listed)
			assert.EqualValues(t, testedResourceLimit, fetched)
		})
	}
}
