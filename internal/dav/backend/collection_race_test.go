package backend

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	wcaldav "github.com/emersion/go-webdav/caldav"
	wcarddav "github.com/emersion/go-webdav/carddav"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// treeSnapshot records every entry below dir with its content, so a test can
// prove nothing below it was created, changed, chowned or removed.
func treeSnapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	require.NoError(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		entry := info.Mode().String() + " " + ownerOf(t, info)
		if info.Mode().IsRegular() {
			body, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			entry += " " + string(body)
		}
		out[rel] = entry
		return nil
	}))
	return out
}

// TestCollectionMutationsDoNotFollowSwappedLinks swaps a collection, or the
// directory holding the collections, for a symbolic link to a directory
// outside the tenant tree after the backend checked the path and before it
// writes. A backend that resolves the path again by name as root writes,
// chowns or deletes outside the tree; one that holds the directory it
// checked cannot.
func TestCollectionMutationsDoNotFollowSwappedLinks(t *testing.T) {
	const mailbox = "/alice@example.org/"
	for _, tc := range []struct {
		name string
		// swapped is replaced by a link to the outside directory, relative
		// to the tenant home.
		swapped string
		// outside seeds the outside directory with what the mutation would
		// hit there.
		outside map[string]string
		setup   func(t *testing.T, ctx context.Context, b *Backend, id state.TenantIdentity)
		run     func(ctx context.Context, b *Backend, id state.TenantIdentity) error
	}{
		{
			name:    "put calendar object",
			swapped: ".dav/calendars/default",
			outside: map[string]string{"evt.ics": "outside"},
			run: func(ctx context.Context, b *Backend, _ state.TenantIdentity) error {
				_, err := b.PutCalendarObject(ctx, CalendarPrefix+mailbox+"default/evt.ics",
					testCalendar("evt@example.org", "Race", time.Now(), time.Now().Add(time.Hour)), &wcaldav.PutCalendarObjectOptions{})
				return err
			},
		},
		{
			name:    "put address object",
			swapped: ".dav/addressbooks/contacts",
			outside: map[string]string{"bob.vcf": "outside"},
			run: func(ctx context.Context, b *Backend, _ state.TenantIdentity) error {
				_, err := b.PutAddressObject(ctx, AddressbookPrefix+mailbox+"contacts/bob.vcf",
					testCard("bob", "Bob"), &wcarddav.PutAddressObjectOptions{})
				return err
			},
		},
		{
			name:    "import contact",
			swapped: ".dav/addressbooks/team",
			setup: func(t *testing.T, ctx context.Context, b *Backend, id state.TenantIdentity) {
				_, err := b.ImportAddressBook(ctx, id, "team")
				require.NoError(t, err)
			},
			run: func(ctx context.Context, b *Backend, id state.TenantIdentity) error {
				_, _, err := b.ImportContact(ctx, id, "team", "bob.vcf", []byte("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:bob\r\nFN:Bob\r\nEND:VCARD\r\n"))
				return err
			},
		},
		{
			name:    "import event",
			swapped: ".dav/calendars/team",
			setup: func(t *testing.T, ctx context.Context, b *Backend, id state.TenantIdentity) {
				_, err := b.ImportCalendar(ctx, id, "team")
				require.NoError(t, err)
			},
			run: func(ctx context.Context, b *Backend, id state.TenantIdentity) error {
				_, _, err := b.ImportEvent(ctx, id, "team", "evt.ics", testICalBytesFor("evt-uid"))
				return err
			},
		},
		{
			name:    "create calendar",
			swapped: ".dav/calendars",
			run: func(ctx context.Context, b *Backend, _ state.TenantIdentity) error {
				return b.CreateCalendar(ctx, &wcaldav.Calendar{Path: CalendarPrefix + mailbox + "work/"})
			},
		},
		{
			name:    "create address book",
			swapped: ".dav/addressbooks",
			run: func(ctx context.Context, b *Backend, _ state.TenantIdentity) error {
				return b.CreateAddressBook(ctx, &wcarddav.AddressBook{Path: AddressbookPrefix + mailbox + "work/"})
			},
		},
		{
			name:    "import new address book",
			swapped: ".dav/addressbooks",
			run: func(ctx context.Context, b *Backend, id state.TenantIdentity) error {
				_, err := b.ImportAddressBook(ctx, id, "team")
				return err
			},
		},
		{
			name:    "import existing address book",
			swapped: ".dav/addressbooks",
			outside: map[string]string{"team/keep": "outside"},
			setup: func(t *testing.T, ctx context.Context, b *Backend, id state.TenantIdentity) {
				_, err := b.ImportAddressBook(ctx, id, "team")
				require.NoError(t, err)
			},
			run: func(ctx context.Context, b *Backend, id state.TenantIdentity) error {
				_, err := b.ImportAddressBook(ctx, id, "team")
				return err
			},
		},
		{
			name:    "import new calendar",
			swapped: ".dav/calendars",
			run: func(ctx context.Context, b *Backend, id state.TenantIdentity) error {
				_, err := b.ImportCalendar(ctx, id, "team")
				return err
			},
		},
		{
			name:    "delete calendar object",
			swapped: ".dav/calendars/default",
			outside: map[string]string{"evt.ics": "outside"},
			setup: func(t *testing.T, ctx context.Context, b *Backend, _ state.TenantIdentity) {
				_, err := b.PutCalendarObject(ctx, CalendarPrefix+mailbox+"default/evt.ics",
					testCalendar("evt@example.org", "Race", time.Now(), time.Now().Add(time.Hour)), &wcaldav.PutCalendarObjectOptions{})
				require.NoError(t, err)
			},
			run: func(ctx context.Context, b *Backend, _ state.TenantIdentity) error {
				return b.DeleteCalendarObject(ctx, CalendarPrefix+mailbox+"default/evt.ics")
			},
		},
		{
			name:    "delete address object",
			swapped: ".dav/addressbooks/contacts",
			outside: map[string]string{"bob.vcf": "outside"},
			setup: func(t *testing.T, ctx context.Context, b *Backend, _ state.TenantIdentity) {
				_, err := b.PutAddressObject(ctx, AddressbookPrefix+mailbox+"contacts/bob.vcf",
					testCard("bob", "Bob"), &wcarddav.PutAddressObjectOptions{})
				require.NoError(t, err)
			},
			run: func(ctx context.Context, b *Backend, _ state.TenantIdentity) error {
				return b.DeleteAddressObject(ctx, AddressbookPrefix+mailbox+"contacts/bob.vcf")
			},
		},
		{
			name:    "delete address book",
			swapped: ".dav/addressbooks",
			outside: map[string]string{"team/keep": "outside"},
			setup: func(t *testing.T, ctx context.Context, b *Backend, id state.TenantIdentity) {
				_, err := b.ImportAddressBook(ctx, id, "team")
				require.NoError(t, err)
			},
			run: func(ctx context.Context, b *Backend, _ state.TenantIdentity) error {
				return b.DeleteAddressBook(ctx, AddressbookPrefix+mailbox+"team/")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			outside := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(outside, "secret"), []byte("outside"), 0o600))
			for name, body := range tc.outside {
				require.NoError(t, os.MkdirAll(filepath.Join(outside, filepath.Dir(name)), 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(outside, name), []byte(body), 0o600))
			}

			armed := false
			swapped := false
			b := New(withBeforeUse(func() {
				if !armed {
					return
				}
				armed = false
				// What a tenant can do at any moment: move the checked
				// directory aside and plant a link in its place.
				target := filepath.Join(home, tc.swapped)
				require.NoError(t, os.Rename(target, target+".moved"))
				require.NoError(t, os.Symlink(outside, target))
				swapped = true
			}))
			id := testIdentity(t, home)
			ctx := ContextWithAuth(context.Background(), id)
			_, err := b.ListCalendars(ctx)
			require.NoError(t, err)
			_, err = b.ListAddressBooks(ctx)
			require.NoError(t, err)
			if tc.setup != nil {
				tc.setup(t, ctx, b, id)
			}
			before := treeSnapshot(t, outside)

			armed = true
			runErr := tc.run(ctx, b, id)
			require.True(t, swapped, "the mutation never reached its write (err: %v)", runErr)

			assert.Equal(t, before, treeSnapshot(t, outside), "the mutation reached outside the tenant tree (err: %v)", runErr)
			// The mutation still completes, on the directory it checked.
			require.NoError(t, runErr)
		})
	}
}

// TestPutRefusesSpecialResourcesWithoutBlocking plants a FIFO and a link to
// an outside file where a PUT reads the current resource for its
// preconditions. The backend holds its global lock there, so a read that
// blocks on the FIFO would stop every tenant's DAV writes, and one that
// follows the link would read outside the tenant tree as root.
func TestPutRefusesSpecialResourcesWithoutBlocking(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outside, "secret"), []byte("outside"), 0o600))
	b := New()
	ctx := authCtx(t, home)
	_, err := b.ListCalendars(ctx)
	require.NoError(t, err)
	coll := filepath.Join(home, ".dav", "calendars", "default")
	require.NoError(t, syscall.Mkfifo(filepath.Join(coll, "fifo.ics"), 0o600))
	require.NoError(t, os.Symlink(filepath.Join(outside, "secret"), filepath.Join(coll, "link.ics")))
	before := treeSnapshot(t, outside)

	for _, name := range []string{"fifo.ics", "link.ics"} {
		done := make(chan error, 1)
		go func() {
			_, err := b.PutCalendarObject(ctx, CalendarPrefix+"/alice@example.org/default/"+name,
				testCalendar("evt@example.org", "Special", time.Now(), time.Now().Add(time.Hour)), &wcaldav.PutCalendarObjectOptions{})
			done <- err
		}()
		select {
		case err := <-done:
			require.Error(t, err, name)
		case <-time.After(30 * time.Second):
			t.Fatalf("PUT over %s blocked", name)
		}
	}

	assert.Equal(t, before, treeSnapshot(t, outside))
	info, err := os.Lstat(filepath.Join(coll, "fifo.ics"))
	require.NoError(t, err)
	assert.NotZero(t, info.Mode()&os.ModeNamedPipe)
	target, err := os.Readlink(filepath.Join(coll, "link.ics"))
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(outside, "secret"), target)
}

// TestDeleteRefusesNonRegularResource leaves a link in a collection alone,
// and the file it points to, instead of treating it as a resource.
func TestDeleteRefusesNonRegularResource(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outside, "secret"), []byte("outside"), 0o600))
	b := New()
	ctx := authCtx(t, home)
	_, err := b.ListCalendars(ctx)
	require.NoError(t, err)
	link := filepath.Join(home, ".dav", "calendars", "default", "link.ics")
	require.NoError(t, os.Symlink(filepath.Join(outside, "secret"), link))

	err = b.DeleteCalendarObject(ctx, CalendarPrefix+"/alice@example.org/default/link.ics")
	require.Error(t, err)

	_, err = os.Lstat(link)
	require.NoError(t, err, "the link must stay")
	body, err := os.ReadFile(filepath.Join(outside, "secret"))
	require.NoError(t, err)
	assert.Equal(t, "outside", string(body))
}

func ownerOf(t *testing.T, info fs.FileInfo) string {
	t.Helper()
	st, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok, "no ownership metadata for %s", info.Name())
	return fmt.Sprintf("%d:%d", st.Uid, st.Gid)
}

func testICalBytesFor(uid string) []byte {
	return []byte("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//phpanel test//EN\r\nBEGIN:VEVENT\r\nUID:" + uid +
		"\r\nDTSTAMP:20260105T080000Z\r\nDTSTART:20260105T090000Z\r\nDTEND:20260105T100000Z\r\nSUMMARY:Race\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
}

// TestCollectionReadsDoNotFollowSwappedLinks swaps the collection for a link
// to another tenant's collection after the backend checked it and before it
// reads. A read that resolves the path again by name as root would serve
// the other tenant's objects; one through the checked directory cannot.
func TestCollectionReadsDoNotFollowSwappedLinks(t *testing.T) {
	const url = CalendarPrefix + "/alice@example.org/default/"
	for _, tc := range []struct {
		name string
		read func(ctx context.Context, b *Backend) ([]string, error)
	}{
		{"get calendar object", func(ctx context.Context, b *Backend) ([]string, error) {
			obj, err := b.GetCalendarObject(ctx, url+"evt.ics", &wcaldav.CalendarCompRequest{})
			if err != nil {
				return nil, err
			}
			return []string{eventUID(t, obj)}, nil
		}},
		{"list calendar objects", func(ctx context.Context, b *Backend) ([]string, error) {
			objs, err := b.ListCalendarObjects(ctx, url, &wcaldav.CalendarCompRequest{})
			if err != nil {
				return nil, err
			}
			uids := make([]string, 0, len(objs))
			for i := range objs {
				uids = append(uids, eventUID(t, &objs[i]))
			}
			return uids, nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			other := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(other, "evt.ics"), testICalBytesFor("bob-private"), 0o600))

			armed := false
			b := New(withBeforeUse(func() {
				if !armed {
					return
				}
				armed = false
				target := filepath.Join(home, ".dav", "calendars", "default")
				require.NoError(t, os.Rename(target, target+".moved"))
				require.NoError(t, os.Symlink(other, target))
			}))
			ctx := authCtx(t, home)
			_, err := b.PutCalendarObject(ctx, url+"evt.ics",
				testCalendar("alice-own", "Mine", time.Now(), time.Now().Add(time.Hour)), &wcaldav.PutCalendarObjectOptions{})
			require.NoError(t, err)

			armed = true
			uids, err := tc.read(ctx, b)
			require.NoError(t, err, "the read still completes, on the directory it checked")
			assert.Equal(t, []string{"alice-own"}, uids)
		})
	}
}

func eventUID(t *testing.T, obj *wcaldav.CalendarObject) string {
	t.Helper()
	require.NotNil(t, obj.Data)
	for _, child := range obj.Data.Children {
		if prop := child.Props.Get("UID"); prop != nil {
			return prop.Value
		}
	}
	t.Fatalf("calendar object %s has no UID", obj.Path)
	return ""
}

// TestCollectionReadsRefuseSpecialResourcesWithoutBlocking plants a FIFO and
// a link to a file outside the tree among a collection's objects. Reads
// must fail on them rather than block or read the link target as root.
func TestCollectionReadsRefuseSpecialResourcesWithoutBlocking(t *testing.T) {
	for _, name := range []string{"fifo.ics", "link.ics"} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			outside := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(outside, "secret.ics"), testICalBytesFor("outside"), 0o600))
			b := New()
			ctx := authCtx(t, home)
			_, err := b.ListCalendars(ctx)
			require.NoError(t, err)
			entry := filepath.Join(home, ".dav", "calendars", "default", name)
			if name == "fifo.ics" {
				require.NoError(t, syscall.Mkfifo(entry, 0o600))
			} else {
				require.NoError(t, os.Symlink(filepath.Join(outside, "secret.ics"), entry))
			}
			before := treeSnapshot(t, outside)

			for _, read := range []func() error{
				func() error {
					_, err := b.GetCalendarObject(ctx, CalendarPrefix+"/alice@example.org/default/"+name, &wcaldav.CalendarCompRequest{})
					return err
				},
				func() error {
					_, err := b.ListCalendarObjects(ctx, CalendarPrefix+"/alice@example.org/default/", &wcaldav.CalendarCompRequest{})
					return err
				},
			} {
				done := make(chan error, 1)
				go func() { done <- read() }()
				select {
				case err := <-done:
					require.Error(t, err)
				case <-time.After(30 * time.Second):
					t.Fatalf("reading %s blocked", name)
				}
			}
			assert.Equal(t, before, treeSnapshot(t, outside))
		})
	}
}
