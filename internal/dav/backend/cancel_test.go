package backend

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-ical"
	"github.com/emersion/go-vcard"
	wcaldav "github.com/emersion/go-webdav/caldav"
	wcarddav "github.com/emersion/go-webdav/carddav"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/dav/store"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

func TestMutationCancelsBehindBackendWriter(t *testing.T) {
	const contacts = AddressbookPrefix + "/alice@example.com/contacts/"
	const calendar = CalendarPrefix + "/alice@example.com/default/"
	card := testCard("contact", "Contact", "bob@example.com")
	event := testCalendar("event", "Event", time.Now().UTC(), time.Now().UTC().Add(time.Hour))
	var cardBody, eventBody strings.Builder
	require.NoError(t, vcard.NewEncoder(&cardBody).Encode(card))
	require.NoError(t, ical.NewEncoder(&eventBody).Encode(event))
	for _, tc := range []struct {
		name string
		run  func(context.Context, *Backend, state.TenantIdentity) error
	}{
		{"create address book", func(ctx context.Context, b *Backend, _ state.TenantIdentity) error {
			return b.CreateAddressBook(ctx, &wcarddav.AddressBook{Path: AddressbookPrefix + "/alice@example.com/new/"})
		}},
		{"create calendar", func(ctx context.Context, b *Backend, _ state.TenantIdentity) error {
			return b.CreateCalendar(ctx, &wcaldav.Calendar{Path: CalendarPrefix + "/alice@example.com/new/"})
		}},
		{"put contact", func(ctx context.Context, b *Backend, _ state.TenantIdentity) error {
			_, err := b.PutAddressObject(ctx, contacts+"contact.vcf", card, nil)
			return err
		}},
		{"put event", func(ctx context.Context, b *Backend, _ state.TenantIdentity) error {
			_, err := b.PutCalendarObject(ctx, calendar+"event.ics", event, nil)
			return err
		}},
		{"delete contact", func(ctx context.Context, b *Backend, _ state.TenantIdentity) error {
			return b.DeleteAddressObject(ctx, contacts+"contact.vcf")
		}},
		{"delete event", func(ctx context.Context, b *Backend, _ state.TenantIdentity) error {
			return b.DeleteCalendarObject(ctx, calendar+"event.ics")
		}},
		{"delete address book", func(ctx context.Context, b *Backend, _ state.TenantIdentity) error {
			return b.DeleteAddressBook(ctx, contacts)
		}},
		{"import contact", func(ctx context.Context, b *Backend, id state.TenantIdentity) error {
			_, _, err := b.ImportContact(ctx, id, store.DefaultAddressbookSlug, "contact.vcf", []byte(cardBody.String()))
			return err
		}},
		{"import event", func(ctx context.Context, b *Backend, id state.TenantIdentity) error {
			_, _, err := b.ImportEvent(ctx, id, "default", "event.ics", []byte(eventBody.String()))
			return err
		}},
		{"import address book", func(ctx context.Context, b *Backend, id state.TenantIdentity) error {
			_, err := b.ImportAddressBook(ctx, id, "imported")
			return err
		}},
		{"import calendar", func(ctx context.Context, b *Backend, id state.TenantIdentity) error {
			_, err := b.ImportCalendar(ctx, id, "imported")
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := testIdentity(t, t.TempDir())
			id.Username = "alice@example.com"
			_, err := store.EnsureDAVRoot(context.Background(), id)
			require.NoError(t, err)
			before := treeSnapshot(t, id.HomeDir)
			b := New()
			// A different request holds the tenant's mutex while waiting for
			// its sequence lock; cancellation must release this waiter.
			mu := &b.tenant(id).mu
			mu.Lock()
			done := make(chan error, 1)
			pending := true
			t.Cleanup(func() {
				mu.Unlock()
				if pending {
					_ = <-done
				}
			})
			ctx, cancel := context.WithTimeout(ContextWithAuth(context.Background(), id), 100*time.Millisecond)
			defer cancel()
			go func() { done <- tc.run(ctx, b, id) }()
			select {
			case err := <-done:
				pending = false
				require.ErrorIs(t, err, context.DeadlineExceeded)
			case <-time.After(5 * time.Second):
				t.Fatal("queued DAV mutation ignored its deadline")
			}
			assert.Equal(t, before, treeSnapshot(t, id.HomeDir))
		})
	}
}
