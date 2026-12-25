package backend

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"

	"github.com/emersion/go-ical"
	"github.com/emersion/go-vcard"
	"github.com/emersion/go-webdav"
	wcaldav "github.com/emersion/go-webdav/caldav"
	wcarddav "github.com/emersion/go-webdav/carddav"

	"github.com/pidginhost/ph-panel-agent/internal/dav/store"
	"github.com/pidginhost/ph-panel-agent/internal/state"
	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

// Prefix is the URL prefix the listener mounts the DAV handlers at.
// Both CalDAV and CardDAV live under this prefix; per-tenant URLs
// take the shape /dav/calendar/<mailbox>/...
const (
	Prefix            = "/dav"
	CalendarPrefix    = Prefix + "/calendar"
	AddressbookPrefix = Prefix + "/contacts"

	maxContactEventNameBytes  = 512
	maxContactEventEmailBytes = 320
)

// Backend implements both wcaldav.Backend and wcarddav.Backend over
// the per-tenant file store. The Backend is constructed once at agent
// startup; per-request tenant identity rides on the context.
type Backend struct {
	tenants   sync.Map // tenant home -> *tenantState
	eventSink EventSink
	// beforeUse, when set, runs after an operation has resolved and checked
	// its collection and right before it reads or writes there. Tests use
	// it to swap the collection for a symbolic link inside that window.
	beforeUse func()
}

// tenantState is shared by all requests of one tenant home.
type tenantState struct {
	mu        sync.Mutex   // serializes writes, so sequence and files agree
	readBytes atomic.Int64 // estimated memory of the requests in flight
}

func (b *Backend) tenant(id state.TenantIdentity) *tenantState {
	t, _ := b.tenants.LoadOrStore(id.HomeDir, &tenantState{})
	return t.(*tenantState)
}

// Option customises the DAV backend.
type Option func(*Backend)

// EventSink receives DAV object mutation events. The listener will
// wire this to the control emitter in a later phase; tests and current
// callers can leave it nil for no-op behaviour.
type EventSink interface {
	EmitDAVEvent(ctx context.Context, event Event)
}

// Event describes one DAV resource mutation.
type Event struct {
	Type       string
	TenantID   string
	Username   string
	Collection string
	Resource   string
	Seq        uint64
	Path       string
	Metadata   map[string]string
}

// WithEventSink wires a future listener-side emitter into the backend.
func WithEventSink(sink EventSink) Option {
	return func(b *Backend) {
		b.eventSink = sink
	}
}

// withBeforeUse sets the hook run between an operation's checks and its
// reads or writes.
func withBeforeUse(hook func()) Option {
	return func(b *Backend) {
		b.beforeUse = hook
	}
}

func (b *Backend) runBeforeUse() {
	if b.beforeUse != nil {
		b.beforeUse()
	}
}

// New returns a Backend ready to back a go-webdav handler.
func New(opts ...Option) *Backend {
	b := &Backend{}
	for _, opt := range opts {
		if opt != nil {
			opt(b)
		}
	}
	return b
}

// Compile-time interface compliance.
var (
	_ wcaldav.Backend  = (*Backend)(nil)
	_ wcarddav.Backend = (*Backend)(nil)
)

// CurrentUserPrincipal returns the principal URL for the
// authenticated tenant. The shape `/dav/principals/<mailbox>/` is the
// stable identifier client libraries cache.
func (b *Backend) CurrentUserPrincipal(ctx context.Context) (string, error) {
	id, err := AuthFromContext(ctx)
	if err != nil {
		return "", err
	}
	return Prefix + "/principals/" + url.PathEscape(strings.ToLower(id.Username)) + "/", nil
}

// CalendarHomeSetPath returns the calendar-home-set URL.
func (b *Backend) CalendarHomeSetPath(ctx context.Context) (string, error) {
	id, err := AuthFromContext(ctx)
	if err != nil {
		return "", err
	}
	return CalendarPrefix + "/" + url.PathEscape(strings.ToLower(id.Username)) + "/", nil
}

// AddressBookHomeSetPath returns the addressbook-home-set URL.
func (b *Backend) AddressBookHomeSetPath(ctx context.Context) (string, error) {
	id, err := AuthFromContext(ctx)
	if err != nil {
		return "", err
	}
	return AddressbookPrefix + "/" + url.PathEscape(strings.ToLower(id.Username)) + "/", nil
}

// ListCalendars scans the tenant's calendars directory + emits
// metadata for every collection found.
func (b *Backend) ListCalendars(ctx context.Context) ([]wcaldav.Calendar, error) {
	id, err := AuthFromContext(ctx)
	if err != nil {
		return nil, err
	}
	paths, err := store.EnsureDAVRoot(ctx, id)
	if err != nil {
		return nil, err
	}
	slugs, err := collectionSlugs(ctx, paths, store.CalendarsSubdir)
	if err != nil {
		return nil, err
	}
	out := make([]wcaldav.Calendar, 0, len(slugs))
	for _, slug := range slugs {
		out = append(out, wcaldav.Calendar{
			Path:                  collectionPath(CalendarPrefix, id, slug),
			Name:                  slug,
			Description:           "",
			MaxResourceSize:       maxResourceBytes,
			SupportedComponentSet: []string{"VEVENT", "VTODO"},
		})
	}
	return out, nil
}

// ListAddressBooks scans the tenant's addressbooks directory.
func (b *Backend) ListAddressBooks(ctx context.Context) ([]wcarddav.AddressBook, error) {
	id, err := AuthFromContext(ctx)
	if err != nil {
		return nil, err
	}
	paths, err := store.EnsureDAVRoot(ctx, id)
	if err != nil {
		return nil, err
	}
	slugs, err := collectionSlugs(ctx, paths, store.AddressbooksSubdir)
	if err != nil {
		return nil, err
	}
	out := make([]wcarddav.AddressBook, 0, len(slugs))
	for _, slug := range slugs {
		out = append(out, wcarddav.AddressBook{
			Path:                 collectionPath(AddressbookPrefix, id, slug),
			Name:                 slug,
			Description:          "",
			MaxResourceSize:      maxResourceBytes,
			SupportedAddressData: []wcarddav.AddressDataType{{ContentType: "text/vcard", Version: "4.0"}},
		})
	}
	return out, nil
}

// GetCalendar returns metadata for one calendar collection.
func (b *Backend) GetCalendar(ctx context.Context, urlPath string) (*wcaldav.Calendar, error) {
	id, slug, err := b.parseCollectionPath(ctx, CalendarPrefix, urlPath)
	if err != nil {
		return nil, err
	}
	paths, err := store.EnsureDAVRoot(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := requireCollection(paths, store.CalendarsSubdir, slug, "calendar"); err != nil {
		return nil, err
	}
	return &wcaldav.Calendar{
		Path:                  collectionPath(CalendarPrefix, id, slug),
		Name:                  slug,
		MaxResourceSize:       maxResourceBytes,
		SupportedComponentSet: []string{"VEVENT", "VTODO"},
	}, nil
}

// GetAddressBook returns metadata for one addressbook collection.
func (b *Backend) GetAddressBook(ctx context.Context, urlPath string) (*wcarddav.AddressBook, error) {
	id, slug, err := b.parseCollectionPath(ctx, AddressbookPrefix, urlPath)
	if err != nil {
		return nil, err
	}
	paths, err := store.EnsureDAVRoot(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := requireCollection(paths, store.AddressbooksSubdir, slug, "addressbook"); err != nil {
		return nil, err
	}
	return &wcarddav.AddressBook{
		Path:                 collectionPath(AddressbookPrefix, id, slug),
		Name:                 slug,
		MaxResourceSize:      maxResourceBytes,
		SupportedAddressData: []wcarddav.AddressDataType{{ContentType: "text/vcard", Version: "4.0"}},
	}, nil
}

// CreateCalendar handles MKCALENDAR.
func (b *Backend) CreateCalendar(ctx context.Context, c *wcaldav.Calendar) error {
	id, slug, err := b.parseCollectionPath(ctx, CalendarPrefix, c.Path)
	if err != nil {
		return err
	}
	paths, err := store.EnsureDAVRoot(ctx, id)
	if err != nil {
		return err
	}
	seq, err := b.createCollection(ctx, paths, id, store.CalendarsSubdir, store.SeqKindCalendar, slug)
	if err != nil {
		return err
	}
	b.emitEvent(ctx, id, "calendar.changed", slug, "", collectionPath(CalendarPrefix, id, slug), seq, map[string]string{
		"calendar_slug": slug,
	})
	return nil
}

// CreateAddressBook handles MKCOL with an addressbook resourcetype.
func (b *Backend) CreateAddressBook(ctx context.Context, ab *wcarddav.AddressBook) error {
	id, slug, err := b.parseCollectionPath(ctx, AddressbookPrefix, ab.Path)
	if err != nil {
		return err
	}
	paths, err := store.EnsureDAVRoot(ctx, id)
	if err != nil {
		return err
	}
	seq, err := b.createCollection(ctx, paths, id, store.AddressbooksSubdir, store.SeqKindAddressbook, slug)
	if err != nil {
		return err
	}
	b.emitEvent(ctx, id, "addressbook.changed", slug, "", collectionPath(AddressbookPrefix, id, slug), seq, map[string]string{
		"addressbook_slug": slug,
	})
	return nil
}

func (b *Backend) createCollection(ctx context.Context, paths store.Paths, id state.TenantIdentity, subdir, seqKind, slug string) (uint64, error) {
	mu := &b.tenant(id).mu
	if err := store.LockContext(ctx, mu); err != nil {
		return 0, err
	}
	defer mu.Unlock()
	seq, err := nextSeq(ctx, paths, id.Username, seqKind)
	if err != nil {
		return 0, err
	}
	return seq, b.ensureCollection(paths, subdir, slug, id)
}

// DeleteAddressBook removes the addressbook + its contents.
func (b *Backend) DeleteAddressBook(ctx context.Context, urlPath string) error {
	id, slug, err := b.parseCollectionPath(ctx, AddressbookPrefix, urlPath)
	if err != nil {
		return err
	}
	paths, err := store.EnsureDAVRoot(ctx, id)
	if err != nil {
		return err
	}
	var seq uint64
	if err := func() (err error) {
		mu := &b.tenant(id).mu
		if err := store.LockContext(ctx, mu); err != nil {
			return err
		}
		defer mu.Unlock()
		parent, err := store.OpenCollections(paths, store.AddressbooksSubdir)
		if err != nil {
			return err
		}
		defer func() { err = withClose(err, parent.Close()) }()
		info, err := parent.Lstat(slug)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return davNotFound("addressbook collection missing")
		case err != nil:
			return fmt.Errorf("dav/backend: inspect addressbook collection: %w", err)
		case info.IsSymlink():
			return fmt.Errorf("dav/backend: addressbook %s must not be a symlink", slug)
		case !info.IsDir():
			return davNotFound("addressbook collection missing")
		}
		// Collections exist here but have no ETag. Only a wildcard can
		// match, and a failed condition must protect the whole book.
		if r := requestFrom(ctx); r != nil {
			if err := checkConditions(r.ifMatch, r.ifNoneMatch, "", true); err != nil {
				return err
			}
		}
		seq, err = nextSeq(ctx, paths, id.Username, store.SeqKindAddressbook)
		if err != nil {
			return err
		}
		b.runBeforeUse()
		// RemoveAll unlinks links it meets instead of descending into them.
		if err := parent.RemoveAll(slug); err != nil {
			return fmt.Errorf("dav/backend: delete addressbook %s: %w", slug, err)
		}
		return nil
	}(); err != nil {
		return err
	}
	b.emitEvent(ctx, id, "addressbook.deleted", slug, "", collectionPath(AddressbookPrefix, id, slug), seq, map[string]string{
		"addressbook_slug": slug,
		"deleted":          "true",
	})
	return nil
}

// GetCalendarObject loads a single .ics resource.
func (b *Backend) GetCalendarObject(ctx context.Context, urlPath string, req *wcaldav.CalendarCompRequest) (*wcaldav.CalendarObject, error) {
	id, slug, resource, err := b.parseResourcePath(ctx, CalendarPrefix, urlPath)
	if err != nil {
		return nil, err
	}
	paths, err := store.EnsureDAVRoot(ctx, id)
	if err != nil {
		return nil, err
	}
	body, err := b.readObject(ctx, paths, store.CalendarsSubdir, slug, "calendar", resource)
	if err != nil {
		return nil, err
	}
	cal, err := requestFrom(ctx).decodeCalendar(body)
	if err != nil {
		return nil, fmt.Errorf("dav/backend: decode ical: %w", err)
	}
	return &wcaldav.CalendarObject{
		Path:          collectionPath(CalendarPrefix, id, slug) + resource,
		ContentLength: int64(len(body)),
		ETag:          resourceETag(body),
		Data:          cal,
	}, nil
}

// PutCalendarObject writes/overwrites a .ics resource.
func (b *Backend) PutCalendarObject(ctx context.Context, urlPath string, cal *ical.Calendar, opts *wcaldav.PutCalendarObjectOptions) (*wcaldav.CalendarObject, error) {
	id, slug, resource, err := b.parseResourcePath(ctx, CalendarPrefix, urlPath)
	if err != nil {
		return nil, err
	}
	paths, err := store.EnsureDAVRoot(ctx, id)
	if err != nil {
		return nil, err
	}
	body, err := encodeResource(func(w io.Writer) error { return ical.NewEncoder(w).Encode(cal) })
	if err != nil {
		return nil, err
	}
	// Encoding can change parameter boundaries. Check the bytes that
	// clients will list before advancing the sequence or replacing a file.
	if _, err := checkICalendar(body); err != nil {
		return nil, webdav.NewHTTPError(http.StatusRequestEntityTooLarge, err)
	}
	var seq uint64
	if err := func() (err error) {
		mu := &b.tenant(id).mu
		if err := store.LockContext(ctx, mu); err != nil {
			return err
		}
		defer mu.Unlock()
		coll, err := openCollection(paths, store.CalendarsSubdir, slug, "calendar")
		if err != nil {
			return err
		}
		defer func() { err = withClose(err, coll.Close()) }()
		if err := checkResourcePreconditions(ctx, coll, resource, calendarIfMatch(opts), calendarIfNoneMatch(opts)); err != nil {
			return err
		}
		seq, err = nextSeq(ctx, paths, id.Username, store.SeqKindCalendar)
		if err != nil {
			return err
		}
		b.runBeforeUse()
		return writeResource(coll, resource, body, id)
	}(); err != nil {
		return nil, err
	}
	obj := &wcaldav.CalendarObject{
		Path:          collectionPath(CalendarPrefix, id, slug) + resource,
		ContentLength: int64(len(body)),
		ETag:          resourceETag(body),
	}
	b.emitEvent(ctx, id, "calendar.changed", slug, resource, obj.Path, seq, map[string]string{
		"calendar_slug": slug,
		"resource_name": resource,
		"etag":          obj.ETag,
	})
	return obj, nil
}

// DeleteCalendarObject removes a .ics resource.
func (b *Backend) DeleteCalendarObject(ctx context.Context, urlPath string) error {
	id, slug, resource, err := b.parseResourcePath(ctx, CalendarPrefix, urlPath)
	if err != nil {
		return err
	}
	paths, err := store.EnsureDAVRoot(ctx, id)
	if err != nil {
		return err
	}
	var seq uint64
	if err := func() (err error) {
		mu := &b.tenant(id).mu
		if err := store.LockContext(ctx, mu); err != nil {
			return err
		}
		defer mu.Unlock()
		coll, err := openCollection(paths, store.CalendarsSubdir, slug, "calendar")
		if err != nil {
			return err
		}
		defer func() { err = withClose(err, coll.Close()) }()
		if err := requireResource(coll, resource, "calendar object"); err != nil {
			return err
		}
		if err := checkDeletePrecondition(ctx, coll, resource); err != nil {
			return err
		}
		seq, err = nextSeq(ctx, paths, id.Username, store.SeqKindCalendar)
		if err != nil {
			return err
		}
		b.runBeforeUse()
		return removeResource(coll, resource, "calendar object")
	}(); err != nil {
		return err
	}
	b.emitEvent(ctx, id, "calendar.deleted", slug, resource, collectionPath(CalendarPrefix, id, slug)+resource, seq, map[string]string{
		"calendar_slug": slug,
		"resource_name": resource,
		"deleted":       "true",
	})
	return nil
}

// GetAddressObject loads a single .vcf resource.
func (b *Backend) GetAddressObject(ctx context.Context, urlPath string, req *wcarddav.AddressDataRequest) (*wcarddav.AddressObject, error) {
	id, slug, resource, err := b.parseResourcePath(ctx, AddressbookPrefix, urlPath)
	if err != nil {
		return nil, err
	}
	paths, err := store.EnsureDAVRoot(ctx, id)
	if err != nil {
		return nil, err
	}
	body, err := b.readObject(ctx, paths, store.AddressbooksSubdir, slug, "addressbook", resource)
	if err != nil {
		return nil, err
	}
	card, err := requestFrom(ctx).decodeCard(body)
	if err != nil {
		return nil, fmt.Errorf("dav/backend: decode vcard: %w", err)
	}
	return &wcarddav.AddressObject{
		Path:          collectionPath(AddressbookPrefix, id, slug) + resource,
		ContentLength: int64(len(body)),
		ETag:          resourceETag(body),
		Card:          card,
	}, nil
}

// PutAddressObject writes/overwrites a .vcf resource.
func (b *Backend) PutAddressObject(ctx context.Context, urlPath string, card vcard.Card, opts *wcarddav.PutAddressObjectOptions) (*wcarddav.AddressObject, error) {
	id, slug, resource, err := b.parseResourcePath(ctx, AddressbookPrefix, urlPath)
	if err != nil {
		return nil, err
	}
	paths, err := store.EnsureDAVRoot(ctx, id)
	if err != nil {
		return nil, err
	}
	body, err := encodeResource(func(w io.Writer) error { return vcard.NewEncoder(w).Encode(card) })
	if err != nil {
		return nil, err
	}
	// Encoding can change parameter boundaries. Check the bytes that
	// clients will list before advancing the sequence or replacing a file.
	if _, err := checkVCard(body); err != nil {
		return nil, webdav.NewHTTPError(http.StatusRequestEntityTooLarge, err)
	}
	var seq uint64
	if err := func() (err error) {
		mu := &b.tenant(id).mu
		if err := store.LockContext(ctx, mu); err != nil {
			return err
		}
		defer mu.Unlock()
		coll, err := openCollection(paths, store.AddressbooksSubdir, slug, "addressbook")
		if err != nil {
			return err
		}
		defer func() { err = withClose(err, coll.Close()) }()
		if err := checkResourcePreconditions(ctx, coll, resource, addressIfMatch(opts), addressIfNoneMatch(opts)); err != nil {
			return err
		}
		seq, err = nextSeq(ctx, paths, id.Username, store.SeqKindAddressbook)
		if err != nil {
			return err
		}
		b.runBeforeUse()
		return writeResource(coll, resource, body, id)
	}(); err != nil {
		return nil, err
	}
	obj := &wcarddav.AddressObject{
		Path:          collectionPath(AddressbookPrefix, id, slug) + resource,
		ContentLength: int64(len(body)),
		ETag:          resourceETag(body),
	}
	b.emitEvent(ctx, id, "contact.changed", slug, resource, obj.Path, seq, contactEventMetadata(slug, resource, obj.ETag, card))
	return obj, nil
}

// DeleteAddressObject removes a .vcf resource.
func (b *Backend) DeleteAddressObject(ctx context.Context, urlPath string) error {
	id, slug, resource, err := b.parseResourcePath(ctx, AddressbookPrefix, urlPath)
	if err != nil {
		return err
	}
	paths, err := store.EnsureDAVRoot(ctx, id)
	if err != nil {
		return err
	}
	var seq uint64
	if err := func() (err error) {
		mu := &b.tenant(id).mu
		if err := store.LockContext(ctx, mu); err != nil {
			return err
		}
		defer mu.Unlock()
		coll, err := openCollection(paths, store.AddressbooksSubdir, slug, "addressbook")
		if err != nil {
			return err
		}
		defer func() { err = withClose(err, coll.Close()) }()
		if err := requireResource(coll, resource, "address object"); err != nil {
			return err
		}
		if err := checkDeletePrecondition(ctx, coll, resource); err != nil {
			return err
		}
		seq, err = nextSeq(ctx, paths, id.Username, store.SeqKindAddressbook)
		if err != nil {
			return err
		}
		b.runBeforeUse()
		return removeResource(coll, resource, "address object")
	}(); err != nil {
		return err
	}
	b.emitEvent(ctx, id, "contact.deleted", slug, resource, collectionPath(AddressbookPrefix, id, slug)+resource, seq, map[string]string{
		"addressbook_slug": slug,
		"resource_name":    resource,
		"deleted":          "true",
	})
	return nil
}

// ListCalendarObjects + ListAddressObjects walk the collection dir.
func (b *Backend) ListCalendarObjects(ctx context.Context, urlPath string, req *wcaldav.CalendarCompRequest) ([]wcaldav.CalendarObject, error) {
	id, slug, err := b.parseCollectionPath(ctx, CalendarPrefix, urlPath)
	if err != nil {
		return nil, err
	}
	paths, err := store.EnsureDAVRoot(ctx, id)
	if err != nil {
		return nil, err
	}
	collectionURL := collectionPath(CalendarPrefix, id, slug)
	var out []wcaldav.CalendarObject
	err = b.eachObject(ctx, paths, store.CalendarsSubdir, slug, "calendar", ".ics", func(name string, body []byte) error {
		cal, err := requestFrom(ctx).decodeCalendar(body)
		if err != nil {
			return fmt.Errorf("dav/backend: decode calendar object %s: %w", name, err)
		}
		out = append(out, wcaldav.CalendarObject{
			Path:          collectionURL + name,
			ContentLength: int64(len(body)),
			ETag:          resourceETag(body),
			Data:          cal,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (b *Backend) ListAddressObjects(ctx context.Context, urlPath string, req *wcarddav.AddressDataRequest) ([]wcarddav.AddressObject, error) {
	id, slug, err := b.parseCollectionPath(ctx, AddressbookPrefix, urlPath)
	if err != nil {
		return nil, err
	}
	paths, err := store.EnsureDAVRoot(ctx, id)
	if err != nil {
		return nil, err
	}
	collectionURL := collectionPath(AddressbookPrefix, id, slug)
	var out []wcarddav.AddressObject
	err = b.eachObject(ctx, paths, store.AddressbooksSubdir, slug, "addressbook", ".vcf", func(name string, body []byte) error {
		card, err := requestFrom(ctx).decodeCard(body)
		if err != nil {
			return fmt.Errorf("dav/backend: decode address object %s: %w", name, err)
		}
		out = append(out, wcarddav.AddressObject{
			Path:          collectionURL + name,
			ContentLength: int64(len(body)),
			ETag:          resourceETag(body),
			Card:          card,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// QueryCalendarObjects honours the CalDAV calendar-query filter.
func (b *Backend) QueryCalendarObjects(ctx context.Context, urlPath string, q *wcaldav.CalendarQuery) ([]wcaldav.CalendarObject, error) {
	req := &wcaldav.CalendarCompRequest{}
	if q != nil {
		req = &q.CompRequest
	}
	objects, err := b.ListCalendarObjects(ctx, urlPath, req)
	if err != nil {
		return nil, err
	}
	if q == nil || q.CompFilter.Name == "" {
		return objects, nil
	}
	return filterCalendarObjects(ctx, q.CompFilter, objects)
}

// QueryAddressObjects honours CardDAV prop-filter text matches and limits.
func (b *Backend) QueryAddressObjects(ctx context.Context, urlPath string, q *wcarddav.AddressBookQuery) ([]wcarddav.AddressObject, error) {
	req := &wcarddav.AddressDataRequest{}
	if q != nil {
		req = &q.DataRequest
	}
	objects, err := b.ListAddressObjects(ctx, urlPath, req)
	if err != nil {
		return nil, err
	}
	return filterAddressObjects(q, objects)
}

// --- helpers ---

func (b *Backend) parseCollectionPath(ctx context.Context, prefix, urlPath string) (state.TenantIdentity, string, error) {
	id, err := AuthFromContext(ctx)
	if err != nil {
		return state.TenantIdentity{}, "", err
	}
	mailbox := strings.ToLower(id.Username)
	wantPrefix := prefix + "/" + url.PathEscape(mailbox) + "/"
	if !strings.HasPrefix(urlPath, wantPrefix) {
		return state.TenantIdentity{}, "", davNotFound("collection scope mismatch")
	}
	rest := strings.TrimPrefix(urlPath, wantPrefix)
	rest = strings.TrimSuffix(rest, "/")
	if rest == "" {
		return state.TenantIdentity{}, "", davNotFound("missing collection slug")
	}
	if strings.Contains(rest, "/") {
		return state.TenantIdentity{}, "", davNotFound("nested collection path")
	}
	if err := store.ValidateSlug(rest); err != nil {
		return state.TenantIdentity{}, "", davNotFound("invalid collection slug")
	}
	return id, rest, nil
}

func (b *Backend) parseResourcePath(ctx context.Context, prefix, urlPath string) (state.TenantIdentity, string, string, error) {
	id, err := AuthFromContext(ctx)
	if err != nil {
		return state.TenantIdentity{}, "", "", err
	}
	mailbox := strings.ToLower(id.Username)
	wantPrefix := prefix + "/" + url.PathEscape(mailbox) + "/"
	if !strings.HasPrefix(urlPath, wantPrefix) {
		return state.TenantIdentity{}, "", "", davNotFound("resource scope mismatch")
	}
	rest := strings.TrimPrefix(urlPath, wantPrefix)
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return state.TenantIdentity{}, "", "", davNotFound("malformed resource path")
	}
	if err := store.ValidateSlug(parts[0]); err != nil {
		return state.TenantIdentity{}, "", "", davNotFound("invalid collection slug")
	}
	resource := parts[1]
	if resource == "." || resource == "/" || resource == "" || strings.ContainsAny(resource, `/\`) {
		return state.TenantIdentity{}, "", "", davNotFound("invalid resource name")
	}
	if err := store.ValidateUID(resource); err != nil {
		return state.TenantIdentity{}, "", "", davNotFound("invalid resource name")
	}
	return id, parts[0], resource, nil
}

func collectionPath(prefix string, id state.TenantIdentity, slug string) string {
	return prefix + "/" + url.PathEscape(strings.ToLower(id.Username)) + "/" + slug + "/"
}

func isValidSlug(s string) bool { return store.ValidateSlug(s) == nil }

func (b *Backend) emitEvent(ctx context.Context, id state.TenantIdentity, eventType, collection, resource, path string, seq uint64, meta map[string]string) {
	if b.eventSink == nil {
		return
	}
	b.eventSink.EmitDAVEvent(ctx, Event{
		Type:       eventType,
		TenantID:   id.TenantID,
		Username:   id.Username,
		Collection: collection,
		Resource:   resource,
		Seq:        seq,
		Path:       path,
		Metadata:   meta,
	})
}

func nextSeq(ctx context.Context, paths store.Paths, mailboxAddress, kind string) (uint64, error) {
	seq, err := store.NewSeq(paths).Increment(ctx, mailboxAddress, kind)
	if err != nil {
		return 0, fmt.Errorf("dav/backend: increment %s seq: %w", kind, err)
	}
	return seq, nil
}

func contactEventMetadata(slug, resource, etag string, card vcard.Card) map[string]string {
	meta := map[string]string{
		"addressbook_slug": slug,
		"resource_name":    resource,
		"etag":             etag,
	}
	if uid := strings.TrimSpace(card.Value(vcard.FieldUID)); uid != "" && store.ValidateUID(uid) == nil {
		meta["uid"] = uid
	}
	if name, ok := safeContactEventValue(card.Value(vcard.FieldFormattedName), maxContactEventNameBytes); ok {
		meta["formatted_name"] = name
	}
	if email, ok := safeContactEventEmail(card.Value(vcard.FieldEmail)); ok {
		meta["primary_email"] = email
	}
	return meta
}

func safeContactEventValue(value string, maxBytes int) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > maxBytes {
		return "", false
	}
	upper := strings.ToUpper(value)
	for _, token := range []string{"BEGIN:VCARD", "END:VCARD", "PHOTO;", "PHOTO:"} {
		if strings.Contains(upper, token) {
			return "", false
		}
	}
	for _, r := range value {
		if r == '\uFFFD' || unicode.IsControl(r) {
			return "", false
		}
	}
	return value, true
}

func safeContactEventEmail(value string) (string, bool) {
	value, ok := safeContactEventValue(value, maxContactEventEmailBytes)
	if !ok {
		return "", false
	}
	value = strings.ToLower(value)
	if strings.Count(value, "@") != 1 {
		return "", false
	}
	local, domain, ok := strings.Cut(value, "@")
	if !ok || local == "" || domain == "" {
		return "", false
	}
	if strings.ContainsAny(value, "\x00\r\n\t /\\:") {
		return "", false
	}
	return value, true
}

func resourceETag(body []byte) string {
	return strings.Trim(store.ETag(body), `"`)
}

func calendarIfMatch(opts *wcaldav.PutCalendarObjectOptions) webdav.ConditionalMatch {
	if opts == nil {
		return ""
	}
	return opts.IfMatch
}

func calendarIfNoneMatch(opts *wcaldav.PutCalendarObjectOptions) webdav.ConditionalMatch {
	if opts == nil {
		return ""
	}
	return opts.IfNoneMatch
}

func addressIfMatch(opts *wcarddav.PutAddressObjectOptions) webdav.ConditionalMatch {
	if opts == nil {
		return ""
	}
	return opts.IfMatch
}

func addressIfNoneMatch(opts *wcarddav.PutAddressObjectOptions) webdav.ConditionalMatch {
	if opts == nil {
		return ""
	}
	return opts.IfNoneMatch
}

// A wildcard only tests existence, already checked by requireResource.
// Keep even an oversized resource deletable without reading it.
func checkDeletePrecondition(ctx context.Context, coll *tenantfs.Dir, resource string) error {
	r := requestFrom(ctx)
	if r == nil {
		return nil
	}
	if (!r.ifMatch.IsSet() || r.ifMatch.IsWildcard()) && (!r.ifNoneMatch.IsSet() || r.ifNoneMatch.IsWildcard()) {
		return checkConditions(r.ifMatch, r.ifNoneMatch, "", true)
	}
	return checkResourcePreconditions(ctx, coll, resource, r.ifMatch, r.ifNoneMatch)
}

// A comma inside an opaque tag belongs to the tag. If-Match requires
// strong comparison, while If-None-Match also matches weak validators.
func matchesETag(condition webdav.ConditionalMatch, etag string, exists, strong bool) (bool, error) {
	if condition.IsWildcard() {
		return exists, nil
	}
	invalid := errors.New("invalid entity tag list")
	matched := false
	for rest := string(condition); ; {
		tag, weak := strings.CutPrefix(strings.TrimLeft(rest, " \t"), "W/")
		tag, ok := strings.CutPrefix(tag, `"`)
		if !ok {
			return false, invalid
		}
		value, tail, ok := strings.Cut(tag, `"`)
		if !ok || strings.IndexFunc(value, func(r rune) bool { return r < 0x21 || r == 0x7f }) >= 0 {
			return false, invalid
		}
		if (!strong || !weak) && etag != "" && value == etag {
			matched = true
		}
		tail = strings.TrimLeft(tail, " \t")
		if tail == "" {
			return matched, nil
		}
		if rest, ok = strings.CutPrefix(tail, ","); !ok {
			return false, invalid
		}
	}
}

// checkResourcePreconditions evaluates If-Match and If-None-Match against the
// resource as it is in coll, the directory the write then goes to.
func checkResourcePreconditions(ctx context.Context, coll *tenantfs.Dir, resource string, ifMatch, ifNoneMatch webdav.ConditionalMatch) error {
	if err := requestFrom(ctx).reserveRead(); err != nil {
		return err
	}
	etag := ""
	body, err := readCollectionResource(coll, resource)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("dav/backend: read resource for precondition: %w", err)
		}
	} else {
		etag = resourceETag(body)
	}

	return checkConditions(ifMatch, ifNoneMatch, etag, err == nil)
}

func checkConditions(ifMatch, ifNoneMatch webdav.ConditionalMatch, etag string, exists bool) error {
	if ifMatch.IsSet() {
		ok, err := matchesETag(ifMatch, etag, exists, true)
		if err != nil {
			return webdav.NewHTTPError(http.StatusBadRequest, err)
		}
		if !ok {
			return webdav.NewHTTPError(http.StatusPreconditionFailed, errors.New("If-Match condition failed"))
		}
	}
	if ifNoneMatch.IsSet() {
		ok, err := matchesETag(ifNoneMatch, etag, exists, false)
		if err != nil {
			return webdav.NewHTTPError(http.StatusBadRequest, err)
		}
		if ok {
			return webdav.NewHTTPError(http.StatusPreconditionFailed, errors.New("If-None-Match condition failed"))
		}
	}
	return nil
}

func filterAddressObjects(q *wcarddav.AddressBookQuery, objects []wcarddav.AddressObject) ([]wcarddav.AddressObject, error) {
	if q == nil {
		return objects, nil
	}
	limit := q.Limit
	if limit <= 0 || limit > len(objects) {
		limit = len(objects)
	}
	out := make([]wcarddav.AddressObject, 0, limit)
	for _, obj := range objects {
		ok, err := matchAddressBookQuery(q, obj)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		out = append(out, filterAddressObjectProperties(q.DataRequest, obj))
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func matchAddressBookQuery(q *wcarddav.AddressBookQuery, obj wcarddav.AddressObject) (bool, error) {
	if len(q.PropFilters) == 0 {
		return true, nil
	}
	switch q.FilterTest {
	case "", wcarddav.FilterAnyOf:
		for _, prop := range q.PropFilters {
			ok, err := matchAddressPropFilter(prop, obj.Card)
			if err != nil {
				return false, err
			}
			if ok {
				return true, nil
			}
		}
		return false, nil
	case wcarddav.FilterAllOf:
		for _, prop := range q.PropFilters {
			ok, err := matchAddressPropFilter(prop, obj.Card)
			if err != nil {
				return false, err
			}
			if !ok {
				return false, nil
			}
		}
		return true, nil
	default:
		return false, fmt.Errorf("dav/backend: unknown addressbook filter test %q", q.FilterTest)
	}
}

func matchAddressPropFilter(filter wcarddav.PropFilter, card vcard.Card) (bool, error) {
	fields := card[strings.ToUpper(filter.Name)]
	if len(fields) == 0 {
		return filter.IsNotDefined, nil
	}
	if filter.IsNotDefined {
		return false, nil
	}
	for _, field := range fields {
		if field == nil {
			continue
		}
		ok, err := matchAddressFieldFilter(filter, field)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

func matchAddressFieldFilter(filter wcarddav.PropFilter, field *vcard.Field) (bool, error) {
	for _, param := range filter.Params {
		ok, err := matchAddressParamFilter(param, field)
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
	}
	if len(filter.TextMatches) == 0 {
		return true, nil
	}
	switch filter.Test {
	case "", wcarddav.FilterAnyOf:
		for _, txt := range filter.TextMatches {
			ok, err := matchAddressTextMatch(txt, field.Value)
			if err != nil {
				return false, err
			}
			if ok {
				return true, nil
			}
		}
		return false, nil
	case wcarddav.FilterAllOf:
		for _, txt := range filter.TextMatches {
			ok, err := matchAddressTextMatch(txt, field.Value)
			if err != nil {
				return false, err
			}
			if !ok {
				return false, nil
			}
		}
		return true, nil
	default:
		return false, fmt.Errorf("dav/backend: unknown addressbook prop filter test %q", filter.Test)
	}
}

func matchAddressParamFilter(filter wcarddav.ParamFilter, field *vcard.Field) (bool, error) {
	values := field.Params[strings.ToUpper(filter.Name)]
	if len(values) == 0 {
		return filter.IsNotDefined, nil
	}
	if filter.IsNotDefined {
		return false, nil
	}
	if filter.TextMatch == nil {
		return true, nil
	}
	for _, value := range values {
		ok, err := matchAddressTextMatch(*filter.TextMatch, value)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

func matchAddressTextMatch(txt wcarddav.TextMatch, value string) (bool, error) {
	needle := strings.ToLower(txt.Text)
	haystack := strings.ToLower(value)
	var ok bool
	switch txt.MatchType {
	case "", wcarddav.MatchContains:
		ok = strings.Contains(haystack, needle)
	case wcarddav.MatchEquals:
		ok = strings.EqualFold(value, txt.Text)
	case wcarddav.MatchStartsWith:
		ok = strings.HasPrefix(haystack, needle)
	case wcarddav.MatchEndsWith:
		ok = strings.HasSuffix(haystack, needle)
	default:
		return false, fmt.Errorf("dav/backend: unknown addressbook text match type %q", txt.MatchType)
	}
	if txt.NegateCondition {
		ok = !ok
	}
	return ok, nil
}

func filterAddressObjectProperties(req wcarddav.AddressDataRequest, obj wcarddav.AddressObject) wcarddav.AddressObject {
	if req.AllProp || len(req.Props) == 0 {
		return obj
	}
	filtered := obj
	filtered.Card = make(vcard.Card)
	if fields := obj.Card[vcard.FieldVersion]; len(fields) > 0 {
		filtered.Card[vcard.FieldVersion] = fields
	}
	for _, prop := range req.Props {
		name := strings.ToUpper(prop)
		if fields := obj.Card[name]; len(fields) > 0 {
			filtered.Card[name] = fields
		}
	}
	return filtered
}

func davNotFound(reason string) error {
	return webdav.NewHTTPError(http.StatusNotFound, errors.New("dav/backend: "+reason))
}
