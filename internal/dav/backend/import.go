package backend

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"

	"github.com/emersion/go-ical"
	"github.com/emersion/go-vcard"

	"github.com/pidginhost/ph-panel-agent/internal/dav/store"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// maxImportContactBytes caps a single imported vCard body. Mirrors the
// snapshot path's contact cap (4 MiB) so the panel and agent agree on
// the maximum body the system will ever round-trip.
const maxImportContactBytes = int64(maxResourceBytes)

// maxImportEventBytes caps a single imported iCalendar body. Matches
// the legacy panel `webmail_event.raw_ical` CHECK constraint
// (octet_length(raw_ical) <= 1 MiB) so the migrator and agent agree
// on the maximum body they will ever round-trip.
const maxImportEventBytes = int64(1 * 1024 * 1024)

// ErrContactBodyMismatch is returned by ImportContact when a resource
// already exists at the deterministic path but its body differs from
// the incoming body. The migrator translates this into a FailedPrecondition
// at the RPC boundary and stamps the ledger row failed.
var ErrContactBodyMismatch = errors.New("dav/backend: contact body mismatch")

// ErrAddressBookMissing is returned by ImportContact when the requested
// collection does not exist. The RPC layer maps it to FailedPrecondition
// so migrator ledgers do not classify an operator-ordering mistake as
// an agent-side internal failure.
var ErrAddressBookMissing = errors.New("dav/backend: addressbook collection missing")

// ErrEventBodyMismatch is returned by ImportEvent when a resource
// already exists at the deterministic path but its body differs from
// the incoming body. Mirrors ErrContactBodyMismatch for the CalDAV
// import path.
var ErrEventBodyMismatch = errors.New("dav/backend: event body mismatch")

// ErrCalendarMissing is returned by ImportEvent when the requested
// calendar collection does not exist. The RPC layer maps it to
// FailedPrecondition so the migrator's ledger does not classify an
// operator-ordering mistake as an agent-side internal failure.
var ErrCalendarMissing = errors.New("dav/backend: calendar collection missing")

// ImportAddressBook is the dedicated migration-only entrypoint used by
// AgentWebmailImportService.CreateAddressBook. It applies the same
// slug validation and tenant-ownership shape MKCOL uses, but is
// idempotent (a pre-existing collection at the same slug returns
// created=false with nil error) and does not emit a runtime
// `addressbook.changed` event. Fresh imports still advance the
// addressbook sequence so AgentDAVService.Snapshot(since_seq) can
// detect the change and converge the panel index.
//
// The caller is responsible for resolving id from the request's
// tenant_id + mailbox_address through the same MailboxOwner +
// IdentityResolver chain the snapshot server uses. id.Username must
// be the canonical mailbox address, matching the runtime DAV
// listener's auth-stamped identity, because it keys the DAV sequence.
func (b *Backend) ImportAddressBook(ctx context.Context, id state.TenantIdentity, slug string) (created bool, err error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if id.TenantID == "" || id.Username == "" {
		return false, errors.New("dav/backend: tenant identity required")
	}
	if err := store.ValidateSlug(slug); err != nil {
		return false, fmt.Errorf("dav/backend: invalid addressbook slug %q: %w", slug, err)
	}
	return b.importCollection(ctx, id, store.AddressbooksSubdir, "addressbook", store.SeqKindAddressbook, slug)
}

// importCollection creates or reconciles the collection slug in
// .dav/<subdir> for the migration imports. A new collection advances the
// kind's sequence; an existing one is only reconciled to the private mode
// and tenant ownership.
func (b *Backend) importCollection(ctx context.Context, id state.TenantIdentity, subdir, kind, seqKind, slug string) (created bool, err error) {
	paths, err := store.EnsureDAVRoot(ctx, id)
	if err != nil {
		return false, err
	}
	mu := &b.tenant(id).mu
	if err := store.LockContext(ctx, mu); err != nil {
		return false, err
	}
	defer mu.Unlock()
	parent, err := store.OpenCollections(paths, subdir)
	if err != nil {
		return false, err
	}
	defer func() { err = withClose(err, parent.Close()) }()
	info, err := parent.Lstat(slug)
	switch {
	case err == nil:
		if info.IsSymlink() {
			return false, fmt.Errorf("dav/backend: %s %s must not be a symlink", kind, slug)
		}
		if !info.IsDir() {
			return false, fmt.Errorf("dav/backend: %s %s exists but is not a directory", kind, slug)
		}
		b.runBeforeUse()
		if err := store.SeedCollection(parent, slug, id); err != nil {
			return false, err
		}
		return false, nil
	case errors.Is(err, fs.ErrNotExist):
		// fall through to create
	default:
		return false, fmt.Errorf("dav/backend: inspect %s %s: %w", kind, slug, err)
	}
	if _, err := nextSeq(ctx, paths, id.Username, seqKind); err != nil {
		return false, err
	}
	b.runBeforeUse()
	if err := store.SeedCollection(parent, slug, id); err != nil {
		return false, err
	}
	return true, nil
}

// ImportContact is the dedicated migration-only entrypoint used by
// AgentWebmailImportService.PutContact. It writes the supplied vCard
// bytes verbatim (no re-encoding) under the named addressbook
// collection. Idempotency:
//
//   - If no resource exists at the path, the body is written, the
//     addressbook sequence is advanced, and the freshly-computed
//     SHA-256 ETag is returned with created=true.
//   - If a resource exists with the same body (matching ETag), the
//     existing ETag is returned with created=false and no on-disk
//     write occurs.
//   - If a resource exists with a different body, the call returns
//     ErrContactBodyMismatch wrapped with the existing and incoming
//     ETag values for the operator's audit trail.
//
// The caller must validate the body parses as a vCard (the handler
// does this before calling Import) so the agent does not persist
// blobs that snapshot or runtime PUT would later reject.
func (b *Backend) ImportContact(ctx context.Context, id state.TenantIdentity, slug, resource string, body []byte) (etag string, created bool, err error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	if id.TenantID == "" || id.Username == "" {
		return "", false, errors.New("dav/backend: tenant identity required")
	}
	if err := store.ValidateSlug(slug); err != nil {
		return "", false, fmt.Errorf("dav/backend: invalid addressbook slug %q: %w", slug, err)
	}
	if err := store.ValidateUID(resource); err != nil {
		return "", false, fmt.Errorf("dav/backend: invalid resource name %q: %w", resource, err)
	}
	if !strings.HasSuffix(resource, ".vcf") {
		return "", false, fmt.Errorf("dav/backend: invalid resource name %q: contact resources must end with .vcf", resource)
	}
	if len(body) == 0 {
		return "", false, errors.New("dav/backend: empty vcard body")
	}
	if int64(len(body)) > maxImportContactBytes {
		return "", false, fmt.Errorf("dav/backend: vcard body exceeds %d bytes", maxImportContactBytes)
	}
	if _, err := ValidateContactBody(body); err != nil {
		return "", false, err
	}
	paths, err := store.EnsureDAVRoot(ctx, id)
	if err != nil {
		return "", false, err
	}
	incoming := resourceETag(body)

	mu := &b.tenant(id).mu
	if err := store.LockContext(ctx, mu); err != nil {
		return "", false, err
	}
	defer mu.Unlock()
	coll, err := openCollection(paths, store.AddressbooksSubdir, slug, "addressbook")
	if errors.Is(err, errCollectionMissing) {
		return "", false, fmt.Errorf("%w: %v", ErrAddressBookMissing, err)
	}
	if err != nil {
		return "", false, err
	}
	defer func() { err = withClose(err, coll.Close()) }()
	existingBody, err := readCollectionResource(coll, resource)
	switch {
	case err == nil:
		existing := resourceETag(existingBody)
		if existing == incoming {
			return existing, false, nil
		}
		return existing, false, fmt.Errorf("%w: existing etag=%s import etag=%s", ErrContactBodyMismatch, existing, incoming)
	case errors.Is(err, fs.ErrNotExist):
		// fall through to write
	default:
		return "", false, fmt.Errorf("dav/backend: inspect contact %s/%s: %w", slug, resource, err)
	}
	if _, err := nextSeq(ctx, paths, id.Username, store.SeqKindAddressbook); err != nil {
		return "", false, err
	}
	b.runBeforeUse()
	if err := writeResource(coll, resource, body, id); err != nil {
		return "", false, err
	}
	return incoming, true, nil
}

// ValidateContactBody parses the supplied bytes as a vCard so the
// handler can reject malformed payloads at the RPC boundary before
// the import path writes them. The parsed Card is returned so the
// caller can derive the UID for resource_name validation when the
// migrator did not pre-compute it.
func ValidateContactBody(body []byte) (vcard.Card, error) {
	if len(body) == 0 {
		return nil, errors.New("dav/backend: empty vcard body")
	}
	if int64(len(body)) > maxImportContactBytes {
		return nil, fmt.Errorf("dav/backend: vcard body exceeds %d bytes", maxImportContactBytes)
	}
	card, err := (*request)(nil).decodeCard(body)
	if err != nil {
		return nil, fmt.Errorf("dav/backend: parse vcard: %w", err)
	}
	return card, nil
}

// ImportCalendar is the dedicated migration-only entrypoint used by
// AgentWebmailImportService.CreateCalendar. It applies the same slug
// validation and tenant-ownership shape MKCALENDAR uses, but is
// idempotent (a pre-existing collection at the same slug returns
// created=false with nil error) and does not emit a runtime
// `calendar.changed` event. Fresh imports still advance the calendar
// sequence so AgentDAVService.Snapshot(since_seq) can detect the
// change and converge the panel index.
//
// The caller is responsible for resolving id from the request's
// tenant_id + mailbox_address through the same MailboxOwner +
// IdentityResolver chain the snapshot server uses. id.Username must
// be the canonical mailbox address, matching the runtime DAV
// listener's auth-stamped identity, because it keys the DAV sequence.
func (b *Backend) ImportCalendar(ctx context.Context, id state.TenantIdentity, slug string) (created bool, err error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if id.TenantID == "" || id.Username == "" {
		return false, errors.New("dav/backend: tenant identity required")
	}
	if err := store.ValidateSlug(slug); err != nil {
		return false, fmt.Errorf("dav/backend: invalid calendar slug %q: %w", slug, err)
	}
	return b.importCollection(ctx, id, store.CalendarsSubdir, "calendar", store.SeqKindCalendar, slug)
}

// ImportEvent is the dedicated migration-only entrypoint used by
// AgentWebmailImportService.PutEvent. It writes the supplied
// iCalendar bytes verbatim (no re-encoding) under the named calendar
// collection. Idempotency:
//
//   - If no resource exists at the path, the body is written, the
//     calendar sequence is advanced, and the freshly-computed
//     SHA-256 ETag is returned with created=true.
//   - If a resource exists with the same body (matching ETag), the
//     existing ETag is returned with created=false and no on-disk
//     write occurs.
//   - If a resource exists with a different body, the call returns
//     ErrEventBodyMismatch wrapped with the existing and incoming
//     ETag values for the operator's audit trail.
//
// The caller must validate the body parses as iCalendar (the handler
// does this before calling Import) so the agent does not persist
// blobs that snapshot or runtime PUT would later reject.
func (b *Backend) ImportEvent(ctx context.Context, id state.TenantIdentity, slug, resource string, body []byte) (etag string, created bool, err error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	if id.TenantID == "" || id.Username == "" {
		return "", false, errors.New("dav/backend: tenant identity required")
	}
	if err := store.ValidateSlug(slug); err != nil {
		return "", false, fmt.Errorf("dav/backend: invalid calendar slug %q: %w", slug, err)
	}
	if err := store.ValidateUID(resource); err != nil {
		return "", false, fmt.Errorf("dav/backend: invalid resource name %q: %w", resource, err)
	}
	if !strings.HasSuffix(resource, ".ics") {
		return "", false, fmt.Errorf("dav/backend: invalid resource name %q: event resources must end with .ics", resource)
	}
	if len(body) == 0 {
		return "", false, errors.New("dav/backend: empty ical body")
	}
	if int64(len(body)) > maxImportEventBytes {
		return "", false, fmt.Errorf("dav/backend: ical body exceeds %d bytes", maxImportEventBytes)
	}
	if _, err := ValidateEventBody(body); err != nil {
		return "", false, err
	}
	paths, err := store.EnsureDAVRoot(ctx, id)
	if err != nil {
		return "", false, err
	}
	incoming := resourceETag(body)

	mu := &b.tenant(id).mu
	if err := store.LockContext(ctx, mu); err != nil {
		return "", false, err
	}
	defer mu.Unlock()
	coll, err := openCollection(paths, store.CalendarsSubdir, slug, "calendar")
	if errors.Is(err, errCollectionMissing) {
		return "", false, fmt.Errorf("%w: %v", ErrCalendarMissing, err)
	}
	if err != nil {
		return "", false, err
	}
	defer func() { err = withClose(err, coll.Close()) }()
	existingBody, err := readCollectionResource(coll, resource)
	switch {
	case err == nil:
		existing := resourceETag(existingBody)
		if existing == incoming {
			return existing, false, nil
		}
		return existing, false, fmt.Errorf("%w: existing etag=%s import etag=%s", ErrEventBodyMismatch, existing, incoming)
	case errors.Is(err, fs.ErrNotExist):
		// fall through to write
	default:
		return "", false, fmt.Errorf("dav/backend: inspect event %s/%s: %w", slug, resource, err)
	}
	if _, err := nextSeq(ctx, paths, id.Username, store.SeqKindCalendar); err != nil {
		return "", false, err
	}
	b.runBeforeUse()
	if err := writeResource(coll, resource, body, id); err != nil {
		return "", false, err
	}
	return incoming, true, nil
}

// ValidateEventBody parses the supplied bytes as iCalendar so the
// handler can reject malformed payloads at the RPC boundary before
// the import path writes them. The parsed Calendar is returned so the
// caller can derive the UID for resource_name validation when the
// migrator did not pre-compute it.
func ValidateEventBody(body []byte) (*ical.Calendar, error) {
	if len(body) == 0 {
		return nil, errors.New("dav/backend: empty ical body")
	}
	if int64(len(body)) > maxImportEventBytes {
		return nil, fmt.Errorf("dav/backend: ical body exceeds %d bytes", maxImportEventBytes)
	}
	cal, err := (*request)(nil).decodeCalendar(body)
	if err != nil {
		return nil, fmt.Errorf("dav/backend: parse ical: %w", err)
	}
	if err := validateEventCalendar(cal); err != nil {
		return nil, err
	}
	if err := ical.NewEncoder(io.Discard).Encode(cal); err != nil {
		return nil, fmt.Errorf("dav/backend: invalid ical event: %w", err)
	}
	return cal, nil
}

func validateEventCalendar(cal *ical.Calendar) error {
	if cal == nil {
		return errors.New("dav/backend: invalid ical event: calendar is nil")
	}
	var (
		master *ical.Component
		uid    string
	)
	for _, comp := range cal.Children {
		if comp == nil {
			return errors.New("dav/backend: invalid ical event: component is nil")
		}
		switch comp.Name {
		case ical.CompEvent:
			// Validate below.
		case ical.CompTimezone:
			continue
		default:
			return fmt.Errorf("dav/backend: invalid ical event: unsupported component %q", comp.Name)
		}

		uidProp := comp.Props.Get(ical.PropUID)
		if uidProp == nil || strings.TrimSpace(uidProp.Value) == "" {
			return errors.New("dav/backend: invalid ical event: VEVENT missing UID")
		}
		compUID := strings.TrimSpace(uidProp.Value)
		if uid != "" && uid != compUID {
			return errors.New("dav/backend: invalid ical event: VCALENDAR contains multiple UIDs")
		}
		uid = compUID

		if comp.Props.Get(ical.PropRecurrenceID) != nil {
			continue
		}
		if master != nil {
			return errors.New("dav/backend: invalid ical event: VCALENDAR contains multiple master VEVENTs")
		}
		master = comp
	}
	if master == nil {
		return errors.New("dav/backend: invalid ical event: no master VEVENT")
	}

	startProp := master.Props.Get(ical.PropDateTimeStart)
	if startProp == nil {
		return errors.New("dav/backend: invalid ical event: VEVENT missing DTSTART")
	}
	start, err := importEventDateTime(startProp)
	if err != nil {
		return fmt.Errorf("dav/backend: invalid ical event: DTSTART: %w", err)
	}
	if endProp := master.Props.Get(ical.PropDateTimeEnd); endProp != nil {
		end, err := importEventDateTime(endProp)
		if err != nil {
			return fmt.Errorf("dav/backend: invalid ical event: DTEND: %w", err)
		}
		if !end.After(start) {
			return errors.New("dav/backend: invalid ical event: VEVENT DTEND <= DTSTART")
		}
	} else if durationProp := master.Props.Get(ical.PropDuration); durationProp != nil {
		duration, err := durationProp.Duration()
		if err != nil {
			return fmt.Errorf("dav/backend: invalid ical event: DURATION: %w", err)
		}
		if duration <= 0 {
			return errors.New("dav/backend: invalid ical event: VEVENT duration must be positive")
		}
	}
	return nil
}

func importEventDateTime(prop *ical.Prop) (time.Time, error) {
	if prop == nil {
		return time.Time{}, errors.New("missing date-time property")
	}
	if strings.EqualFold(prop.Params.Get("VALUE"), "DATE") {
		return time.Parse("20060102", strings.TrimSpace(prop.Value))
	}
	return prop.DateTime(time.UTC)
}
