// Package migration: apply.go turns a staged cPanel backup into live data on
// this node. Extraction is the security-sensitive half of that: a cPanel
// archive is attacker-controlled input (it crossed from another node, or was
// uploaded by a reseller) and its paths, link targets and permission bits
// cannot be trusted.
package migration

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/cpanelarchive"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/mail"
)

// DocrootExtractor writes one document root out of a staged cPanel backup
// into a tenant's home, and reports how many files it wrote. The
// implementation runs the extraction as the tenant rather than as the agent:
// a document root extracted as root serves fine but leaves the tenant's
// php-fpm unable to write it, so WordPress cannot update core or plugins,
// cannot upload media, and the tenant cannot delete anything the migration
// created.
//
// The archive arrives as a stream rather than a path because the staging slot
// is root-owned 0700 and sits outside every tenant home, so the
// privilege-dropped side cannot open it itself. A zero count is not an error:
// it means nothing in the archive matched the prefix, which the caller reads
// as a plan that does not describe this archive.
type DocrootExtractor interface {
	ExtractDocroot(ctx context.Context, tenant Tenant, archive io.Reader, prefix, destRel string) (int, error)
}

// progressFunc delivers one finished resource to the caller. ApplyData binds
// it to the RPC stream so an operator watching a multi-hour migration sees
// each document root, database and mailbox land as it lands, rather than a
// burst of results when a whole phase ends.
type progressFunc func(*agentv1.ApplyProgress) error

// Tenant is the destination account as this node knows it: where its home
// lives and which uid/gid owns it.
type Tenant struct {
	Username string
	ID       string
	Home     string
	UID      int
	GID      int
	// DiskQuotaBytes and InodesHard bound what one mailbox may expand to.
	DiskQuotaBytes uint64
	InodesHard     uint64
}

// TenantLookup resolves a panel tenant id to this node's local account.
type TenantLookup interface {
	Lookup(ctx context.Context, tenantID string) (Tenant, error)
}

// applyDocroots extracts each requested document root, emitting one result
// per docroot as it finishes. The worker is bound to ctx; cancellation during
// extraction stops the run even when this was its last resource.
func applyDocroots(ctx context.Context, logger *slog.Logger, archivePath string, tenant Tenant, ext DocrootExtractor, docroots []*agentv1.Docroot, emit progressFunc) error {
	for _, d := range docroots {
		if err := ctx.Err(); err != nil {
			return err
		}
		result := applyDocroot(ctx, logger, archivePath, tenant, ext, d)
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := emit(result); err != nil {
			return err
		}
	}
	return nil
}

func applyDocroot(ctx context.Context, logger *slog.Logger, archivePath string, tenant Tenant, ext DocrootExtractor, d *agentv1.Docroot) *agentv1.ApplyProgress {
	name := d.GetDestRel()

	// Refused here rather than left to fall back on an in-process extraction:
	// a node built without the file worker must report the document root as
	// one it could not take, not quietly write the account's files as root.
	if ext == nil {
		return &agentv1.ApplyProgress{
			Kind:   "docroot",
			Name:   name,
			Status: "error",
			Detail: "document root extraction is not configured on this agent",
		}
	}

	dest, err := tenantDest(name)
	if err != nil {
		return resourceFailure(ctx, logger, "docroot", name, "the destination escapes the tenant home", err)
	}

	// Opened here, in the agent process, because the staging slot is
	// root-owned 0700 and outside every tenant home: the extractor runs as
	// the tenant and could not open this file itself.
	f, err := os.Open(archivePath) // #nosec G304 -- archivePath is the agent-owned staging archive path, not taken directly from request input
	if err != nil {
		return resourceFailure(ctx, logger, "docroot", name, "the staged archive could not be opened", err)
	}
	defer f.Close() //nolint:errcheck

	written, err := ext.ExtractDocroot(ctx, tenant, f, d.GetArchivePrefix(), dest)
	if err != nil {
		return resourceFailure(ctx, logger, "docroot", name, "the archive could not be extracted into this document root", err)
	}
	if written == 0 {
		// Never "ok": an extraction that matched nothing means the plan and
		// the archive disagree about where the account's files live, and
		// reporting that as success delivers an empty document root while
		// telling the panel the migration worked.
		return &agentv1.ApplyProgress{
			Kind:   "docroot",
			Name:   name,
			Status: "skip",
			Detail: "the archive holds no files under this document root's prefix",
		}
	}
	return &agentv1.ApplyProgress{
		Kind:   "docroot",
		Name:   name,
		Status: "ok",
		Detail: fmt.Sprintf("extracted %d files", written),
	}
}

// resourceFailure reports a failed resource without putting the underlying
// error on the wire. Every extraction error embeds the archive entry's own
// name, and a PAX long-name header makes that arbitrary bytes of an attacker's
// choosing; the progress detail is shown to an operator in the panel. What an
// operator needs to act is which resource failed and at which step, which the
// progress message already carries in Kind and Name. The verbose text goes to
// this node's log, where the archive it came from already sits.
func resourceFailure(ctx context.Context, logger *slog.Logger, kind, name, reason string, err error) *agentv1.ApplyProgress {
	logger.DebugContext(ctx, "cpanel migration resource failed",
		"kind", kind,
		"name", name,
		"reason", reason,
		"error", err,
	)
	return &agentv1.ApplyProgress{Kind: kind, Name: name, Status: "error", Detail: reason}
}

// tenantDest turns a request-supplied dest_rel into a path relative to the
// tenant home and refuses one that climbs out of it. dest_rel arrives in the
// ApplyData request, so it is caller-controlled: without this the panel (or
// anything that reached its API) could name "../../etc/nginx". The *os.Root
// would refuse that too; this rejects it earlier and with an error naming
// what the caller actually asked for.
func tenantDest(rel string) (string, error) {
	clean := path.Clean(rel)
	if clean == ".." || strings.HasPrefix(clean, "../") || path.IsAbs(clean) {
		return "", fmt.Errorf("destination %q escapes tenant home", rel)
	}
	// path.Clean("") is ".", which names the home itself: a whole-homedir
	// document root is a legitimate request.
	return clean, nil
}

// DatabaseImporter imports one dump into a tenant's database using the
// node's own client, so a large dump never crosses an RPC boundary.
//
// It takes the whole Tenant rather than its id because the dump is authored
// end to end by whoever owned the source cPanel account, and both `psql` and
// the mariadb client act on meta-commands read from stdin -- `\copy`, `\i`
// and `\!` for psql, `system` and `source` for mariadb. The client therefore
// runs as the destination tenant, which needs the uid and gid the id alone
// does not carry.
type DatabaseImporter interface {
	ImportDump(ctx context.Context, tenant Tenant, engine, database, username, password string, dump io.Reader) error
}

// archiveEntry streams one tar entry's body while keeping the gzip reader
// and the underlying file open for as long as the caller reads from it.
// Close releases both, in the order they were acquired.
type archiveEntry struct {
	tr  contextReader
	gzr *gzip.Reader
	f   *os.File
}

func (e *archiveEntry) Read(p []byte) (int, error) {
	return e.tr.Read(p)
}

func (e *archiveEntry) Close() error {
	gzErr := e.gzr.Close()
	fErr := e.f.Close()
	if gzErr != nil {
		return fmt.Errorf("close archive gzip: %w", gzErr)
	}
	if fErr != nil {
		return fmt.Errorf("close staged archive: %w", fErr)
	}
	return nil
}

// contextReader stops reading a staged archive once the call is over. Check both
// compressed reads and buffered output, including sparse tar entries.
type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (c contextReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// openArchiveEntry returns a ReadCloser positioned at entryName inside the
// staged archive, matched through the same cpanelarchive.RelPath the extraction and
// repack paths use so all three agree on where the archive's root is. A
// database dump is read straight from this node-local file into the node's own
// client, which is the entire reason import moved off the panel, so there is
// no size limit here.
func openArchiveEntry(ctx context.Context, archivePath, entryName string) (io.ReadCloser, error) {
	if entryName == "" {
		return nil, errors.New("database import needs an archive path")
	}

	f, err := os.Open(archivePath) // #nosec G304 -- archivePath is the agent-owned staging archive path, not taken directly from request input
	if err != nil {
		return nil, fmt.Errorf("open staged archive: %w", err)
	}
	// Ownership of f transfers to the returned archiveEntry on the one path
	// that finds the entry; every other return keeps it and closes it here.
	closeFile := true
	defer func() {
		if closeFile {
			f.Close() //nolint:errcheck
		}
	}()

	gzr, err := gzip.NewReader(contextReader{ctx, f})
	if err != nil {
		return nil, fmt.Errorf("open archive gzip: %w", err)
	}
	closeGzip := true
	defer func() {
		if closeGzip {
			gzr.Close() //nolint:errcheck
		}
	}()

	tr := tar.NewReader(contextReader{ctx, gzr})
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read archive entry: %w", err)
		}
		// rest == "" is the entry itself rather than something under it,
		// which is what a dump path names.
		if rest, ok := cpanelarchive.RelPath(hdr.Name, entryName); !ok || rest != "" {
			continue
		}
		closeFile = false
		closeGzip = false
		return &archiveEntry{tr: contextReader{ctx, tr}, gzr: gzr, f: f}, nil
	}

	return nil, fmt.Errorf("entry %q not found in archive %s", entryName, archivePath)
}

// applyDatabases imports each requested dump, emitting one ok or error
// result per database as that database finishes. A failing dump is recorded
// and the loop continues: one bad dump must not strand an otherwise migrated
// account. Only a failure to deliver progress stops the run, because at that
// point nobody is left to be told what happened.
func applyDatabases(ctx context.Context, logger *slog.Logger, archivePath string, tenant Tenant, imp DatabaseImporter, dbs []*agentv1.DatabaseImport, emit progressFunc) error {
	for _, db := range dbs {
		if err := ctx.Err(); err != nil {
			return err
		}
		result := applyDatabase(ctx, logger, archivePath, tenant, imp, db)
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := emit(result); err != nil {
			return err
		}
	}
	return nil
}

func applyDatabase(ctx context.Context, logger *slog.Logger, archivePath string, tenant Tenant, imp DatabaseImporter, db *agentv1.DatabaseImport) *agentv1.ApplyProgress {
	name := db.GetDatabase()

	if imp == nil {
		return &agentv1.ApplyProgress{Kind: "database", Name: name, Status: "error", Detail: "database import is not configured on this agent"}
	}

	rc, err := openArchiveEntry(ctx, archivePath, db.GetArchivePath())
	if err != nil {
		return databaseFailure(ctx, logger, db, "the dump could not be read from the archive", err)
	}
	defer rc.Close() //nolint:errcheck

	if err := imp.ImportDump(ctx, tenant, db.GetEngine(), db.GetDatabase(), db.GetUsername(), db.GetPassword(), rc); err != nil {
		return databaseFailure(ctx, logger, db, "the database client rejected the dump", err)
	}
	return &agentv1.ApplyProgress{Kind: "database", Name: name, Status: "ok"}
}

// databaseFailure reports a failed dump without putting the underlying error
// on the wire. A database client quotes the statement it choked on, so its
// stderr can carry arbitrary bytes out of the archive's dump, and the panel
// shows a progress detail to an operator. What an operator needs in order to
// act is which database failed, on which engine, and at which step; the
// verbose text belongs in this node's own log, where the payload it came from
// already lives.
func databaseFailure(ctx context.Context, logger *slog.Logger, db *agentv1.DatabaseImport, reason string, err error) *agentv1.ApplyProgress {
	logger.DebugContext(ctx, "cpanel migration database import failed",
		"database", db.GetDatabase(),
		"engine", db.GetEngine(),
		"reason", reason,
		"error", redactPassword(err, db.GetPassword()),
	)
	return &agentv1.ApplyProgress{
		Kind:   "database",
		Name:   db.GetDatabase(),
		Status: "error",
		Detail: reason,
	}
}

// redactPassword strips the database password out of text bound for a log
// line. The importer is free to wrap driver errors that embed a connection
// string, and a credential landing in the node's log is exactly the exposure
// this node-local import path exists to avoid, so the password is removed
// unconditionally rather than trusted not to appear.
func redactPassword(err error, password string) string {
	msg := err.Error()
	if password == "" {
		return msg
	}
	return strings.ReplaceAll(msg, password, "[redacted]")
}

// MailboxImporter places one repacked Maildir into a provisioned mailbox
// using the node's own mail provisioner, so message bodies never cross an
// RPC boundary.
type MailboxImporter interface {
	ImportMaildir(ctx context.Context, tenant Tenant, address string, archive io.Reader) error
}

// errMaildirAbsent reports that the staged archive holds no Maildir under the
// requested prefix. An account whose mail was never used is ordinary, so the
// caller turns this into a skip rather than a failure.
var errMaildirAbsent = errors.New("no maildir in archive")

// A cPanel archive's own permission bits are not carried into the repacked
// Maildir. Dovecot needs no more than owner access to a message, and the
// destination importer masks to the same ceiling anyway, so re-tarring at a
// fixed mode removes one more thing an attacker-controlled header could
// influence.
const (
	maildirFileMode = 0o600
	maildirDirMode  = 0o700
)

// repackMaildir re-tars one mailbox subtree out of the staged archive with
// every entry name rebased to the Maildir root, so the importer receives an
// archive rooted at "cur/", "new/" and "tmp/" rather than at the source
// account's path. The result spools to a file beside the staged archive
// rather than to memory: one mailbox can hold years of mail and the agent
// serves every tenant on the node out of a single address space. limits
// bound the mailbox's entries and expanded bytes: the archive is
// attacker-supplied, and a small gzip can declare a huge file.
func repackMaildir(ctx context.Context, archivePath, prefix string, limits mail.ArchiveLimits) (*os.File, error) {
	if prefix == "" {
		return nil, errors.New("mailbox needs an archive prefix")
	}

	src, err := os.Open(archivePath) // #nosec G304 -- archivePath is the agent-owned staging archive path, not taken directly from request input
	if err != nil {
		return nil, fmt.Errorf("open staged archive: %w", err)
	}
	defer src.Close() //nolint:errcheck

	gzr, err := gzip.NewReader(contextReader{ctx, src})
	if err != nil {
		return nil, fmt.Errorf("open archive gzip: %w", err)
	}
	defer gzr.Close() //nolint:errcheck

	spool, err := newMaildirSpool(filepath.Dir(archivePath))
	if err != nil {
		return nil, err
	}
	// Ownership of spool transfers to the caller only on the success path;
	// every error return below closes it here, which also reclaims its disk.
	keep := false
	defer func() {
		if !keep {
			spool.Close() //nolint:errcheck
		}
	}()

	gzw := gzip.NewWriter(spool)
	tw := tar.NewWriter(gzw)

	var entries, written int64
	tr := tar.NewReader(contextReader{ctx, gzr})
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read archive entry: %w", err)
		}

		// Matched through the same cpanelarchive.RelPath extraction uses, and on the
		// raw name for the same reason: cleaning first cancels the prefix out
		// of a traversal payload and makes it look merely out of scope instead
		// of hostile.
		rest, ok := cpanelarchive.RelPath(hdr.Name, prefix)
		if !ok || rest == "" {
			// Out of scope, or the Maildir root's own entry: neither has
			// anything to rebase.
			continue
		}
		rel := path.Clean(rest)
		if rel == "." {
			continue
		}
		if rel == ".." || strings.HasPrefix(rel, "../") || path.IsAbs(rel) {
			return nil, fmt.Errorf("archive entry %q escapes mailbox %s", hdr.Name, prefix)
		}

		if hdr.Typeflag == tar.TypeDir || hdr.Typeflag == tar.TypeReg {
			if entries >= limits.MaxEntries {
				return nil, fmt.Errorf("mailbox %s has more than %d entries", prefix, limits.MaxEntries)
			}
			if hdr.Typeflag == tar.TypeReg && (hdr.Size < 0 || hdr.Size > limits.MaxBytes-written) {
				return nil, fmt.Errorf("mailbox %s expands past %d bytes", prefix, limits.MaxBytes)
			}
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := tw.WriteHeader(&tar.Header{Name: rel + "/", Typeflag: tar.TypeDir, Mode: maildirDirMode}); err != nil {
				return nil, fmt.Errorf("write maildir header %s: %w", rel, err)
			}
		case tar.TypeReg:
			if err := tw.WriteHeader(&tar.Header{Name: rel, Typeflag: tar.TypeReg, Mode: maildirFileMode, Size: hdr.Size}); err != nil {
				return nil, fmt.Errorf("write maildir header %s: %w", rel, err)
			}
			if _, err := io.Copy(tw, io.LimitReader(contextReader{ctx, tr}, hdr.Size)); err != nil {
				return nil, fmt.Errorf("copy maildir entry %s: %w", rel, err)
			}
			written += hdr.Size
		default:
			// A cPanel Maildir's symlinks, hard links and device nodes can
			// point anywhere on the source system and mail needs none of
			// them reconstructed, so they never reach the importer.
			continue
		}
		entries++
	}

	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("close maildir tar: %w", err)
	}
	if err := gzw.Close(); err != nil {
		return nil, fmt.Errorf("close maildir gzip: %w", err)
	}
	if entries == 0 {
		return nil, fmt.Errorf("%s: %w", prefix, errMaildirAbsent)
	}
	if _, err := spool.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("rewind maildir spool: %w", err)
	}
	keep = true
	return spool, nil
}

// newMaildirSpool creates a temporary file in dir and unlinks it at once, so
// closing the handle is the only cleanup the caller owes and a crash mid-run
// cannot leave another account's mail sitting on disk. dir is the staging
// slot, which is 0700 and outside every tenant home.
func newMaildirSpool(dir string) (*os.File, error) {
	f, err := os.CreateTemp(dir, "maildir-*.tar.gz")
	if err != nil {
		return nil, fmt.Errorf("create maildir spool: %w", err)
	}
	if err := os.Remove(f.Name()); err != nil {
		f.Close() //nolint:errcheck
		return nil, fmt.Errorf("unlink maildir spool: %w", err)
	}
	return f, nil
}

// applyMailboxes hands each requested Maildir to the importer, emitting one
// result per mailbox as it finishes. A mailbox the archive has no Maildir for
// is a skip, not an error.
func applyMailboxes(ctx context.Context, logger *slog.Logger, archivePath string, tenant Tenant, imp MailboxImporter, boxes []*agentv1.MailboxImport, emit progressFunc) error {
	for _, mb := range boxes {
		if err := ctx.Err(); err != nil {
			return err
		}
		result := applyMailbox(ctx, logger, archivePath, tenant, imp, mb)
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := emit(result); err != nil {
			return err
		}
	}
	return nil
}

func applyMailbox(ctx context.Context, logger *slog.Logger, archivePath string, tenant Tenant, imp MailboxImporter, mb *agentv1.MailboxImport) *agentv1.ApplyProgress {
	address := mb.GetAddress()

	if imp == nil {
		return &agentv1.ApplyProgress{Kind: "mailbox", Name: address, Status: "error", Detail: "mail is not enabled on this node"}
	}

	spool, err := repackMaildir(ctx, archivePath, mb.GetArchivePrefix(), mail.ArchiveLimitsFor(tenant.DiskQuotaBytes, tenant.InodesHard))
	switch {
	case errors.Is(err, errMaildirAbsent):
		return &agentv1.ApplyProgress{Kind: "mailbox", Name: address, Status: "skip", Detail: "the archive holds no maildir for this mailbox"}
	case err != nil:
		return resourceFailure(ctx, logger, "mailbox", address, "the maildir could not be repacked out of the archive", err)
	}
	defer spool.Close() //nolint:errcheck

	if err := imp.ImportMaildir(ctx, tenant, address, spool); err != nil {
		return resourceFailure(ctx, logger, "mailbox", address, "the mail provisioner rejected the maildir", err)
	}
	return &agentv1.ApplyProgress{Kind: "mailbox", Name: address, Status: "ok"}
}

// ApplyData turns a staged cPanel backup into live data for one tenant:
// document roots first, because a site that serves again is the visible half
// of a migration, then databases, then mailboxes. Each resource reports its
// own outcome as it finishes and a failure on one does not abort the rest:
// one bad dump must not strand an otherwise migrated account, and the
// operator decides from the stream what still needs a retry. Only a broken
// progress stream ends the run early, because at that point nobody is left
// to be told what happened.
func (s *Service) ApplyData(req *agentv1.ApplyDataRequest, stream agentv1.MigrationService_ApplyDataServer) error {
	// Held rather than merely looked up: an apply reopens the archive once per
	// resource and runs for as long as the account is big, so the slot must
	// not expire out from under it or be written by a concurrent upload.
	slot, release, err := s.staging.Acquire(req.GetStagingId())
	if err != nil {
		return err
	}
	defer release()

	// The slot records the tenant it was opened for, and the request names
	// the tenant to apply it to. They have to be the same: a job/tenant
	// mix-up on the panel side would otherwise extract one account's backup
	// into another account's home. The other tenant's id stays out of the
	// error, which the caller may not be entitled to see.
	if slot.TenantID != req.GetTenantId() {
		return status.Errorf(codes.PermissionDenied, "staging slot %s was not opened for tenant %q", slot.ID, req.GetTenantId())
	}
	// Internal, not FailedPrecondition: a missing collaborator is this node
	// built wrong, not a state the caller can get out of by retrying or by
	// staging the archive again.
	if s.tenants == nil {
		return status.Error(codes.Internal, "tenant lookup is not configured on this agent")
	}

	ctx := stream.Context()
	tenant, err := s.tenants.Lookup(ctx, req.GetTenantId())
	if err != nil {
		// Deliberately not NotFound: that code means the staging slot is gone
		// and the job should re-stage from the source. A destination tenant
		// that does not exist on this node is not fixed by re-fetching
		// gigabytes -- and by this point the source credential the fetch
		// needed has already been revoked.
		return status.Errorf(codes.FailedPrecondition, "resolve tenant %q: %v", req.GetTenantId(), err)
	}

	archivePath := slot.ArchivePath()
	s.logger.InfoContext(ctx, "applying staged cpanel backup",
		"staging_id", slot.ID,
		"tenant_id", tenant.ID,
		"docroots", len(req.GetDocroots()),
		"databases", len(req.GetDatabases()),
		"mailboxes", len(req.GetMailboxes()),
	)

	// A non-nil error here is never a failed resource: those are reported in
	// the stream. It means the run itself stopped, because the client hung up
	// or the progress stream broke.
	if err := applyDocroots(ctx, s.logger, archivePath, tenant, s.docroots, req.GetDocroots(), stream.Send); err != nil {
		return applyRunError("document roots", err)
	}
	if err := applyDatabases(ctx, s.logger, archivePath, tenant, s.databases, req.GetDatabases(), stream.Send); err != nil {
		return applyRunError("databases", err)
	}
	if err := applyMailboxes(ctx, s.logger, archivePath, tenant, s.mailboxes, req.GetMailboxes(), stream.Send); err != nil {
		return applyRunError("mailboxes", err)
	}
	return nil
}

// applyRunError codes a run that stopped part-way. A client that hung up keeps
// its own cancellation, unwrapped, so the caller sees Canceled rather than a
// service fault it might retry; anything else is this node failing to deliver
// progress, which is Internal.
func applyRunError(phase string, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("apply %s: %w", phase, err)
	}
	return status.Errorf(codes.Internal, "apply %s: %v", phase, err)
}
