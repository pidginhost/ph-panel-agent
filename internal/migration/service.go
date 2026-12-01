// Package migration receives a cPanel account backup on the destination
// node and applies it there. The panel orchestrates but never carries the
// payload: it sees only the metadata tar ExtractMetadata returns.
package migration

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

const (
	// stagingTTL bounds how long a staged archive survives without the panel
	// finishing its job. A cPanel import runs for hours and can wait on an
	// operator reviewing the plan in between, so the window is generous; the
	// sweep reclaims the disk once it lapses.
	stagingTTL = 48 * time.Hour
	// StagingSweepInterval is how often expired and orphaned slots are
	// reclaimed. Slots hold whole account backups, so the loop runs often
	// enough that a node does not sit on one for a working day after its job
	// died.
	StagingSweepInterval = time.Hour
)

// Deps are the collaborators the service needs. Each is a narrow interface
// so tests can substitute one without standing up a node.
type Deps struct {
	StagingRoot string
	Logger      *slog.Logger
	Staging     *Staging // optional: for testing; if nil, a new one is created

	// Fetcher pulls the source archive into a slot. Optional: a nil fetcher
	// gets the FTPS transport, which is the only one a cPanel API token can
	// authorise.
	Fetcher ArchiveFetcher
	// Tenants resolves the destination account's home and uid/gid.
	Tenants TenantLookup
	// Docroots extracts document roots into a tenant home as that tenant.
	// Nil on a node built without the file worker: ApplyData then reports
	// each document root as one it could not take, rather than extracting
	// the account's files as root and delivering a site its own php-fpm
	// cannot write.
	Docroots DocrootExtractor
	// Databases restores dumps with the node's own database client.
	Databases DatabaseImporter
	// Mailboxes places Maildirs with the node's own mail provisioner. Nil on
	// a node that runs no mail: ApplyData then reports each mailbox as an
	// error naming that, rather than pretending the mail was migrated.
	Mailboxes MailboxImporter
}

type Service struct {
	agentv1.UnimplementedMigrationServiceServer

	logger    *slog.Logger
	staging   *Staging
	fetcher   ArchiveFetcher
	tenants   TenantLookup
	docroots  DocrootExtractor
	databases DatabaseImporter
	mailboxes MailboxImporter
}

func NewService(deps Deps) *Service {
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	staging := deps.Staging
	if staging == nil {
		staging = NewStaging(deps.StagingRoot)
	}
	fetcher := deps.Fetcher
	if fetcher == nil {
		fetcher = NewFTPSFetcher(logger)
	}
	return &Service{
		logger:    logger,
		staging:   staging,
		fetcher:   fetcher,
		tenants:   deps.Tenants,
		docroots:  deps.Docroots,
		databases: deps.Databases,
		mailboxes: deps.Mailboxes,
	}
}

// StageArchive opens a slot and pulls the source's backup tarball into it. The
// node always dials out: cPanel refuses to stream the archive to a token, but
// it will mint a short-lived FTP account, so the panel mints one, passes it
// here for exactly one fetch, and revokes it as soon as this call returns.
func (s *Service) StageArchive(ctx context.Context, req *agentv1.StageArchiveRequest) (*agentv1.StageArchiveResponse, error) {
	// ApplyData refuses a request whose tenant differs from the slot's, and an
	// empty tenant would make that guard match anything.
	if req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "stage archive needs a tenant id")
	}

	// Checked before the slot is opened: a node with no room for the archive
	// should not create a directory and dial a source for it. A staged fetch
	// opens its archive O_EXCL, so it always starts from an empty slot and
	// there is nothing already on disk to credit back.
	available, err := s.staging.RootAvailableBytes()
	if err != nil {
		return nil, err
	}
	ceiling, err := transferCeiling(available, 0, req.GetMaxBytes())
	if err != nil {
		return nil, err
	}

	slot, err := s.staging.Create(req.GetTenantId(), req.GetSourceHost(), stagingTTL)
	if err != nil {
		return nil, err
	}
	// The fetch runs for as long as the archive is big, so the slot is held
	// for the whole of it: the sweeper must not reclaim the directory the
	// transfer is writing into.
	_, release, err := s.staging.Acquire(slot.ID)
	if err != nil {
		return nil, err
	}
	defer release()

	written, err := s.fetchInto(ctx, slot, req, ceiling)
	if err != nil {
		// A half-written archive is not a resumable state: the next attempt
		// must start from an empty slot rather than append to a corrupt file.
		// Nothing outside this call ever learned this slot's id, so the whole
		// slot goes, which also returns the disk immediately.
		if discardErr := s.staging.Discard(slot.ID); discardErr != nil {
			s.logger.Error("could not discard the staging slot of a failed fetch",
				"staging_id", slot.ID, "error", discardErr)
		}
		return nil, err
	}

	s.logger.Info("staged cpanel archive",
		"staging_id", slot.ID, "tenant_id", slot.TenantID,
		"source_host", slot.SourceHost, "archive", req.GetRemoteName(), "bytes", written)

	return &agentv1.StageArchiveResponse{
		StagingId:    slot.ID,
		ArchiveBytes: uint64(written), // #nosec G115 -- fetchInto rejects a negative count, so this conversion cannot wrap
		ExpiresAt:    timestamppb.New(slot.ExpiresAt()),
	}, nil
}

// fetchInto writes the source archive into the slot, refusing anything past
// ceiling bytes. O_EXCL keeps a fetch from landing on top of an archive some
// other call already staged there.
//
// The ceiling is the only thing that bounds this transfer. The source decides
// when it stops sending, and staging shares a filesystem with the rest of the
// node, so an unbounded copy hands a hostile or merely oversized source the
// ability to take every tenant on the node down with one migration.
func (s *Service) fetchInto(ctx context.Context, slot *Slot, req *agentv1.StageArchiveRequest, ceiling uint64) (int64, error) {
	f, err := os.OpenFile(slot.ArchivePath(), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- path is the agent-owned staging archive, never caller-supplied
	if err != nil {
		return 0, status.Errorf(codes.Internal, "create staged archive: %v", err)
	}
	defer f.Close() //nolint:errcheck // the close that matters is the explicit one below

	written, fetchErr := s.fetcher.Fetch(ctx, FetchSource{
		Host:               req.GetSourceHost(),
		Port:               int(req.GetSourcePort()),
		Username:           req.GetFtpUsername(),
		Password:           req.GetFtpPassword(),
		RemoteName:         req.GetRemoteName(),
		InsecureSkipVerify: req.GetInsecureSkipVerify(),
	}, &cappedWriter{w: f, limit: ceiling})
	if fetchErr != nil {
		// Wrapped rather than recoded: a refusal raised inside the copy, such
		// as the ceiling overrun cappedWriter reports, already carries the code
		// the caller needs, and %w keeps it reachable through status.FromError.
		return written, fmt.Errorf("fetch archive into staging: %w", fetchErr)
	}
	// ArchiveFetcher is an interface, so the count is not this package's to
	// trust: a negative one is not a size and must never reach the response as
	// an enormous unsigned one.
	if written < 0 {
		return written, status.Errorf(codes.Internal, "fetch archive into staging: fetcher reported %d bytes", written)
	}

	// Sync before reporting success: the panel revokes the source credential
	// on this response, so the archive has to be on the disk, not in the page
	// cache, before the only way back to the source is gone.
	if err := f.Sync(); err != nil {
		return written, status.Errorf(codes.Internal, "sync staged archive: %v", err)
	}
	if err := f.Close(); err != nil {
		return written, status.Errorf(codes.Internal, "close staged archive: %v", err)
	}
	return written, nil
}

// RunStagingSweeper reclaims expired and orphaned staging until ctx is
// cancelled. It sweeps once on entry, because the slots an agent restart just
// dropped from memory are exactly what the first pass is for; waiting a full
// interval would leave another account's backup on the disk for that long.
// Sweep failures are logged rather than fatal: failed removals stay tracked,
// cannot be acquired again, and are retried on the next tick.
func (s *Service) RunStagingSweeper(ctx context.Context, interval time.Duration) {
	sweep := func() {
		if err := s.staging.Sweep(); err != nil {
			s.logger.Warn("migration staging sweep failed", "error", err)
		}
	}
	sweep()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sweep()
		}
	}
}

// GetStagingStatus reports one slot, or the staging area itself when the
// request names no slot. The empty form is what a job asks before it commits
// to a transfer: it needs the node's free space to decide whether the account
// fits, and at that point it has not staged anything, so there is no slot to
// ask about. Reading a slot does not take it, because the panel polls this
// while a fetch or an upload is running.
func (s *Service) GetStagingStatus(_ context.Context, req *agentv1.GetStagingStatusRequest) (*agentv1.GetStagingStatusResponse, error) {
	if req.GetStagingId() == "" {
		return s.staging.RootStatus()
	}
	slot, err := s.staging.Get(req.GetStagingId())
	if err != nil {
		return nil, err
	}
	resp, err := slot.Status()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "staging status: %v", err)
	}
	return resp, nil
}

// DiscardStaging returns a slot's disk once the panel's job is done with the
// archive: finished, failed, canceled or deleted. NotFound for a slot that is
// already gone is what makes a repeat safe; the panel reads it as released.
func (s *Service) DiscardStaging(_ context.Context, req *agentv1.DiscardStagingRequest) (*agentv1.DiscardStagingResponse, error) {
	if req.GetStagingId() == "" || req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "discard staging needs a staging id and a tenant id")
	}
	if err := s.staging.DiscardFor(req.GetStagingId(), req.GetTenantId()); err != nil {
		return nil, err
	}
	s.logger.Info("discarded staging slot", "staging_id", req.GetStagingId(), "tenant_id", req.GetTenantId())
	return &agentv1.DiscardStagingResponse{Success: true}, nil
}

// cappedWriter fails a transfer that runs past its ceiling rather than
// truncating it: a short tarball is silent corruption, and the point of the
// ceiling is to stop the write before the filesystem is full, not to salvage
// a partial archive.
type cappedWriter struct {
	w     io.Writer
	limit uint64
	n     uint64
}

// Write refuses an over-long write whole rather than taking the part that
// fits. The remaining budget is expressed as limit-n rather than n+len(p) so
// the arithmetic cannot wrap; n never passes limit, because this is the only
// thing that advances it and it refuses the write that would.
func (c *cappedWriter) Write(p []byte) (int, error) {
	if uint64(len(p)) > c.limit-c.n {
		return 0, status.Errorf(codes.ResourceExhausted,
			"the source sent more than the %d bytes this transfer was allowed", c.limit)
	}
	n, err := c.w.Write(p)
	c.n += uint64(n) // #nosec G115 -- io.Writer never reports a negative count
	return n, err
}
