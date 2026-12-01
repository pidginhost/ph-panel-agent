package migration

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

const archiveFilename = "archive.tar.gz"

// slotIDPattern is exactly what Create mints. Sweep deletes what it does not
// recognise, so it has to recognise nothing but a slot: a mistyped
// migration_staging_root in the node's config would otherwise turn the hourly
// sweep into a recursive delete of whatever directory the typo names.
var slotIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// stagingHeadroomBytes is the free space an incoming archive has to leave
// behind. Staging shares a filesystem with the rest of the node, so an archive
// allowed to fill it takes down every tenant on that node rather than just the
// account being migrated.
const stagingHeadroomBytes = 1 << 30

// Slot is one job's staging area. It holds a whole cPanel account backup,
// so it stays 0700 and outside every tenant home: a tenant must never be
// able to read another account's data through their own file manager.
type Slot struct {
	ID       string
	TenantID string
	Dir      string
	// SourceHost is the cPanel host this job's archive was pulled from. It is
	// recorded so an operator looking at staging can tell whose backup a slot
	// holds. Empty for a slot the operator uploads into, which has no remote
	// source.
	SourceHost string

	// ttl is re-applied whenever an RPC takes or releases the slot, so a job
	// that is still being worked never loses its archive to the sweeper.
	ttl time.Duration

	// mu guards expiry, the RPC hold, and removal state. They are not under the
	// Staging map lock: an RPC holds a slot for the whole length of a call,
	// which for a multi-gigabyte transfer is hours, and nothing else on the
	// node may be blocked out of staging for that long.
	mu             sync.Mutex
	expiresAt      time.Time
	busy           bool
	discardPending bool // terminal: a failed removal may have deleted part of the archive
	removing       bool // one remover owns the directory until its filesystem call returns
}

func (s *Slot) ArchivePath() string { return filepath.Join(s.Dir, archiveFilename) }

// ExpiresAt is when the sweeper may reclaim this slot if no RPC touches it
// again. It moves: every acquire and release pushes it out by the full TTL.
func (s *Slot) ExpiresAt() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.expiresAt
}

// acquire marks the slot as in use by one RPC and renews it. Exclusive rather
// than shared: two calls on one slot operate on the same archive file, and
// there is no ordering between them that is safe -- concurrent uploads race on
// stat-then-WriteAt, and a failed upload's discard races whatever is reading.
// The second caller is refused rather than queued, because the call it would
// queue behind can run for hours.
func (s *Slot) acquire(now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.discardPending {
		return status.Errorf(codes.FailedPrecondition, "staging slot %s is pending removal", s.ID)
	}
	if s.busy {
		return status.Errorf(codes.FailedPrecondition, "staging slot %s is already in use by another call", s.ID)
	}
	if !now.Before(s.expiresAt) {
		return status.Errorf(codes.FailedPrecondition, "staging slot %s expired", s.ID)
	}
	s.busy = true
	s.expiresAt = now.Add(s.ttl)
	return nil
}

// release hands the slot back and renews it again, so the TTL is measured from
// the end of the last call rather than from when the slot was opened. An
// operator reviewing a migration plan between two RPCs is ordinary, and the
// slot has to survive that.
func (s *Slot) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.busy = false
	s.expiresAt = time.Now().Add(s.ttl)
}

func (s *Slot) Status() (*agentv1.GetStagingStatusResponse, error) {
	resp := &agentv1.GetStagingStatusResponse{ExpiresAt: timestamppb.New(s.ExpiresAt())}

	switch info, err := os.Stat(s.ArchivePath()); {
	case err == nil:
		resp.ArchivePresent = true
		resp.ArchiveBytes = uint64(info.Size()) // #nosec G115 -- os.Stat never returns negative size
	case os.IsNotExist(err):
	default:
		return nil, fmt.Errorf("stat archive: %w", err)
	}

	spare, err := spareBytes(s.Dir)
	if err != nil {
		return nil, err
	}
	resp.FreeBytes = spare
	return resp, nil
}

// freeBytes reports what the filesystem holding dir has left. Bavail rather
// than Bfree: the reserved blocks Bfree counts exist so the filesystem can
// still be repaired when it is full, and an archive that eats into them leaves
// the node with no margin, even though the agent runs as root and could.
func freeBytes(dir string) (uint64, error) {
	var fs unix.Statfs_t
	if err := unix.Statfs(dir, &fs); err != nil {
		return 0, fmt.Errorf("statfs %s: %w", dir, err)
	}
	// Bsize is int64 on Linux and uint32 on darwin, so widen through int64 and
	// reject a non-positive block size rather than converting a negative one
	// into an enormous free-space figure.
	bsize := int64(fs.Bsize)
	if bsize <= 0 {
		return 0, fmt.Errorf("statfs %s: block size %d", dir, bsize)
	}
	return fs.Bavail * uint64(bsize), nil // #nosec G115 -- bsize is positive, checked above
}

// spare is what a transfer may actually add to a filesystem with free bytes
// left on it: what is free, less the headroom the node keeps back. Zero once
// the filesystem is at or below the reserve.
func spare(free uint64) uint64 {
	if free <= stagingHeadroomBytes {
		return 0
	}
	return free - stagingHeadroomBytes
}

// spareBytes reports the same number GetStagingStatus puts on the wire. It is
// net of the reserve rather than raw Bavail because the panel sizes its fit
// decision on that number: reporting free space the transfer checks will then
// refuse is how an archive passes the validating phase and fails at
// StageArchive, a reserve's worth of bytes later.
func spareBytes(dir string) (uint64, error) {
	free, err := freeBytes(dir)
	if err != nil {
		return 0, status.Errorf(codes.Internal, "%v", err)
	}
	return spare(free), nil
}

// availableBytes is spareBytes for a caller that cannot proceed with nothing:
// a filesystem already at or below the reserve is refused rather than reported
// as zero room.
func availableBytes(dir string) (uint64, error) {
	free, err := freeBytes(dir)
	if err != nil {
		return 0, status.Errorf(codes.Internal, "%v", err)
	}
	available := spare(free)
	if available == 0 {
		return 0, status.Errorf(codes.ResourceExhausted,
			"staging has %d bytes free, at or below the %d bytes this node keeps in reserve", free, stagingHeadroomBytes)
	}
	return available, nil
}

// transferCeiling bounds the finished archive, in the archive's own total size.
//
// max_bytes is defined as the size of the finished archive and
// writeArchiveChunk compares it against a chunk's absolute end offset, so the
// free-space term has to be in those same units or the two stop meaning the
// same thing. That is why existing is credited back rather than the delta being
// charged: the bytes a resume has already staged are not free space any more,
// so a 20 GiB archive with 12 GiB written sees only its own remaining footprint
// in Bavail, and a ceiling built from free space alone lands below the offset
// the resume has to start at. Charging only the delta would fix the disk
// arithmetic but leave max_bytes bounding a total while the disk bound measured
// an increment, and the finished archive would stop being bounded at all.
func transferCeiling(available, existing, requested uint64) (uint64, error) {
	room := existing + available
	if requested == 0 {
		return room, nil
	}
	if requested > room {
		return 0, status.Errorf(codes.ResourceExhausted,
			"an archive of up to %d bytes does not fit in the %d bytes staging can spare", requested, room)
	}
	return requested, nil
}

// stagedArchiveSize reports what a resumed upload has already put on disk. A
// slot with no archive yet is not an error: that is every first chunk.
func stagedArchiveSize(path string) (uint64, error) {
	switch info, err := os.Stat(path); {
	case err == nil:
		return uint64(info.Size()), nil // #nosec G115 -- os.Stat never returns negative size
	case os.IsNotExist(err):
		return 0, nil
	default:
		return 0, status.Errorf(codes.Internal, "stat staged archive: %v", err)
	}
}

type Staging struct {
	root string

	// available reports what one transfer may add to a filesystem. It is a
	// field rather than a direct call to availableBytes so a test can constrain
	// it: the free-space half of the ceiling is only observable when free space
	// is what binds, and a test machine's real disk never is.
	available func(dir string) (uint64, error)
	// removeAll allows tests to pause deletion and model a partial filesystem
	// failure without relying on permissions that a root agent can bypass.
	removeAll func(string) error

	mu    sync.Mutex
	slots map[string]*Slot
}

func NewStaging(root string) *Staging {
	return &Staging{root: root, available: availableBytes, removeAll: os.RemoveAll, slots: make(map[string]*Slot)}
}

// Create opens a slot for one job. tenantID is required: ApplyData refuses a
// request whose tenant differs from the slot's, and an empty tenant would make
// that guard match anything, letting one account's backup be applied to
// another.
//
// The lock spans the directory creation so Sweep can never observe a directory
// that is not yet in the map and mistake a slot being opened for one an earlier
// agent process abandoned.
func (s *Staging) Create(tenantID, sourceHost string, ttl time.Duration) (*Slot, error) {
	if tenantID == "" {
		return nil, status.Error(codes.InvalidArgument, "staging slot needs a tenant id")
	}

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("generate staging id: %w", err)
	}
	id := hex.EncodeToString(raw)

	s.mu.Lock()
	defer s.mu.Unlock()

	dir := filepath.Join(s.root, id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create staging dir: %w", err)
	}
	// MkdirAll honours umask, so set the mode explicitly.
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- directory needs execute bit for owner
		return nil, fmt.Errorf("chmod staging dir: %w", err)
	}

	slot := &Slot{
		ID:         id,
		TenantID:   tenantID,
		Dir:        dir,
		SourceHost: sourceHost,
		ttl:        ttl,
		expiresAt:  time.Now().Add(ttl),
	}
	s.slots[id] = slot
	return slot, nil
}

// Get resolves a live slot without taking it. An expired slot is reported apart
// from an unknown one so the panel's job runner can tell the two cases apart:
// both mean re-stage from the source, but only the expired one means the
// archive was here and the job took too long to use it.
func (s *Staging) Get(id string) (*Slot, error) {
	slot, err := s.lookup(id)
	if err != nil {
		return nil, err
	}
	slot.mu.Lock()
	defer slot.mu.Unlock()
	if slot.discardPending {
		return nil, status.Errorf(codes.FailedPrecondition, "staging slot %s is pending removal", id)
	}
	if !slot.busy && !time.Now().Before(slot.expiresAt) {
		return nil, status.Errorf(codes.FailedPrecondition, "staging slot %s expired", id)
	}
	return slot, nil
}

// Acquire takes a live slot for the duration of one RPC and returns the
// release its caller owes. Holding a slot renews it and hides it from the
// sweeper, so a slot cannot be reclaimed out from under a call that has its
// archive open.
//
// The map lock spans the acquire so the sweeper cannot remove a slot's
// directory between the lookup that found it and the hold that would have
// protected it.
func (s *Staging) Acquire(id string) (*Slot, func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	slot, ok := s.slots[id]
	if !ok {
		return nil, nil, unknownSlotError(id)
	}
	if err := slot.acquire(time.Now()); err != nil {
		return nil, nil, err
	}
	return slot, slot.release, nil
}

// lookup finds a slot whatever its expiry or removal state.
func (s *Staging) lookup(id string) (*Slot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	slot, ok := s.slots[id]
	if !ok {
		return nil, unknownSlotError(id)
	}
	return slot, nil
}

// unknownSlotError is NotFound rather than a plain error because an agent
// restart deliberately drops every slot, so a job that outlives one restart
// meets this routinely and has to be able to tell it apart from a transport
// failure without matching on the message.
func unknownSlotError(id string) error {
	return status.Errorf(codes.NotFound, "unknown staging id %q", id)
}

// Discard removes a private slot its caller opened for a failed transfer.
// The caller may still hold it, but must not have shared it with another RPC.
// DiscardFor is the guarded form for slots whose IDs have been published.
func (s *Staging) Discard(id string) error {
	return s.discard(id, "", false)
}

// DiscardFor removes a slot on the panel's request once its job is done with
// the archive. Unlike Discard it refuses a slot opened for another tenant and
// one another call holds, since that call has the archive open. An expired
// slot is removed like any other: it is the kind most worth reclaiming.
//
// A slot stays tracked until removal succeeds. Once removal starts it can
// never be acquired again, even after a failure: RemoveAll can delete only
// part of the directory. A later discard or sweep retries the cleanup.
func (s *Staging) DiscardFor(id, tenantID string) error {
	return s.discard(id, tenantID, true)
}

func (s *Staging) discard(id, tenantID string, guarded bool) error {
	s.mu.Lock()
	slot, ok := s.slots[id]
	if !ok {
		s.mu.Unlock()
		return unknownSlotError(id)
	}
	if guarded && slot.TenantID != tenantID {
		s.mu.Unlock()
		return status.Errorf(codes.PermissionDenied, "staging slot %s was not opened for tenant %q", id, tenantID)
	}
	slot.mu.Lock()
	if slot.removing || (guarded && slot.busy) {
		slot.mu.Unlock()
		s.mu.Unlock()
		return status.Errorf(codes.FailedPrecondition, "staging slot %s is in use by another call", id)
	}
	slot.discardPending = true
	slot.removing = true
	slot.mu.Unlock()
	s.mu.Unlock()

	return s.removeSlot(slot)
}

// removeSlot runs only after the caller claims removal under the map and slot
// locks. Disk I/O holds neither lock, so other slots remain usable. RemoveAll
// unlinks symlinks in this agent-owned directory rather than following them.
func (s *Staging) removeSlot(slot *Slot) error {
	err := s.removeAll(slot.Dir)
	s.mu.Lock()
	slot.mu.Lock()
	slot.removing = false
	if err == nil {
		delete(s.slots, slot.ID)
	}
	slot.mu.Unlock()
	s.mu.Unlock()
	if err != nil {
		return status.Errorf(codes.Internal, "remove staging dir: %v", err)
	}
	return nil
}

// ensureRoot creates the staging root if it is not there yet. A node that has
// never staged anything has no root, and both the free-space report and the
// pre-transfer headroom check statfs it: without this, the first migration a
// node ever runs fails on a missing directory. Create makes it as a side
// effect of making a slot underneath it, which is why nothing needed this
// before.
func (s *Staging) ensureRoot() error {
	if err := os.MkdirAll(s.root, 0o700); err != nil {
		return status.Errorf(codes.Internal, "create staging root %s: %v", s.root, err)
	}
	return nil
}

// RootStatus reports the staging area itself rather than one slot. A job asks
// how much room the node has before it commits to a multi-gigabyte transfer,
// and at that point no slot exists to ask about.
func (s *Staging) RootStatus() (*agentv1.GetStagingStatusResponse, error) {
	if err := s.ensureRoot(); err != nil {
		return nil, err
	}
	spare, err := spareBytes(s.root)
	if err != nil {
		return nil, err
	}
	return &agentv1.GetStagingStatusResponse{FreeBytes: spare}, nil
}

// RootAvailableBytes is what one transfer may add to the staging filesystem,
// creating the root first so the check works on a node that has not staged
// anything yet.
func (s *Staging) RootAvailableBytes() (uint64, error) {
	if err := s.ensureRoot(); err != nil {
		return 0, err
	}
	return s.available(s.root)
}

// SlotAvailableBytes is what one transfer may add to the filesystem holding a
// slot.
func (s *Staging) SlotAvailableBytes(slot *Slot) (uint64, error) {
	return s.available(slot.Dir)
}

// Sweep reclaims staging that no live job owns. Slots are deliberately not
// persisted across an agent restart -- the panel job that owns one restarts its
// phase anyway -- so a directory the map does not know about was abandoned by
// an earlier process, and it holds an entire account's backup until something
// removes it. Expired slots and failed removals are also retried unless an RPC
// holds the slot or another cleanup is already removing it.
//
// The listing and the membership check run under the lock so a slot still being
// opened is never mistaken for an orphan. The removals run outside it, because
// deleting a multi-gigabyte archive must not block Create.
func (s *Staging) Sweep() error {
	now := time.Now()

	s.mu.Lock()
	entries, err := os.ReadDir(s.root)
	if err != nil && !os.IsNotExist(err) {
		s.mu.Unlock()
		return fmt.Errorf("read staging root %s: %w", s.root, err)
	}

	var stale []string
	for _, entry := range entries {
		// Only a directory named like a slot this package minted is ever
		// removed. Anything else in the root is left where it is: this runs as
		// root on an hourly timer, and a staging root pointed at the wrong
		// directory must not make it a recursive delete of that directory.
		if !entry.IsDir() || !slotIDPattern.MatchString(entry.Name()) {
			continue
		}
		if _, known := s.slots[entry.Name()]; !known {
			stale = append(stale, filepath.Join(s.root, entry.Name()))
		}
	}
	var pending []*Slot
	for _, slot := range s.slots {
		slot.mu.Lock()
		if slot.busy || slot.removing || (!slot.discardPending && now.Before(slot.expiresAt)) {
			slot.mu.Unlock()
			continue
		}
		slot.discardPending = true
		slot.removing = true
		slot.mu.Unlock()
		pending = append(pending, slot)
	}
	s.mu.Unlock()

	var errs []error
	for _, slot := range pending {
		if err := s.removeSlot(slot); err != nil {
			errs = append(errs, err)
		}
	}
	for _, dir := range stale {
		if err := s.removeAll(dir); err != nil {
			errs = append(errs, fmt.Errorf("remove stale staging dir: %w", err))
		}
	}
	return errors.Join(errs...)
}
