package staging

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// testArchiveName is what migration calls its archive. The staging code takes
// the name from its caller, so a test that is not about the name uses this one.
const testArchiveName = "archive.tar.gz"

func newTestStaging(root string) *Staging { return New(root, testArchiveName) }

func TestStagingCreateMakesPrivateDirectory(t *testing.T) {
	st := newTestStaging(t.TempDir())

	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	require.NotEmpty(t, slot.ID)
	require.Equal(t, "tenant-1", slot.TenantID)

	info, err := os.Stat(slot.Dir)
	require.NoError(t, err)
	require.True(t, info.IsDir())
	require.Equal(t, os.FileMode(0o700), info.Mode().Perm(),
		"staging holds another account's backup; it must not be group or world readable")
}

func TestStagingGetRejectsUnknownAndTraversalIDs(t *testing.T) {
	st := newTestStaging(t.TempDir())

	for _, id := range []string{"", "nope", "../escape", "a/b"} {
		_, err := st.Get(id)
		require.Error(t, err, "id %q must be rejected", id)
		require.Contains(t, err.Error(), "unknown staging id")
	}
}

func TestStagingStatusReportsArchivePresence(t *testing.T) {
	st := newTestStaging(t.TempDir())
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)

	status, err := slot.Status()
	require.NoError(t, err)
	require.False(t, status.ArchivePresent)

	require.NoError(t, os.WriteFile(slot.ArchivePath(), []byte("0123456789"), 0o600))

	status, err = slot.Status()
	require.NoError(t, err)
	require.Equal(t, slot.ExpiresAt(), status.ExpiresAt)
	require.True(t, status.ArchivePresent)
	require.Equal(t, uint64(10), status.ArchiveBytes)
	require.Greater(t, status.FreeBytes, uint64(0))
}

func TestStagingDiscardRemovesEverything(t *testing.T) {
	root := t.TempDir()
	st := newTestStaging(root)
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(slot.ArchivePath(), []byte("x"), 0o600))

	require.NoError(t, st.Discard(slot.ID))

	_, err = os.Stat(slot.Dir)
	require.True(t, os.IsNotExist(err))

	entries, err := os.ReadDir(root)
	require.NoError(t, err)
	require.Empty(t, entries)

	_, err = st.Get(slot.ID)
	require.Error(t, err)
}

// TestStagingDiscardForReleasesASlot: the panel discards a slot once its job
// cannot use the archive any more, expired or not, and a repeat answers
// NotFound, which the panel reads as already released.
func TestStagingDiscardForReleasesASlot(t *testing.T) {
	for _, expired := range []bool{false, true} {
		root := t.TempDir()
		st := newTestStaging(root)
		slot, err := st.Create("tenant-1", "", time.Hour)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(slot.ArchivePath(), []byte("x"), 0o600))
		if expired {
			expireNow(slot)
		}

		require.NoError(t, st.DiscardFor(slot.ID, "tenant-1"))
		_, err = os.Stat(slot.Dir)
		require.True(t, os.IsNotExist(err))
		_, _, err = st.Acquire(slot.ID)
		require.Equal(t, codes.NotFound, status.Code(err))

		err = st.DiscardFor(slot.ID, "tenant-1")
		require.Equal(t, codes.NotFound, status.Code(err), "a repeat discard is not a failure")
	}
}

// TestStagingDiscardForRefusesAnotherTenant: holding a slot id is not enough
// to delete another account's staged backup.
func TestStagingDiscardForRefusesAnotherTenant(t *testing.T) {
	st := newTestStaging(t.TempDir())
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)

	err = st.DiscardFor(slot.ID, "tenant-2")
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.NotContains(t, err.Error(), "tenant-1", "the slot's own tenant stays out of the error")
	_, err = os.Stat(slot.Dir)
	require.NoError(t, err)
	_, err = st.Get(slot.ID)
	require.NoError(t, err)
}

// TestStagingDiscardForRefusesAHeldSlot: a call holding the slot has its
// archive open, and deleting it would corrupt a running apply or upload.
func TestStagingDiscardForRefusesAHeldSlot(t *testing.T) {
	st := newTestStaging(t.TempDir())
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	_, release, err := st.Acquire(slot.ID)
	require.NoError(t, err)

	err = st.DiscardFor(slot.ID, "tenant-1")
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	_, err = os.Stat(slot.Dir)
	require.NoError(t, err)

	release()
	require.NoError(t, st.DiscardFor(slot.ID, "tenant-1"))
}

// TestStagingDiscardForDoesNotFollowLinks: the removal runs as root, so a link
// inside a slot must go without what it points at.
func TestStagingDiscardForDoesNotFollowLinks(t *testing.T) {
	outside := t.TempDir()
	keep := filepath.Join(outside, "keep")
	require.NoError(t, os.WriteFile(keep, []byte("x"), 0o600))
	st := newTestStaging(t.TempDir())
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	require.NoError(t, os.Symlink(outside, filepath.Join(slot.Dir, "link")))

	require.NoError(t, st.DiscardFor(slot.ID, "tenant-1"))
	_, err = os.Stat(keep)
	require.NoError(t, err, "the link's target must survive")
}

func TestStagingFailedRemovalRemainsRetryable(t *testing.T) {
	for _, tc := range []struct {
		name    string
		expired bool
		held    bool
		sweep   bool
	}{
		{name: "live discard"},
		{name: "expired discard", expired: true},
		{name: "internal cleanup while held", held: true},
		{name: "expired sweep", expired: true, sweep: true},
	} {
		for _, retryBySweep := range []bool{false, true} {
			retryName := "discard retry"
			if retryBySweep {
				retryName = "sweep retry"
			}
			t.Run(tc.name+"/"+retryName, func(t *testing.T) {
				st := newTestStaging(t.TempDir())
				slot, err := st.Create("tenant-1", "", time.Hour)
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(slot.ArchivePath(), []byte("archive"), 0o600))
				leftover := filepath.Join(slot.Dir, "leftover")
				require.NoError(t, os.WriteFile(leftover, []byte("private data"), 0o600))
				if tc.expired {
					expireNow(slot)
				}
				var releaseHeld func()
				if tc.held {
					_, release, acquireErr := st.Acquire(slot.ID)
					require.NoError(t, acquireErr)
					releaseHeld = sync.OnceFunc(release)
					defer releaseHeld()
				}

				// Remove a real file before failing, as RemoveAll may do when
				// another entry is immutable or the filesystem returns an error.
				st.removeAll = func(dir string) error {
					if removeErr := os.RemoveAll(filepath.Join(dir, testArchiveName)); removeErr != nil {
						return removeErr
					}
					return &os.PathError{Op: "remove", Path: leftover, Err: os.ErrPermission}
				}
				switch {
				case tc.held:
					err = st.Discard(slot.ID)
					releaseHeld()
				case tc.sweep:
					err = st.Sweep()
				default:
					err = st.DiscardFor(slot.ID, "tenant-1")
					assert.Equal(t, codes.Internal, status.Code(err))
				}
				require.Error(t, err)
				require.NoFileExists(t, slot.ArchivePath())
				require.FileExists(t, leftover)
				_, err = st.Get(slot.ID)
				assert.Equal(t, codes.FailedPrecondition, status.Code(err), "partial cleanup must not look usable")
				_, release, err := st.Acquire(slot.ID)
				if release != nil {
					release()
				}
				assert.Equal(t, codes.FailedPrecondition, status.Code(err))
				err = st.DiscardFor(slot.ID, "tenant-2")
				assert.Equal(t, codes.PermissionDenied, status.Code(err), "failed cleanup retains ownership")
				err = st.DiscardFor(slot.ID, "tenant-1")
				assert.Equal(t, codes.Internal, status.Code(err), "a retry must attempt cleanup, not report NotFound")
				require.Error(t, st.Sweep(), "the sweeper must retry pending cleanup even before expiry")

				st.removeAll = os.RemoveAll
				if retryBySweep {
					require.NoError(t, st.Sweep())
				} else {
					require.NoError(t, st.DiscardFor(slot.ID, "tenant-1"))
				}
				require.NoDirExists(t, slot.Dir)
				err = st.DiscardFor(slot.ID, "tenant-1")
				assert.Equal(t, codes.NotFound, status.Code(err), "only completed cleanup forgets the slot")
			})
		}
	}
}

func TestStagingRemovalExcludesConcurrentCalls(t *testing.T) {
	for _, bySweep := range []bool{false, true} {
		name := "discard"
		if bySweep {
			name = "sweep"
		}
		t.Run(name, func(t *testing.T) {
			st := newTestStaging(t.TempDir())
			slot, err := st.Create("tenant-1", "", time.Hour)
			require.NoError(t, err)
			if bySweep {
				expireNow(slot)
			}
			started := make(chan struct{})
			unblock := make(chan struct{})
			finish := sync.OnceFunc(func() { close(unblock) })
			var calls atomic.Int32
			st.removeAll = func(dir string) error {
				if calls.Add(1) == 1 {
					close(started)
					<-unblock
				}
				return os.RemoveAll(dir)
			}
			done := make(chan error, 1)
			go func() {
				if bySweep {
					done <- st.Sweep()
				} else {
					done <- st.DiscardFor(slot.ID, "tenant-1")
				}
			}()
			t.Cleanup(func() {
				finish()
				select {
				case err := <-done:
					assert.NoError(t, err)
				case <-time.After(5 * time.Second):
					t.Error("removal did not finish")
				}
			})
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("removal did not start")
			}

			checked := make(chan struct{})
			go func() {
				defer close(checked)
				_, release, acquireErr := st.Acquire(slot.ID)
				if release != nil {
					release()
				}
				assert.Equal(t, codes.FailedPrecondition, status.Code(acquireErr))
				assert.Equal(t, codes.FailedPrecondition, status.Code(st.DiscardFor(slot.ID, "tenant-1")))
				assert.Equal(t, codes.PermissionDenied, status.Code(st.DiscardFor(slot.ID, "tenant-2")))
				assert.NoError(t, st.Sweep())
				_, createErr := st.Create("tenant-2", "", time.Hour)
				assert.NoError(t, createErr, "disk removal must not hold the staging map lock")
			}()
			select {
			case <-checked:
			case <-time.After(5 * time.Second):
				finish()
				<-checked
				t.Fatal("other staging operations blocked on removal")
			}
			assert.Equal(t, int32(1), calls.Load(), "a slot must have only one remover")
			assert.DirExists(t, slot.Dir, "concurrent calls cannot report cleanup complete")
		})
	}
}

func TestStagingCreateRejectsEmptyTenant(t *testing.T) {
	root := t.TempDir()
	st := newTestStaging(root)

	_, err := st.Create("", "203.0.113.10", time.Hour)

	require.Error(t, err, "an empty tenant would make ApplyData's slot/tenant guard vacuous")
	require.Contains(t, err.Error(), "tenant")

	entries, err := os.ReadDir(root)
	require.NoError(t, err)
	require.Empty(t, entries, "a rejected slot must leave no directory behind")
}

func TestStagingCreateRecordsSourceHost(t *testing.T) {
	st := newTestStaging(t.TempDir())

	slot, err := st.Create("tenant-1", "cpanel.example.test", time.Hour)
	require.NoError(t, err)
	require.Equal(t, "cpanel.example.test", slot.SourceHost,
		"the slot records where its archive came from, so an operator reading staging can tell")
}

func TestStagingSweepRemovesExpiredSlotsAndKeepsLiveOnes(t *testing.T) {
	root := t.TempDir()
	st := newTestStaging(root)

	stale, err := st.Create("tenant-1", "cpanel.example.test", -time.Minute)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(stale.ArchivePath(), []byte("expired"), 0o600))

	live, err := st.Create("tenant-2", "cpanel.example.test", time.Hour)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(live.ArchivePath(), []byte("current"), 0o600))

	require.NoError(t, st.Sweep())

	_, err = os.Stat(stale.Dir)
	require.True(t, os.IsNotExist(err), "a slot past its expiry must not keep another account's backup on disk")
	_, err = st.Get(stale.ID)
	require.Error(t, err)

	_, err = os.Stat(live.Dir)
	require.NoError(t, err, "a live slot must survive the sweep")
	_, err = st.Get(live.ID)
	require.NoError(t, err)
}

func TestStagingSweepRemovesDirectoriesTheMapLost(t *testing.T) {
	root := t.TempDir()

	// Slots are deliberately not persisted across an agent restart, so a
	// directory the map does not know about is one an earlier process left.
	orphan := filepath.Join(root, "0123456789abcdef0123456789abcdef")
	require.NoError(t, os.MkdirAll(orphan, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(orphan, testArchiveName), []byte("abandoned"), 0o600))

	st := newTestStaging(root)
	live, err := st.Create("tenant-1", "cpanel.example.test", time.Hour)
	require.NoError(t, err)

	require.NoError(t, st.Sweep())

	_, err = os.Stat(orphan)
	require.True(t, os.IsNotExist(err), "an agent restart must not strand another account's backup on disk")
	_, err = os.Stat(live.Dir)
	require.NoError(t, err)
}

func TestStagingSweepToleratesMissingRoot(t *testing.T) {
	st := newTestStaging(filepath.Join(t.TempDir(), "never-created"))

	require.NoError(t, st.Sweep(),
		"a node that has never staged anything has no staging root, which is not a failure")
}

func TestRunSweeperReclaimsBeforeTheFirstTick(t *testing.T) {
	root := t.TempDir()
	orphan := filepath.Join(root, "0123456789abcdef0123456789abcdef")
	require.NoError(t, os.MkdirAll(orphan, 0o700))

	st := newTestStaging(root)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		// An interval far longer than the test: only the sweep on entry can
		// remove the orphan, which is what an agent restart depends on.
		st.RunSweeper(ctx, time.Hour, slog.Default())
	}()

	require.Eventually(t, func() bool {
		_, err := os.Stat(orphan)
		return os.IsNotExist(err)
	}, 5*time.Second, 10*time.Millisecond)

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the sweeper did not stop when its context was cancelled")
	}
}

// expireNow moves a slot's expiry into the past without waiting for a real
// TTL to lapse, so the expiry behaviour is exercised deterministically rather
// than by sleeping past a short-lived slot.
func expireNow(slot *Slot) {
	slot.mu.Lock()
	slot.expiresAt = time.Now().Add(-time.Minute)
	slot.mu.Unlock()
}

// TestStagingGetRejectsAnExpiredSlot: the sweeper deletes an expired slot's
// directory, so handing the slot out anyway means every later os.Open of the
// archive -- one per document root, database and mailbox -- fails on a file
// that is no longer there, instead of the call saying plainly that the staged
// archive is gone.
func TestStagingGetRejectsAnExpiredSlot(t *testing.T) {
	st := newTestStaging(t.TempDir())
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	expireNow(slot)

	_, err = st.Get(slot.ID)
	require.Error(t, err)
	require.Equal(t, codes.FailedPrecondition, status.Code(err),
		"an expired slot is a different recovery from an unknown one")

	_, _, err = st.Acquire(slot.ID)
	require.Error(t, err)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
}

// TestStagingSweepKeepsASlotAnRPCHolds: with a 48-hour TTL and an
// operator-paced review phase, a slot lapsing while an apply is running is
// ordinary rather than exceptional. The sweep has to know the difference
// between an abandoned slot and one a call still has open.
func TestStagingSweepKeepsASlotAnRPCHolds(t *testing.T) {
	st := newTestStaging(t.TempDir())
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)

	_, release, err := st.Acquire(slot.ID)
	require.NoError(t, err)
	expireNow(slot)

	require.NoError(t, st.Sweep())
	_, err = os.Stat(slot.Dir)
	require.NoError(t, err, "the sweeper must not delete an archive an RPC still has open")

	release()
	expireNow(slot)
	require.NoError(t, st.Sweep())
	_, err = os.Stat(slot.Dir)
	require.True(t, os.IsNotExist(err), "once the call is over the slot is reclaimable again")
}

// expireSoon leaves a slot live but close to lapsing, which is what a slot
// looks like when an RPC arrives late in a 48-hour window.
func expireSoon(slot *Slot) {
	slot.mu.Lock()
	slot.expiresAt = time.Now().Add(time.Minute)
	slot.mu.Unlock()
}

// TestStagingAcquireRenewsTheSlot: an RPC touching a slot is evidence the job
// that owns it is alive, so the TTL runs from the last call rather than from
// when the slot was opened. Without that, a slot opened before an
// operator-paced review lapses in the middle of the apply that follows it.
func TestStagingAcquireRenewsTheSlot(t *testing.T) {
	st := newTestStaging(t.TempDir())
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)

	other, err := st.Create("tenant-2", "", time.Hour)
	require.NoError(t, err)
	otherBefore := other.ExpiresAt()

	expireSoon(slot)
	nearly := slot.ExpiresAt()

	_, release, err := st.Acquire(slot.ID)
	require.NoError(t, err)
	require.True(t, slot.ExpiresAt().After(nearly), "taking a slot renews it")

	expireSoon(slot)
	nearly = slot.ExpiresAt()
	release()
	require.True(t, slot.ExpiresAt().After(nearly), "releasing a slot renews it again")

	require.Equal(t, otherBefore, other.ExpiresAt(), "another job's slot is untouched")
}

// TestStagingAcquireRefusesASecondConcurrentCall: two RPCs on one slot operate
// on the same archive file, and there is no safe interleaving -- concurrent
// uploads race on stat-then-WriteAt, and a failed upload's discard races
// whatever is reading. The second caller is refused rather than queued behind
// a call that can run for hours.
func TestStagingAcquireRefusesASecondConcurrentCall(t *testing.T) {
	st := newTestStaging(t.TempDir())
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)

	_, release, err := st.Acquire(slot.ID)
	require.NoError(t, err)

	_, _, err = st.Acquire(slot.ID)
	require.Error(t, err)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))

	// A status poll is deliberately not exclusive: the panel reads this while
	// a fetch or an upload is running.
	_, err = st.Get(slot.ID)
	require.NoError(t, err)

	release()
	_, release, err = st.Acquire(slot.ID)
	require.NoError(t, err)
	release()
}

// TestStagingSweepLeavesUnrecognisedEntriesAlone: the sweep runs as root on an
// hourly timer and removes what it does not recognise. A mistyped
// staging root would otherwise make it a recursive delete of whatever
// directory the typo named.
func TestStagingSweepLeavesUnrecognisedEntriesAlone(t *testing.T) {
	root := t.TempDir()
	keep := []string{
		filepath.Join(root, "etc"),
		filepath.Join(root, "0123456789abcdef0123456789abcdeg"), // not hex
		filepath.Join(root, "0123456789abcdef"),                 // too short
	}
	for _, dir := range keep {
		require.NoError(t, os.MkdirAll(dir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "passwd"), []byte("root:x:0:0"), 0o600))
	}
	stray := filepath.Join(root, "notes.txt")
	require.NoError(t, os.WriteFile(stray, []byte("operator notes"), 0o600))

	st := newTestStaging(root)
	require.NoError(t, st.Sweep())

	for _, dir := range append(keep, stray) {
		_, err := os.Stat(dir)
		require.NoError(t, err, "%s is not a staging slot and must be left alone", dir)
	}
}

// TestStagingRootStatusReportsFreeSpaceWithoutASlot: a job asks how much room
// the node has before it commits to a multi-gigabyte transfer, and at that
// point it has staged nothing, so there is no slot to ask about.
func TestStagingRootStatusReportsFreeSpaceWithoutASlot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "never-created")
	st := newTestStaging(root)

	resp, err := st.RootStatus()
	require.NoError(t, err)
	require.False(t, resp.ArchivePresent)
	require.Greater(t, resp.FreeBytes, uint64(0))

	info, err := os.Stat(root)
	require.NoError(t, err)
	require.True(t, info.IsDir())
}

// TestTransferCeilingRefusesMoreThanStagingCanSpare: staging shares a
// filesystem with everything else the node serves, so an archive allowed to
// fill it takes every tenant on the node down. A job asking for more than fits
// is refused before the transfer starts.
func TestTransferCeilingRefusesMoreThanStagingCanSpare(t *testing.T) {
	available, err := availableBytes(t.TempDir())
	require.NoError(t, err)
	require.Greater(t, available, uint64(0))

	ceiling, err := transferCeiling(available, 0, 0)
	require.NoError(t, err)
	require.Equal(t, available, ceiling, "a job that declares no ceiling still gets one")

	_, err = transferCeiling(available, 0, math.MaxUint64)
	require.Error(t, err)
	require.Equal(t, codes.ResourceExhausted, status.Code(err))

	ceiling, err = transferCeiling(available, 0, 4096)
	require.NoError(t, err)
	require.Equal(t, uint64(4096), ceiling, "a ceiling the node can hold is honoured as given")
}

// TestTransferCeilingCreditsWhatIsAlreadyStaged is the regression pin for a
// resumed upload of a large archive.
//
// max_bytes bounds the finished archive and the chunk check compares it against
// an absolute end offset, so the free-space term has to be a total too. The
// bytes a resume has already written are no longer free, so a ceiling built
// from free space alone lands below the offset the resume must start at, and
// every retry is refused identically -- as ResourceExhausted, which the runner
// contract reads as "does not fit", failing the job.
//
// The numbers are the reproduction from the branch review: a 20 GiB archive on
// a filesystem that started with 25 GiB free, 12 GiB of it already staged.
// available is what is left at the moment the resume arrives -- the staged
// bytes are gone from Bavail by then, which is exactly the trap -- and it is
// passed in rather than measured, so the bound is exercised without depending
// on the test machine's real free space.
func TestTransferCeilingCreditsWhatIsAlreadyStaged(t *testing.T) {
	const (
		gib      = uint64(1) << 30
		archive  = 20 * gib
		existing = 12 * gib
		// 25 GiB free at the start, less the 12 GiB the interrupted stream
		// already wrote, less the node's reserve.
		available = 25*gib - existing - stagingHeadroomBytes
	)

	t.Run("no declared ceiling", func(t *testing.T) {
		ceiling, err := transferCeiling(available, existing, 0)
		require.NoError(t, err)
		require.GreaterOrEqual(t, ceiling, archive,
			"the resume must be allowed to reach the end of the archive it is finishing")
	})

	t.Run("declared ceiling", func(t *testing.T) {
		ceiling, err := transferCeiling(available, existing, archive)
		require.NoError(t, err)
		require.Equal(t, archive, ceiling)
	})

	t.Run("genuinely too large is still refused", func(t *testing.T) {
		// Nothing staged yet and far less room than the archive needs: the
		// credit must not turn the bound into a rubber stamp.
		_, err := transferCeiling(4*gib, 0, archive)
		require.Error(t, err)
		require.Equal(t, codes.ResourceExhausted, status.Code(err))
	})
}

// TestSpareLeavesTheHeadroomOutOfReportedFreeSpace pins the arithmetic behind
// both the reported number and the enforced one, including the clamp that keeps
// a nearly-full filesystem from reporting a wrapped enormous value.
func TestSpareLeavesTheHeadroomOutOfReportedFreeSpace(t *testing.T) {
	for _, tc := range []struct {
		name string
		free uint64
		want uint64
	}{
		{name: "well above the reserve", free: 2 * stagingHeadroomBytes, want: stagingHeadroomBytes},
		{name: "one byte above the reserve", free: stagingHeadroomBytes + 1, want: 1},
		{name: "exactly the reserve", free: stagingHeadroomBytes, want: 0},
		{name: "below the reserve", free: stagingHeadroomBytes / 2, want: 0},
		{name: "empty", free: 0, want: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, spare(tc.free))
		})
	}
}

// TestStagingStatusReportsWhatATransferWillBeGranted: spec 4.1 has the panel
// make its fit decision from GetStagingStatus, so the number reported and the
// number the transfer checks honour have to be the same one. Reporting raw
// Bavail while enforcing Bavail-minus-reserve is how an archive sized between
// them passes validating and then fails at StageArchive.
func TestStagingStatusReportsWhatATransferWillBeGranted(t *testing.T) {
	st := newTestStaging(t.TempDir())

	resp, err := st.RootStatus()
	require.NoError(t, err)
	granted, err := st.rootAvailableBytes()
	require.NoError(t, err)

	// Not exact equality: the two statfs calls are moments apart on a live
	// filesystem. The reserve is a gigabyte, so any real drift is far below it.
	require.InDelta(t, float64(granted), float64(resp.FreeBytes), float64(64<<20),
		"the free space the panel sizes its decision on must be the space a transfer is actually granted")

	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	slotResp, err := slot.Status()
	require.NoError(t, err)
	require.InDelta(t, float64(granted), float64(slotResp.FreeBytes), float64(64<<20),
		"a slot reports the same spare space the staging area does")
}

func TestStagedArchiveSizeReportsAResumePoint(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, testArchiveName)

	size, err := stagedArchiveSize(path)
	require.NoError(t, err)
	require.Zero(t, size, "a slot with no archive yet is every first chunk, not an error")

	require.NoError(t, os.WriteFile(path, []byte("hello world"), 0o600))
	size, err = stagedArchiveSize(path)
	require.NoError(t, err)
	require.Equal(t, uint64(11), size)
}

// TestSlotArchivePathUsesTheCallersName: two services stage into the same
// code with different archive names, and each must find its own file.
func TestSlotArchivePathUsesTheCallersName(t *testing.T) {
	st := New(t.TempDir(), "site.bin")
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(slot.Dir, "site.bin"), slot.ArchivePath())

	require.NoError(t, os.WriteFile(slot.ArchivePath(), []byte("abc"), 0o600))
	got, err := slot.Status()
	require.NoError(t, err)
	require.True(t, got.ArchivePresent)
	require.Equal(t, uint64(3), got.ArchiveBytes)
}

// TestTwoRootsDoNotSweepEachOther: migration and static sites each keep their
// own root. A sweep, which after a restart removes every slot directory its
// map does not know, must only ever look inside its own root.
func TestTwoRootsDoNotSweepEachOther(t *testing.T) {
	base := t.TempDir()
	migrations, sites := filepath.Join(base, "migrations"), filepath.Join(base, "static-uploads")
	a := New(migrations, "archive.tar.gz")
	b := New(sites, "upload.bin")

	slotA, err := a.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	slotB, err := b.Create("tenant-2", "", time.Hour)
	require.NoError(t, err)
	expiredB, err := b.Create("tenant-2", "", time.Hour)
	require.NoError(t, err)
	expireNow(expiredB)

	// A fresh process for one root knows none of the slots on disk.
	restartedA := New(migrations, "archive.tar.gz")
	require.NoError(t, restartedA.Sweep())
	require.NoDirExists(t, slotA.Dir, "a restart's orphans in its own root are reclaimed")
	require.DirExists(t, slotB.Dir, "another root's live slot is not an orphan of this one")
	require.DirExists(t, expiredB.Dir, "another root's expired slot is that root's to reclaim")

	slotA, err = a.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	require.NoError(t, b.Sweep())
	require.DirExists(t, slotA.Dir)
	require.DirExists(t, slotB.Dir)
	require.NoDirExists(t, expiredB.Dir)
	_, err = b.Get(slotB.ID)
	require.NoError(t, err)
}

// TestRefusalsAreDistinguishable: each service maps a refusal to what its own
// caller understands, so a refusal has to say which one it is without anybody
// matching on text. The gRPC code and message are what migration has always
// put on the wire.
func TestRefusalsAreDistinguishable(t *testing.T) {
	st := newTestStaging(t.TempDir())

	expired, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	expireNow(expired)

	held, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	_, release, err := st.Acquire(held.ID)
	require.NoError(t, err)
	defer release()

	removing, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	st.removeAll = func(string) error { return os.ErrPermission }
	require.Error(t, st.DiscardFor(removing.ID, "tenant-1"))
	st.removeAll = os.RemoveAll

	acquire := func(id string) error {
		_, rel, acquireErr := st.Acquire(id)
		if rel != nil {
			rel()
		}
		return acquireErr
	}
	_, createErr := st.Create("", "", time.Hour)
	_, noRoom := transferCeiling(0, 0, 1)
	receive := func(chunks ...Chunk) error {
		_, _, _, receiveErr := st.Receive(time.Hour, func() (Chunk, error) {
			if len(chunks) == 0 {
				return Chunk{}, io.EOF
			}
			next := chunks[0]
			chunks = chunks[1:]
			return next, nil
		})
		return receiveErr
	}

	for _, tc := range []struct {
		name string
		err  error
		kind error
		code codes.Code
		text string
	}{
		{"unknown", acquire("0123456789abcdef0123456789abcdef"), ErrUnknownSlot, codes.NotFound, "unknown staging id"},
		{"expired", acquire(expired.ID), ErrSlotExpired, codes.FailedPrecondition, "expired"},
		{"held", acquire(held.ID), ErrSlotBusy, codes.FailedPrecondition, "already in use by another call"},
		{"discard held", st.DiscardFor(held.ID, "tenant-1"), ErrSlotBusy, codes.FailedPrecondition, "in use by another call"},
		{"pending removal", acquire(removing.ID), ErrSlotRemoving, codes.FailedPrecondition, "pending removal"},
		{"another tenant", st.DiscardFor(expired.ID, "tenant-2"), ErrWrongTenant, codes.PermissionDenied, "was not opened for tenant"},
		{"no tenant", createErr, ErrNoTenant, codes.InvalidArgument, "needs a tenant id"},
		{"no room", noRoom, ErrNoRoom, codes.ResourceExhausted, "does not fit"},
		{"bad offset", receive(Chunk{TenantID: "tenant-1", Offset: 5, Data: []byte("x")}), ErrBadOffset, codes.InvalidArgument, "past the end"},
		{"no chunks", receive(), ErrNoChunks, codes.InvalidArgument, "carried no chunks"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Error(t, tc.err)
			assert.True(t, errors.Is(tc.err, tc.kind), "%v is not %v", tc.err, tc.kind)
			assert.Equal(t, tc.code, status.Code(tc.err))
			assert.Contains(t, tc.err.Error(), tc.text)
			for _, other := range []error{ErrUnknownSlot, ErrSlotExpired, ErrSlotBusy, ErrSlotRemoving, ErrWrongTenant, ErrNoTenant, ErrNoRoom, ErrBadOffset, ErrNoChunks} {
				if other != tc.kind {
					assert.False(t, errors.Is(tc.err, other), "%v must not also be %v", tc.err, other)
				}
			}
		})
	}
}
