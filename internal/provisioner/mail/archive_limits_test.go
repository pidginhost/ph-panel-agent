package mail

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// testArchiveWorker stands in for the file worker: it extracts in the test
// process, as ExtractMaildirArchive runs in the worker, on the Maildir the
// provisioner hands over. The privilege drop itself is tested with the real
// worker in internal/files.
func testArchiveWorker() Option {
	return WithArchiveWorker(func(ctx context.Context, maildir *os.File, _ string, uid, gid int, archive io.Reader, limits ArchiveLimits) error {
		dir, err := tenantfs.FromFile(maildir)
		if err != nil {
			return err
		}
		defer dir.Close() //nolint:errcheck
		return ExtractMaildirArchive(ctx, dir, uid, gid, archive, limits)
	})
}

// A few kilobytes of gzip can declare a terabyte entry or a flood of
// entries. The import stops at the tenant's budget, before it writes the
// entry that would pass it.
func TestImportArchiveEnforcesItsLimits(t *testing.T) {
	huge := func() []byte {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: "cur/huge.eml", Mode: 0o600, Size: 1 << 40, Typeflag: tar.TypeReg}))
		require.NoError(t, gz.Close())
		return buf.Bytes()
	}()
	small := makeMailboxArchive(t, map[string]string{"cur/1.eml": strings.Repeat("a", 10), "cur/2.eml": strings.Repeat("b", 10)})
	for _, tc := range []struct {
		name    string
		archive []byte
		limits  ArchiveLimits
		want    string
	}{
		{name: "within", archive: small, limits: ArchiveLimits{MaxBytes: 20, MaxEntries: 10}},
		{name: "bytes", archive: small, limits: ArchiveLimits{MaxBytes: 19, MaxEntries: 10}, want: "expands past 19 bytes"},
		{name: "entries", archive: small, limits: ArchiveLimits{MaxBytes: 1 << 20, MaxEntries: 1}, want: "more than 1 entries"},
		{name: "huge declared entry", archive: huge, limits: DefaultArchiveLimits, want: "expands past"},
		{name: "unset limits", archive: small, want: "limits are not set"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir, tenantHome := t.TempDir(), t.TempDir()
			writeTestDovecotAggregate(t, dataDir, tenantHome, "alice@example.com")
			m, err := NewProvisioner(nil, dataDir, testArchiveWorker()).OpenMailboxForImport("alice@example.com")
			require.NoError(t, err)
			defer m.Close() //nolint:errcheck
			err = m.ImportArchiveWithin(context.Background(), bytes.NewReader(tc.archive), tc.limits)
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
			assert.NoFileExists(t, tenantHome+"/Maildir/example.com/alice/Maildir/cur/huge.eml")
		})
	}
}

func TestArchiveLimitsForDerivesFromTheTenantQuota(t *testing.T) {
	assert.Equal(t, DefaultArchiveLimits, ArchiveLimitsFor(0, 0))
	assert.Equal(t, ArchiveLimits{MaxBytes: 5 << 30, MaxEntries: 1000}, ArchiveLimitsFor(5<<30, 1000))
	assert.Equal(t, DefaultArchiveLimits, ArchiveLimitsFor(1<<63, 1<<63), "values past int64 fall back")
}

// A root agent never writes an archive itself: VFS quota does not bind root.
// Without the worker the import is refused, and with it the worker gets
// the opened Maildir and the mailbox owner.
func TestRootImportGoesThroughTheArchiveWorker(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the worker hand-off applies to a root agent")
	}
	dataDir, tenantHome := t.TempDir(), t.TempDir()
	writeTestDovecotAggregateAs(t, dataDir, tenantHome, "alice@example.com", 2001, 2001)
	archive := makeMailboxArchive(t, map[string]string{"cur/1.eml": "x"})

	m, err := NewProvisioner(nil, dataDir).OpenMailboxForImport("alice@example.com")
	require.NoError(t, err)
	require.ErrorContains(t, m.ImportArchive(context.Background(), bytes.NewReader(archive)), "only through the archive worker")
	require.NoError(t, m.Close())

	var gotHome string
	var gotUID, gotGID int
	var sameDir bool
	worker := WithArchiveWorker(func(_ context.Context, maildir *os.File, home string, uid, gid int, _ io.Reader, limits ArchiveLimits) error {
		gotHome, gotUID, gotGID = home, uid, gid
		handed, err := maildir.Stat()
		require.NoError(t, err)
		want, err := os.Stat(tenantHome + "/Maildir/example.com/alice/Maildir")
		require.NoError(t, err)
		sameDir = os.SameFile(handed, want)
		assert.Equal(t, DefaultArchiveLimits, limits)
		return nil
	})
	m, err = NewProvisioner(nil, dataDir, worker).OpenMailboxForImport("alice@example.com")
	require.NoError(t, err)
	defer m.Close() //nolint:errcheck
	require.NoError(t, m.ImportArchive(context.Background(), bytes.NewReader(archive)))
	assert.Equal(t, tenantHome, gotHome)
	assert.Equal(t, 2001, gotUID)
	assert.Equal(t, 2001, gotGID)
	assert.True(t, sameDir, "the worker must get the Maildir the provisioner opened")
}
