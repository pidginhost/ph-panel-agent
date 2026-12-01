package mail

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestImportMailboxArchivePreservesUnrelatedEntries(t *testing.T) {
	for _, kind := range []string{"foreign file", "foreign hard link", "own hard link with another group", "foreign directory"} {
		t.Run(kind, func(t *testing.T) {
			if os.Geteuid() != 0 {
				t.Skip("requires root to exercise ownership changes")
			}
			dataDir, tenantHome := t.TempDir(), t.TempDir()
			writeTestDovecotAggregate(t, dataDir, tenantHome, "alice@example.com")
			home := filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir")
			require.NoError(t, os.MkdirAll(filepath.Join(home, "cur"), 0o700))
			handMailboxToOwner(t, tenantHome)
			outside := newOutsideTree(t, map[string]string{"keep": "unchanged"})
			dest := filepath.Join(home, "cur", "keep")
			switch kind {
			case "foreign file":
				require.NoError(t, os.Rename(filepath.Join(outside, "keep"), dest))
			case "foreign directory":
				dest = filepath.Join(home, ".Untouched")
				require.NoError(t, os.Rename(outside, dest))
			case "foreign hard link", "own hard link with another group":
				if kind == "own hard link with another group" {
					uid, gid := testMailboxOwner()
					require.NoError(t, os.Chown(filepath.Join(outside, "keep"), uid, gid+1))
				}
				require.NoError(t, os.Link(filepath.Join(outside, "keep"), dest))
			}
			before, err := os.Lstat(dest)
			require.NoError(t, err)
			archive := makeMailboxArchive(t, map[string]string{"new/imported": "new mail"})
			p := NewProvisioner(nil, dataDir, testArchiveWorker())

			require.NoError(t, p.ImportMailboxArchive(context.Background(), "alice@example.com", bytes.NewReader(archive)))

			after, err := os.Lstat(dest)
			require.NoError(t, err)
			assert.Equal(t, before.Sys(), after.Sys(), "unrelated inodes must not be chowned, even if their link count can change")
			body, err := os.ReadFile(filepath.Join(home, "new", "imported"))
			require.NoError(t, err)
			assert.Equal(t, "new mail", string(body))
		})
	}
}

func TestExportMailboxArchiveRefusesForeignEntries(t *testing.T) {
	for _, kind := range []string{"single link", "hard link", "directory"} {
		t.Run(kind, func(t *testing.T) {
			if os.Geteuid() != 0 {
				t.Skip("requires root to create foreign-owned mailbox entries")
			}
			dataDir, tenantHome := t.TempDir(), t.TempDir()
			writeTestDovecotAggregate(t, dataDir, tenantHome, "alice@example.com")
			home := filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir")
			require.NoError(t, os.MkdirAll(filepath.Join(home, "cur"), 0o700))
			handMailboxToOwner(t, tenantHome)
			outside := newOutsideTree(t, map[string]string{"secret": "private contents"})
			switch kind {
			case "single link":
				require.NoError(t, os.Rename(filepath.Join(outside, "secret"), filepath.Join(home, "cur", "secret")))
			case "hard link":
				require.NoError(t, os.Link(filepath.Join(outside, "secret"), filepath.Join(home, "cur", "secret")))
			case "directory":
				require.NoError(t, os.Rename(outside, filepath.Join(home, ".Foreign")))
			}
			p := NewProvisioner(nil, dataDir, testArchiveWorker())
			var out bytes.Buffer

			err := p.ExportMailboxArchive(context.Background(), "alice@example.com", &out)

			require.Error(t, err)
			files := readMailboxArchive(t, out.Bytes())
			assert.NotContains(t, files, "cur/secret")
			assert.NotContains(t, files, ".Foreign/")
			assert.NotContains(t, files, ".Foreign/secret")
		})
	}
}

func TestImportMailboxArchiveValidatesGzipTrailer(t *testing.T) {
	for _, kind := range []string{"checksum", "truncated trailer"} {
		t.Run(kind, func(t *testing.T) {
			dataDir, tenantHome := t.TempDir(), t.TempDir()
			writeTestDovecotAggregate(t, dataDir, tenantHome, "alice@example.com")
			archive := makeMailboxArchive(t, map[string]string{"cur/message": "mail"})
			if kind == "checksum" {
				archive[len(archive)-8] ^= 0xff
			} else {
				archive = archive[:len(archive)-4]
			}
			p := NewProvisioner(nil, dataDir, testArchiveWorker())

			err := p.ImportMailboxArchive(context.Background(), "alice@example.com", bytes.NewReader(archive))

			require.Error(t, err, "tar EOF is not proof of a complete gzip stream")
		})
	}
}

func TestImportMailboxArchiveBoundsTrailingPadding(t *testing.T) {
	for _, tc := range []struct {
		name    string
		padding int
		wantErr bool
	}{
		{name: "tar blocking padding", padding: 10 * 1024},
		{name: "excessive padding", padding: 2 * 1024 * 1024, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir, tenantHome := t.TempDir(), t.TempDir()
			writeTestDovecotAggregate(t, dataDir, tenantHome, "alice@example.com")
			original := makeMailboxArchive(t, map[string]string{"cur/message": "mail"})
			reader, err := gzip.NewReader(bytes.NewReader(original))
			require.NoError(t, err)
			var archive bytes.Buffer
			writer := gzip.NewWriter(&archive)
			_, err = io.Copy(writer, reader)
			require.NoError(t, err)
			require.NoError(t, reader.Close())
			_, err = writer.Write(make([]byte, tc.padding))
			require.NoError(t, err)
			require.NoError(t, writer.Close())
			p := NewProvisioner(nil, dataDir, testArchiveWorker())

			err = p.ImportMailboxArchive(context.Background(), "alice@example.com", &archive)

			if tc.wantErr {
				require.ErrorContains(t, err, "padding")
			} else {
				require.NoError(t, err)
			}
		})
	}
}
