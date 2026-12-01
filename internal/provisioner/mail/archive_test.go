package mail

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"math"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

func TestExportMailboxArchiveIncludesRelativeMaildirFiles(t *testing.T) {
	dataDir := t.TempDir()
	tenantHome := t.TempDir()
	legacyVmailHome := t.TempDir()
	writeTestDovecotAggregate(t, dataDir, tenantHome, "Alice@Example.com")
	p := NewProvisioner(nil, dataDir, testArchiveWorker(), WithVmailHome(legacyVmailHome))
	home := filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir")
	require.NoError(t, os.MkdirAll(filepath.Join(home, "cur"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(home, "cur", "message.eml"), []byte("Subject: hello\n\nbody\n"), 0o640))
	legacyHome := filepath.Join(legacyVmailHome, "example.com", "alice")
	require.NoError(t, os.MkdirAll(filepath.Join(legacyHome, "cur"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(legacyHome, "cur", "wrong.eml"), []byte("legacy"), 0o640))
	handMailboxToOwner(t, tenantHome)

	var out bytes.Buffer
	require.NoError(t, p.ExportMailboxArchive(context.Background(), "Alice@Example.com", &out))

	files := readMailboxArchive(t, out.Bytes())
	assert.Equal(t, "Subject: hello\n\nbody\n", files["cur/message.eml"])
	assert.NotContains(t, files, "cur/wrong.eml")
	for name := range files {
		assert.False(t, filepath.IsAbs(name), "archive entry must be relative: %s", name)
		assert.NotContains(t, name, "..")
	}
}

func TestExportMailboxArchiveHandlesNeverDeliveredMailbox(t *testing.T) {
	dataDir := t.TempDir()
	writeTestDovecotAggregate(t, dataDir, t.TempDir(), "alice@example.com")
	p := NewProvisioner(nil, dataDir, testArchiveWorker(), WithVmailHome(t.TempDir()))

	var out bytes.Buffer
	require.NoError(t, p.ExportMailboxArchive(context.Background(), "alice@example.com", &out))

	files := readMailboxArchive(t, out.Bytes())
	assert.Contains(t, files, "cur/")
	assert.Contains(t, files, "new/")
	assert.Contains(t, files, "tmp/")
}

func TestImportMailboxArchiveWritesMaildirFilesAndCreatesBaseDirs(t *testing.T) {
	dataDir := t.TempDir()
	tenantHome := t.TempDir()
	legacyVmailHome := t.TempDir()
	writeTestDovecotAggregate(t, dataDir, tenantHome, "alice@example.com")
	p := NewProvisioner(nil, dataDir, testArchiveWorker(), WithVmailHome(legacyVmailHome))
	archive := makeMailboxArchive(t, map[string]string{
		"cur/message.eml": "Subject: imported\n\nbody\n",
	})

	require.NoError(t, p.ImportMailboxArchive(context.Background(), "alice@example.com", bytes.NewReader(archive)))

	home := filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir")
	body, err := os.ReadFile(filepath.Join(home, "cur", "message.eml"))
	require.NoError(t, err)
	assert.Equal(t, "Subject: imported\n\nbody\n", string(body))
	for _, dir := range []string{"cur", "new", "tmp"} {
		info, err := os.Stat(filepath.Join(home, dir))
		require.NoError(t, err)
		assert.True(t, info.IsDir())
	}
	require.NoFileExists(t, filepath.Join(legacyVmailHome, "example.com", "alice", "cur", "message.eml"))
}

func TestImportMailboxArchiveRejectsUnprovisionedMailbox(t *testing.T) {
	p := NewProvisioner(nil, t.TempDir(), testArchiveWorker(), WithVmailHome(t.TempDir()))
	archive := makeMailboxArchive(t, map[string]string{
		"cur/message.eml": "Subject: imported\n\nbody\n",
	})

	err := p.ImportMailboxArchive(context.Background(), "alice@example.com", bytes.NewReader(archive))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is not provisioned")
}

func TestImportMailboxArchiveRejectsTraversal(t *testing.T) {
	dataDir := t.TempDir()
	writeTestDovecotAggregate(t, dataDir, t.TempDir(), "alice@example.com")
	p := NewProvisioner(nil, dataDir, testArchiveWorker(), WithVmailHome(t.TempDir()))
	for _, name := range []string{"../escape", "cur/../../escape", "a/../.."} {
		archive := makeMailboxArchive(t, map[string]string{name: "owned"})

		err := p.ImportMailboxArchive(context.Background(), "alice@example.com", bytes.NewReader(archive))
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "unsafe archive path", name)
	}
}

func TestImportMailboxArchiveRejectsExistingSymlinkTarget(t *testing.T) {
	dataDir := t.TempDir()
	tenantHome := t.TempDir()
	writeTestDovecotAggregate(t, dataDir, tenantHome, "alice@example.com")
	p := NewProvisioner(nil, dataDir, testArchiveWorker(), WithVmailHome(t.TempDir()))
	home := filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir")
	require.NoError(t, os.MkdirAll(filepath.Join(home, "cur"), 0o700))
	outside := filepath.Join(t.TempDir(), "outside.eml")
	require.NoError(t, os.WriteFile(outside, []byte("original"), 0o600))
	require.NoError(t, os.Symlink(outside, filepath.Join(home, "cur", "message.eml")))
	archive := makeMailboxArchive(t, map[string]string{
		"cur/message.eml": "Subject: imported\n\nbody\n",
	})

	err := p.ImportMailboxArchive(context.Background(), "alice@example.com", bytes.NewReader(archive))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsafe symlink path")
	body, readErr := os.ReadFile(outside)
	require.NoError(t, readErr)
	assert.Equal(t, "original", string(body))
}

// testMailboxOwner is the uid/gid the test mailboxes are recorded under.
// The agent only reads or cleans a Maildir owned by its mailbox uid, so an
// unprivileged run records its own identity and the fixtures it creates
// already carry the right owner. A root run (the Linux container) records
// 1001 and hands fixtures over with handMailboxToOwner.
func testMailboxOwner() (int, int) {
	if os.Geteuid() == 0 {
		return 1001, 1001
	}
	return os.Getuid(), os.Getgid()
}

// handMailboxToOwner gives every entry below tenantHome/Maildir to the test
// mailbox owner, as Dovecot delivery and import leave it in production. Only
// root can do that; an unprivileged run already owns its fixtures.
func handMailboxToOwner(t *testing.T, tenantHome string) {
	t.Helper()
	if os.Geteuid() != 0 {
		return
	}
	uid, gid := testMailboxOwner()
	require.NoError(t, filepath.WalkDir(filepath.Join(tenantHome, "Maildir"), func(path string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(path, uid, gid)
	}))
}

func writeTestDovecotAggregate(t *testing.T, dataDir, tenantHome, address string) {
	t.Helper()
	uid, gid := testMailboxOwner()
	writeTestDovecotAggregateAs(t, dataDir, tenantHome, address, uid, gid)
}

func writeTestDovecotAggregateAs(t *testing.T, dataDir, tenantHome, address string, uid, gid int) {
	t.Helper()
	td := t.TempDir()
	require.NoError(t, wroteErr(writeDovecotPasswd(td, []provisioner.EmailInfo{{
		Address:      address,
		PasswordHash: "{BLF-CRYPT}$2y$10$abcdefghijklmnopqrstuu",
	}}, uid, gid, tenantHome)))
	body, err := os.ReadFile(filepath.Join(td, dovecotPasswdFile))
	require.NoError(t, err)
	require.NoError(t, wroteErr(atomicWriteFile(filepath.Join(dataDir, "passwd"), body, 0o640)))
}

func makeMailboxArchive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: name,
			Mode: 0o600,
			Size: int64(len(body)),
		}))
		_, err := tw.Write([]byte(body))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return out.Bytes()
}

func readMailboxArchive(t *testing.T, data []byte) map[string]string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(data))
	require.NoError(t, err)
	defer gz.Close() //nolint:errcheck
	tr := tar.NewReader(gz)
	out := map[string]string{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		if hdr.Typeflag == tar.TypeDir {
			out[hdr.Name] = ""
			continue
		}
		body, err := io.ReadAll(tr)
		require.NoError(t, err)
		out[hdr.Name] = string(body)
	}
	return out
}

func TestExportMailboxArchiveRefusesSymlinkedMailboxPath(t *testing.T) {
	for _, tc := range []struct {
		name   string
		link   []string
		secret string
	}{
		{name: "mailbox home", link: []string{"Maildir", "example.com", "alice"}, secret: "Maildir/cur/secret.eml"},
		{name: "maildir", link: []string{"Maildir", "example.com", "alice", "Maildir"}, secret: "cur/secret.eml"},
		{name: "tenant Maildir root", link: []string{"Maildir"}, secret: "example.com/alice/Maildir/cur/secret.eml"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			tenantHome := t.TempDir()
			writeTestDovecotAggregate(t, dataDir, tenantHome, "alice@example.com")
			outside := newOutsideTree(t, map[string]string{tc.secret: "another mailbox's mail"})
			plantSymlink(t, tenantHome, tc.link, outside)
			before := snapshotTree(t, outside)
			p := NewProvisioner(nil, dataDir, testArchiveWorker(), WithVmailHome(t.TempDir()))

			var out bytes.Buffer
			err := p.ExportMailboxArchive(context.Background(), "alice@example.com", &out)

			assert.ErrorContains(t, err, "unsafe symlink path")
			assert.NotContains(t, out.String(), "another mailbox's mail")
			assert.Equal(t, before, snapshotTree(t, outside))
		})
	}
}

func TestExportMailboxArchiveSkipsSymlinkEntries(t *testing.T) {
	dataDir := t.TempDir()
	tenantHome := t.TempDir()
	writeTestDovecotAggregate(t, dataDir, tenantHome, "alice@example.com")
	home := filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir")
	require.NoError(t, os.MkdirAll(filepath.Join(home, "cur"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(home, "cur", "message.eml"), []byte("mine"), 0o600))
	outside := newOutsideTree(t, map[string]string{"secret": "not mine"})
	require.NoError(t, os.Symlink(filepath.Join(outside, "secret"), filepath.Join(home, "cur", "link.eml")))
	require.NoError(t, os.Symlink(outside, filepath.Join(home, ".Linked")))
	handMailboxToOwner(t, tenantHome)
	p := NewProvisioner(nil, dataDir, testArchiveWorker(), WithVmailHome(t.TempDir()))

	var out bytes.Buffer
	require.NoError(t, p.ExportMailboxArchive(context.Background(), "alice@example.com", &out))

	files := readMailboxArchive(t, out.Bytes())
	assert.Equal(t, "mine", files["cur/message.eml"])
	assert.NotContains(t, files, "cur/link.eml")
	assert.NotContains(t, files, ".Linked/")
	assert.NotContains(t, out.String(), "not mine")
}

func TestExportMailboxArchiveRefusesMaildirOwnedByAnotherUID(t *testing.T) {
	dataDir := t.TempDir()
	tenantHome := t.TempDir()
	uid, gid := testMailboxOwner()
	writeTestDovecotAggregateAs(t, dataDir, tenantHome, "alice@example.com", uid+1, gid)
	home := filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir")
	require.NoError(t, os.MkdirAll(filepath.Join(home, "cur"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(home, "cur", "message.eml"), []byte("someone else's"), 0o600))
	handMailboxToOwner(t, tenantHome)
	p := NewProvisioner(nil, dataDir, testArchiveWorker(), WithVmailHome(t.TempDir()))

	var out bytes.Buffer
	err := p.ExportMailboxArchive(context.Background(), "alice@example.com", &out)

	assert.ErrorContains(t, err, "is owned by uid")
	assert.NotContains(t, out.String(), "someone else's")
}

func TestImportMailboxArchiveRefusesSymlinkedMailboxPath(t *testing.T) {
	for _, tc := range []struct {
		name string
		link []string
	}{
		{name: "tenant Maildir root", link: []string{"Maildir"}},
		{name: "domain dir", link: []string{"Maildir", "example.com"}},
		{name: "mailbox home", link: []string{"Maildir", "example.com", "alice"}},
		{name: "maildir", link: []string{"Maildir", "example.com", "alice", "Maildir"}},
		{name: "cur", link: []string{"Maildir", "example.com", "alice", "Maildir", "cur"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			tenantHome := t.TempDir()
			writeTestDovecotAggregate(t, dataDir, tenantHome, "alice@example.com")
			outside := newOutsideTree(t, map[string]string{"keep": "outside"})
			plantSymlink(t, tenantHome, tc.link, outside)
			before := snapshotTree(t, outside)
			p := NewProvisioner(nil, dataDir, testArchiveWorker(), WithVmailHome(t.TempDir()))
			archive := makeMailboxArchive(t, map[string]string{"cur/message.eml": "Subject: imported\n\nbody\n"})

			err := p.ImportMailboxArchive(context.Background(), "alice@example.com", bytes.NewReader(archive))

			assert.ErrorContains(t, err, "unsafe symlink path")
			assert.Equal(t, before, snapshotTree(t, outside))
		})
	}
}

func TestImportMailboxArchiveNeverChownsThroughSymlinkEntries(t *testing.T) {
	dataDir := t.TempDir()
	tenantHome := t.TempDir()
	writeTestDovecotAggregateAs(t, dataDir, tenantHome, "alice@example.com", 1001, 1001)
	home := filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir")
	require.NoError(t, os.MkdirAll(filepath.Join(home, "cur"), 0o700))
	outside := newOutsideTree(t, map[string]string{"secret": "outside", "dir/file": "outside"})
	require.NoError(t, os.Symlink(filepath.Join(outside, "secret"), filepath.Join(home, "cur", "link.eml")))
	require.NoError(t, os.Symlink(filepath.Join(outside, "dir"), filepath.Join(home, ".Linked")))
	before := snapshotTree(t, outside)
	p := NewProvisioner(nil, dataDir, testArchiveWorker(), WithVmailHome(t.TempDir()))
	archive := makeMailboxArchive(t, map[string]string{"new/message.eml": "Subject: imported\n\nbody\n"})

	require.NoError(t, p.ImportMailboxArchive(context.Background(), "alice@example.com", bytes.NewReader(archive)))

	assert.Equal(t, before, snapshotTree(t, outside))
	body, err := os.ReadFile(filepath.Join(home, "new", "message.eml"))
	require.NoError(t, err)
	assert.Equal(t, "Subject: imported\n\nbody\n", string(body))
}

func TestImportMailboxArchiveLeavesForeignHardLinkUntouched(t *testing.T) {
	dataDir := t.TempDir()
	tenantHome := t.TempDir()
	// The mailbox belongs to 1001; the test process (or root) owns the file
	// the tenant hard-linked into its Maildir.
	writeTestDovecotAggregateAs(t, dataDir, tenantHome, "alice@example.com", 1001, 1001)
	home := filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir")
	require.NoError(t, os.MkdirAll(filepath.Join(home, "cur"), 0o700))
	outside := newOutsideTree(t, map[string]string{"secret": "outside"})
	require.NoError(t, os.Link(filepath.Join(outside, "secret"), filepath.Join(home, "cur", "linked.eml")))
	before := snapshotTree(t, outside)
	p := NewProvisioner(nil, dataDir, testArchiveWorker(), WithVmailHome(t.TempDir()))
	archive := makeMailboxArchive(t, map[string]string{"new/message.eml": "Subject: imported\n\nbody\n"})

	err := p.ImportMailboxArchive(context.Background(), "alice@example.com", bytes.NewReader(archive))

	require.NoError(t, err, "unrelated files need no ownership sweep")
	assert.Equal(t, before, snapshotTree(t, outside))
}

func TestImportMailboxArchiveHandsMailboxPathToOwner(t *testing.T) {
	dataDir := t.TempDir()
	tenantHome := t.TempDir()
	writeTestDovecotAggregateAs(t, dataDir, tenantHome, "alice@example.com", 1001, 1001)
	p := NewProvisioner(nil, dataDir, testArchiveWorker(), WithVmailHome(t.TempDir()))
	archive := makeMailboxArchive(t, map[string]string{".Sent/cur/message.eml": "Subject: imported\n\nbody\n"})

	require.NoError(t, p.ImportMailboxArchive(context.Background(), "alice@example.com", bytes.NewReader(archive)))

	wantUID, wantGID := expectedTenantOwner(1001, 1001)
	for _, rel := range []string{
		"Maildir",
		"Maildir/example.com",
		"Maildir/example.com/alice",
		"Maildir/example.com/alice/Maildir",
		"Maildir/example.com/alice/Maildir/cur",
		"Maildir/example.com/alice/Maildir/new",
		"Maildir/example.com/alice/Maildir/tmp",
		"Maildir/example.com/alice/Maildir/.Sent",
		"Maildir/example.com/alice/Maildir/.Sent/cur",
		"Maildir/example.com/alice/Maildir/.Sent/cur/message.eml",
	} {
		info, err := os.Lstat(filepath.Join(tenantHome, filepath.FromSlash(rel)))
		require.NoError(t, err, rel)
		st, ok := info.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		assert.Equal(t, wantUID, st.Uid, rel)
		assert.Equal(t, wantGID, st.Gid, rel)
	}
}

func TestForeignHardLinkNeedsAnotherOwnerAndAnotherName(t *testing.T) {
	regular := func(uid int, nlink uint64) tenantfs.Info {
		return tenantfs.Info{Mode: 0o600, UID: uid, Nlink: nlink}
	}
	assert.True(t, foreignHardLink(regular(0, 2), 1001))
	assert.False(t, foreignHardLink(regular(1001, 2), 1001), "the mailbox's own hard links are its data")
	assert.False(t, foreignHardLink(regular(0, 1), 1001), "a single name cannot point outside the tree")
	assert.False(t, foreignHardLink(tenantfs.Info{Mode: os.ModeDir | 0o700, UID: 0, Nlink: 3}, 1001), "directory link counts are subdirectories")
}

// A migration imports a Maildir for one tenant. The mailbox the address names
// must live in that tenant's home and belong to its uid and gid; another
// tenant's mailbox is refused before anything is opened or written.
func TestImportTenantMailboxArchiveRefusesAnotherTenantsMailbox(t *testing.T) {
	dataDir := t.TempDir()
	aliceHome := t.TempDir()
	writeTestDovecotAggregate(t, dataDir, aliceHome, "alice@example.com")
	p := NewProvisioner(nil, dataDir, testArchiveWorker(), WithVmailHome(t.TempDir()))
	uid, gid := testMailboxOwner()
	archive := makeMailboxArchive(t, map[string]string{"cur/message.eml": "Subject: imported\n\nbody\n"})
	maildir := filepath.Join(aliceHome, "Maildir", "example.com", "alice")

	for _, owner := range []MailboxOwner{
		{Home: t.TempDir(), UID: uid, GID: gid},
		{Home: aliceHome, UID: uid + 1, GID: gid},
		{Home: aliceHome, UID: uid, GID: gid + 1},
	} {
		err := p.ImportTenantMailboxArchive(context.Background(), owner, "alice@example.com", bytes.NewReader(archive))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "does not belong")
		assert.NoDirExists(t, maildir, "a refused import must not touch the mailbox")
	}

	require.NoError(t, p.ImportTenantMailboxArchive(context.Background(), MailboxOwner{Home: aliceHome + "/", UID: uid, GID: gid}, "alice@example.com", bytes.NewReader(archive)))
	body, err := os.ReadFile(filepath.Join(maildir, "Maildir", "cur", "message.eml"))
	require.NoError(t, err)
	assert.Equal(t, "Subject: imported\n\nbody\n", string(body))
}

func TestImportTenantMailboxArchiveRefusesUnsafeOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires a root agent to exercise tenant ownership handoff")
	}
	floor, err := platform.HostTenantIDFloor()
	require.NoError(t, err)
	for _, tc := range []struct {
		name string
		uid  int
		gid  int
	}{
		{name: "system uid", uid: floor.UID - 1, gid: floor.GID},
		{name: "system gid", uid: floor.UID, gid: floor.GID - 1},
		{name: "no-change uid", uid: math.MaxUint32, gid: floor.GID},
		{name: "no-change gid", uid: floor.UID, gid: math.MaxUint32},
		{name: "wrapped root uid", uid: math.MaxUint32 + 1, gid: floor.GID},
		{name: "wrapped root gid", uid: floor.UID, gid: math.MaxUint32 + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir, home := t.TempDir(), t.TempDir()
			writeTestDovecotAggregateAs(t, dataDir, home, "alice@example.com", tc.uid, tc.gid)
			p := NewProvisioner(nil, dataDir, testArchiveWorker())
			archive := makeMailboxArchive(t, map[string]string{"cur/message.eml": "mail"})
			reader := bytes.NewReader(archive)

			err := p.ImportTenantMailboxArchive(context.Background(), MailboxOwner{
				Home: home, UID: tc.uid, GID: tc.gid,
			}, "alice@example.com", reader)

			assert.ErrorIs(t, err, platform.ErrUnsafeTenantIdentity,
				"matching the passwd row must not authorize a system or unrepresentable identity")
			assert.Equal(t, len(archive), reader.Len(), "refuse before reading the archive")
			assert.NoDirExists(t, filepath.Join(home, "Maildir"), "refuse before changing the tenant tree")
		})
	}
}
