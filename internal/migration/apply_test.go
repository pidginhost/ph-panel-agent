package migration

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/cpanelarchive"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/mail"
	"github.com/pidginhost/ph-panel-agent/internal/staging"
)

// testLogger is where a failed resource's verbose error goes when the test is
// not the one asserting on it. Discarding it keeps the failure path exercised
// without turning every run into a wall of expected error text.
func testLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

// localDocrootExtractor runs the same extraction the privilege-dropped file
// worker runs, in this process. The privilege drop itself is covered in
// internal/files; what the apply-path tests need is the extraction's own
// refusals reaching the progress stream.
type localDocrootExtractor struct{}

func (localDocrootExtractor) ExtractDocroot(_ context.Context, tenant Tenant, archive io.Reader, prefix, destRel string) (int, error) {
	home, err := os.OpenRoot(tenant.Home)
	if err != nil {
		return 0, err
	}
	defer home.Close() //nolint:errcheck
	return cpanelarchive.ExtractDocroot(home, archive, prefix, destRel)
}

// rawTarGz builds an archive from headers the tarEntry-based buildArchive
// helper cannot express (non-regular typeflags, arbitrary mode bits).
func rawTarGz(t *testing.T, entries []*tar.Header, bodies []string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for i, hdr := range entries {
		hdr.Size = int64(len(bodies[i]))
		require.NoError(t, tw.WriteHeader(hdr))
		if bodies[i] != "" {
			_, err := tw.Write([]byte(bodies[i]))
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

func TestOpenArchiveEntryStreamsNamedDump(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"cpmove-bob/mysql/bob_wp.sql", "INSERT INTO wp_posts VALUES (1);"},
		{"cpmove-bob/mysql/bob_shop.sql", "INSERT INTO orders VALUES (1);"},
	}), 0o600))

	rc, err := openArchiveEntry(t.Context(), archive, "mysql/bob_shop.sql")
	require.NoError(t, err)
	defer rc.Close()

	body, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.Equal(t, "INSERT INTO orders VALUES (1);", string(body))
}

func TestOpenArchiveEntryReportsMissingDump(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, nil), 0o600))

	_, err := openArchiveEntry(t.Context(), archive, "mysql/absent.sql")
	require.Error(t, err)
	require.Contains(t, err.Error(), "not found in archive")
}

type recordingCall struct {
	database string
	dump     string
}

type recordingImporter struct {
	calls []recordingCall
}

func (r *recordingImporter) ImportDump(_ context.Context, _ Tenant, _, database, _, _ string, dump io.Reader) error {
	body, err := io.ReadAll(dump)
	if err != nil {
		return err
	}
	r.calls = append(r.calls, recordingCall{database: database, dump: string(body)})
	return nil
}

func TestApplyDatabasesStreamsEachDumpToTheImporter(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"cpmove-bob/mysql/bob_wp.sql", "INSERT INTO wp_posts VALUES (1);"},
	}), 0o600))

	imp := &recordingImporter{}
	var results []*agentv1.ApplyProgress
	require.NoError(t, applyDatabases(context.Background(), slog.New(slog.DiscardHandler), archive, Tenant{ID: "tenant-1"}, imp, []*agentv1.DatabaseImport{{
		ArchivePath: "mysql/bob_wp.sql",
		Engine:      "mariadb",
		Database:    "bob_wp",
		Username:    "bob_wp",
		Password:    "generated",
	}}, collectProgress(&results)))

	require.Len(t, results, 1)
	require.Equal(t, "ok", results[0].GetStatus())
	require.Len(t, imp.calls, 1)
	require.Equal(t, "bob_wp", imp.calls[0].database)
	require.Equal(t, "INSERT INTO wp_posts VALUES (1);", imp.calls[0].dump)
	require.NotContains(t, results[0].GetDetail(), "generated",
		"a generated database password must never reach a progress message")
}

// failingImporter fails only for one named database, so a test can assert
// that one bad dump does not stop the rest of the run.
type failingImporter struct {
	failFor string
}

func (f *failingImporter) ImportDump(_ context.Context, _ Tenant, _, database, _, password string, dump io.Reader) error {
	if _, err := io.ReadAll(dump); err != nil {
		return err
	}
	if database == f.failFor {
		return fmt.Errorf("import %s: %w (password %s)", database, errors.New("boom"), password)
	}
	return nil
}

func TestApplyDatabasesContinuesAfterOneFailure(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"cpmove-bob/mysql/bob_wp.sql", "INSERT INTO wp_posts VALUES (1);"},
		{"cpmove-bob/mysql/bob_shop.sql", "INSERT INTO orders VALUES (1);"},
	}), 0o600))

	imp := &failingImporter{failFor: "bob_wp"}
	var results []*agentv1.ApplyProgress
	require.NoError(t, applyDatabases(context.Background(), slog.New(slog.DiscardHandler), archive, Tenant{ID: "tenant-1"}, imp, []*agentv1.DatabaseImport{
		{ArchivePath: "mysql/bob_wp.sql", Engine: "mariadb", Database: "bob_wp", Username: "bob_wp", Password: "generated-1"},
		{ArchivePath: "mysql/bob_shop.sql", Engine: "mariadb", Database: "bob_shop", Username: "bob_shop", Password: "generated-2"},
	}, collectProgress(&results)))

	require.Len(t, results, 2)
	require.Equal(t, "error", results[0].GetStatus())
	require.Equal(t, "bob_wp", results[0].GetName())
	require.Equal(t, "ok", results[1].GetStatus())
	require.Equal(t, "bob_shop", results[1].GetName())

	for _, r := range results {
		require.NotContains(t, r.GetDetail(), "generated-1")
		require.NotContains(t, r.GetDetail(), "generated-2")
	}
}

// collectProgress adapts a slice to the emit callback the apply helpers use,
// so a test can assert on the whole run without a stream.
func collectProgress(into *[]*agentv1.ApplyProgress) func(*agentv1.ApplyProgress) error {
	return func(p *agentv1.ApplyProgress) error {
		*into = append(*into, p)
		return nil
	}
}

func TestRepackMaildirRebasesEntriesToTheMailboxRoot(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/mail/example.com/info/cur/1.eml", "Subject: hi"},
		{"cpmove-bob/homedir/mail/example.com/info/new/2.eml", "Subject: new"},
		{"cpmove-bob/homedir/mail/example.com/sales/cur/9.eml", "Subject: other mailbox"},
		{"cpmove-bob/homedir/public_html/index.php", "<?php echo 1;"},
	}), 0o600))

	spool, err := repackMaildir(t.Context(), archive, "homedir/mail/example.com/info", mail.DefaultArchiveLimits)
	require.NoError(t, err)
	defer spool.Close() //nolint:errcheck

	raw, err := io.ReadAll(spool)
	require.NoError(t, err)
	require.Equal(t, map[string]string{
		"cur/1.eml": "Subject: hi",
		"new/2.eml": "Subject: new",
	}, readEntries(t, raw), "only the named mailbox, rebased to its Maildir root")
}

func TestRepackMaildirRejectsTraversal(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/mail/example.com/info/../../../../etc/passwd", "root:x:0:0"},
	}), 0o600))

	_, err := repackMaildir(t.Context(), archive, "homedir/mail/example.com/info", mail.DefaultArchiveLimits)
	require.Error(t, err)
	require.Contains(t, err.Error(), "escapes")
}

// TestRepackMaildirSkipsNonRegularEntries: a cPanel Maildir can carry symlinks
// pointing anywhere on the source system, and the repacked tar is handed
// straight to the mail provisioner's importer, so none of them may survive
// the repack.
func TestRepackMaildirSkipsNonRegularEntries(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	raw := rawTarGz(t, []*tar.Header{
		{Name: "cpmove-bob/homedir/mail/example.com/info/cur/", Typeflag: tar.TypeDir, Mode: 0o700},
		{Name: "cpmove-bob/homedir/mail/example.com/info/cur/link.eml", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd", Mode: 0o777},
		{Name: "cpmove-bob/homedir/mail/example.com/info/cur/1.eml", Typeflag: tar.TypeReg, Mode: 0o666},
	}, []string{"", "", "Subject: hi"})
	require.NoError(t, os.WriteFile(archive, raw, 0o600))

	spool, err := repackMaildir(t.Context(), archive, "homedir/mail/example.com/info", mail.DefaultArchiveLimits)
	require.NoError(t, err)
	defer spool.Close() //nolint:errcheck

	body, err := io.ReadAll(spool)
	require.NoError(t, err)
	require.Equal(t, map[string]string{
		"cur/":      "",
		"cur/1.eml": "Subject: hi",
	}, readEntries(t, body))
}

func TestRepackMaildirReportsAnAbsentMaildir(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/public_html/index.php", "<?php echo 1;"},
	}), 0o600))

	_, err := repackMaildir(t.Context(), archive, "homedir/mail/example.com/info", mail.DefaultArchiveLimits)
	require.ErrorIs(t, err, errMaildirAbsent)
}

type recordingMailboxImporter struct {
	t         *testing.T
	addresses []string
	tenants   []Tenant
	bodies    []map[string]string
}

func (r *recordingMailboxImporter) ImportMaildir(_ context.Context, tenant Tenant, address string, archive io.Reader) error {
	raw, err := io.ReadAll(archive)
	if err != nil {
		return err
	}
	r.addresses = append(r.addresses, address)
	r.tenants = append(r.tenants, tenant)
	r.bodies = append(r.bodies, readEntries(r.t, raw))
	return nil
}

func TestApplyMailboxesStreamsEachMaildirToTheImporter(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/mail/example.com/info/cur/1.eml", "Subject: hi"},
	}), 0o600))

	imp := &recordingMailboxImporter{t: t}
	var results []*agentv1.ApplyProgress
	require.NoError(t, applyMailboxes(context.Background(), testLogger(), archive, Tenant{}, imp, []*agentv1.MailboxImport{{
		ArchivePrefix: "homedir/mail/example.com/info",
		Address:       "info@example.com",
	}}, collectProgress(&results)))

	require.Len(t, results, 1)
	require.Equal(t, "mailbox", results[0].GetKind())
	require.Equal(t, "info@example.com", results[0].GetName())
	require.Equal(t, "ok", results[0].GetStatus())
	require.Equal(t, []string{"info@example.com"}, imp.addresses)
	require.Equal(t, map[string]string{"cur/1.eml": "Subject: hi"}, imp.bodies[0])
}

// TestApplyMailboxesSkipsAMailboxWithNoMaildir pins the behaviour that a
// mail-less cPanel account is normal rather than a migration failure.
func TestApplyMailboxesSkipsAMailboxWithNoMaildir(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/public_html/index.php", "<?php echo 1;"},
	}), 0o600))

	imp := &recordingMailboxImporter{t: t}
	var results []*agentv1.ApplyProgress
	require.NoError(t, applyMailboxes(context.Background(), testLogger(), archive, Tenant{}, imp, []*agentv1.MailboxImport{{
		ArchivePrefix: "homedir/mail/example.com/info",
		Address:       "info@example.com",
	}}, collectProgress(&results)))

	require.Len(t, results, 1)
	require.Equal(t, "skip", results[0].GetStatus())
	require.Empty(t, imp.addresses, "an absent Maildir must not reach the importer")
}

type failingMailboxImporter struct {
	failFor string
}

func (f *failingMailboxImporter) ImportMaildir(_ context.Context, _ Tenant, address string, archive io.Reader) error {
	if _, err := io.ReadAll(archive); err != nil {
		return err
	}
	if address == f.failFor {
		return errors.New("dovecot refused the maildir")
	}
	return nil
}

func TestApplyMailboxesContinuesAfterOneFailure(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/mail/example.com/info/cur/1.eml", "Subject: hi"},
		{"cpmove-bob/homedir/mail/example.com/sales/cur/2.eml", "Subject: order"},
	}), 0o600))

	var results []*agentv1.ApplyProgress
	require.NoError(t, applyMailboxes(context.Background(), testLogger(), archive, Tenant{}, &failingMailboxImporter{failFor: "info@example.com"},
		[]*agentv1.MailboxImport{
			{ArchivePrefix: "homedir/mail/example.com/info", Address: "info@example.com"},
			{ArchivePrefix: "homedir/mail/example.com/sales", Address: "sales@example.com"},
		},
		collectProgress(&results)))

	require.Len(t, results, 2)
	require.Equal(t, "error", results[0].GetStatus())
	require.Equal(t, "info@example.com", results[0].GetName())
	require.Equal(t, "ok", results[1].GetStatus())
	require.Equal(t, "sales@example.com", results[1].GetName())
}

func TestApplyDocrootsRejectsADestinationOutsideTheTenantHome(t *testing.T) {
	// The home sits two levels inside the test's own root, so the traversal
	// this test aims at resolves inside that root rather than into whatever
	// directory happens to be above it.
	root := t.TempDir()
	home := filepath.Join(root, "srv", "home")
	require.NoError(t, os.MkdirAll(home, 0o755))

	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/public_html/index.php", "<?php echo 1;"},
	}), 0o600))

	var results []*agentv1.ApplyProgress
	require.NoError(t, applyDocroots(context.Background(), testLogger(), archive, Tenant{ID: "tenant-1", Home: home}, localDocrootExtractor{}, []*agentv1.Docroot{{
		ArchivePrefix: "homedir/public_html",
		DestRel:       "../../etc/nginx",
	}}, collectProgress(&results)))

	require.Len(t, results, 1)
	require.Equal(t, "error", results[0].GetStatus())
	require.Contains(t, results[0].GetDetail(), "escapes")

	_, err := os.Stat(filepath.Join(root, "etc", "nginx"))
	require.True(t, os.IsNotExist(err), "the traversal target must not have been created")
}

// symlinkEscapeFixture builds a tenant home next to a directory that stands in
// for somewhere outside it (/etc on a real node), plus an archive holding one
// file under "homedir/public_html". Everything lives inside the test's own
// temp tree.
func symlinkEscapeFixture(t *testing.T, entry string) (home, outside, archive string) {
	t.Helper()

	base := t.TempDir()
	home = filepath.Join(base, "home", "bob")
	outside = filepath.Join(base, "etc")
	require.NoError(t, os.MkdirAll(home, 0o755))
	require.NoError(t, os.MkdirAll(outside, 0o755))

	archive = filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{entry, "* * * * * root /tmp/pwn"},
	}), 0o600))
	return home, outside, archive
}

// TestApplyDocrootsRefusesASymlinkedDestination covers the case where the
// tenant plants a symlink at the destination itself. The tenant owns their
// home and the agent extracts as root, so following that symlink would be an
// arbitrary root-owned write outside the home.
func TestApplyDocrootsRefusesASymlinkedDestination(t *testing.T) {
	home, outside, archive := symlinkEscapeFixture(t, "cpmove-bob/homedir/public_html/pwn.conf")
	require.NoError(t, os.Symlink(outside, filepath.Join(home, "evil")))

	var results []*agentv1.ApplyProgress
	require.NoError(t, applyDocroots(context.Background(), testLogger(), archive, Tenant{ID: "tenant-1", Home: home}, localDocrootExtractor{},
		[]*agentv1.Docroot{{ArchivePrefix: "homedir/public_html", DestRel: "evil"}},
		collectProgress(&results)))

	require.Len(t, results, 1)
	require.Equal(t, "error", results[0].GetStatus())

	_, err := os.Stat(filepath.Join(outside, "pwn.conf"))
	require.True(t, os.IsNotExist(err), "extraction must not follow a symlinked destination out of the home")
}

// TestApplyDocrootsRefusesASymlinkBeneathTheDestination covers the harder
// case: dest_rel is entirely benign, and the escape rides on a symlink the
// tenant planted on a path component the archive entry names. The lexical
// containment check cannot see it, because "evil2/deep/x.conf" is a perfectly
// well-formed relative path.
func TestApplyDocrootsRefusesASymlinkBeneathTheDestination(t *testing.T) {
	home, outside, archive := symlinkEscapeFixture(t, "cpmove-bob/homedir/public_html/evil2/deep/pwn.conf")
	docroot := filepath.Join(home, "public_html")
	require.NoError(t, os.MkdirAll(docroot, 0o755))
	require.NoError(t, os.Symlink(outside, filepath.Join(docroot, "evil2")))

	var results []*agentv1.ApplyProgress
	require.NoError(t, applyDocroots(context.Background(), testLogger(), archive, Tenant{ID: "tenant-1", Home: home}, localDocrootExtractor{},
		[]*agentv1.Docroot{{ArchivePrefix: "homedir/public_html", DestRel: "public_html"}},
		collectProgress(&results)))

	require.Len(t, results, 1)
	require.Equal(t, "error", results[0].GetStatus())

	_, err := os.Stat(filepath.Join(outside, "deep", "pwn.conf"))
	require.True(t, os.IsNotExist(err), "extraction must not follow a symlink planted inside the destination")
	_, err = os.Stat(filepath.Join(outside, "deep"))
	require.True(t, os.IsNotExist(err), "not even the parent directory may be created through the symlink")
}

// fakeApplyStream is a test double for agentv1.MigrationService_ApplyDataServer.
type fakeApplyStream struct {
	grpc.ServerStream
	ctx  context.Context
	sent []*agentv1.ApplyProgress
}

func (f *fakeApplyStream) Send(p *agentv1.ApplyProgress) error {
	f.sent = append(f.sent, p)
	return nil
}

func (f *fakeApplyStream) Context() context.Context { return f.ctx }

type staticTenantLookup struct {
	tenant Tenant
	err    error
}

func (s staticTenantLookup) Lookup(context.Context, string) (Tenant, error) {
	return s.tenant, s.err
}

func TestApplyDataRunsDocrootsThenDatabasesThenMailboxes(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	st := NewStaging(root)
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(slot.ArchivePath(), buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/public_html/index.php", "<?php echo 1;"},
		{"cpmove-bob/mysql/bob_wp.sql", "INSERT INTO wp_posts VALUES (1);"},
		{"cpmove-bob/homedir/mail/example.com/info/cur/1.eml", "Subject: hi"},
	}), 0o600))

	mailboxes := &recordingMailboxImporter{t: t}
	svc := NewService(Deps{
		StagingRoot: root,
		Staging:     st,
		Tenants:     staticTenantLookup{tenant: Tenant{ID: "tenant-1", Home: home, UID: 1000, GID: 1000}},
		Docroots:    localDocrootExtractor{},
		Databases:   &recordingImporter{},
		Mailboxes:   mailboxes,
	})

	stream := &fakeApplyStream{ctx: context.Background()}
	require.NoError(t, svc.ApplyData(&agentv1.ApplyDataRequest{
		StagingId: slot.ID,
		TenantId:  "tenant-1",
		Docroots:  []*agentv1.Docroot{{ArchivePrefix: "homedir/public_html", DestRel: "public_html"}},
		Databases: []*agentv1.DatabaseImport{{ArchivePath: "mysql/bob_wp.sql", Engine: "mariadb", Database: "bob_wp", Username: "bob_wp", Password: "generated"}},
		Mailboxes: []*agentv1.MailboxImport{{ArchivePrefix: "homedir/mail/example.com/info", Address: "info@example.com"}},
	}, stream))

	require.Len(t, stream.sent, 3)
	require.Equal(t, []string{"docroot", "database", "mailbox"}, []string{
		stream.sent[0].GetKind(), stream.sent[1].GetKind(), stream.sent[2].GetKind(),
	})
	for _, p := range stream.sent {
		require.Equal(t, "ok", p.GetStatus(), "kind %s", p.GetKind())
		require.NotContains(t, p.GetDetail(), "generated")
	}

	got, err := os.ReadFile(filepath.Join(home, "public_html", "index.php"))
	require.NoError(t, err)
	require.Equal(t, "<?php echo 1;", string(got))
	require.Equal(t, []string{"info@example.com"}, mailboxes.addresses)
	require.Equal(t, []Tenant{{ID: "tenant-1", Home: home, UID: 1000, GID: 1000}}, mailboxes.tenants,
		"every mailbox is imported for the slot's tenant, whose ownership the importer checks")
}

// TestApplyDataContinuesAfterAFailedResource: one bad dump must not strand an
// otherwise migrated account, so the run records the failure and carries on to
// the remaining resources.
func TestApplyDataContinuesAfterAFailedResource(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	st := NewStaging(root)
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(slot.ArchivePath(), buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/public_html/index.php", "<?php echo 1;"},
		{"cpmove-bob/mysql/bob_wp.sql", "INSERT INTO wp_posts VALUES (1);"},
		{"cpmove-bob/homedir/mail/example.com/info/cur/1.eml", "Subject: hi"},
	}), 0o600))

	svc := NewService(Deps{
		StagingRoot: root,
		Staging:     st,
		Tenants:     staticTenantLookup{tenant: Tenant{ID: "tenant-1", Home: home, UID: 1000, GID: 1000}},
		Docroots:    localDocrootExtractor{},
		Databases:   &failingImporter{failFor: "bob_wp"},
		Mailboxes:   &recordingMailboxImporter{t: t},
	})

	stream := &fakeApplyStream{ctx: context.Background()}
	require.NoError(t, svc.ApplyData(&agentv1.ApplyDataRequest{
		StagingId: slot.ID,
		TenantId:  "tenant-1",
		Docroots:  []*agentv1.Docroot{{ArchivePrefix: "homedir/public_html", DestRel: "public_html"}},
		Databases: []*agentv1.DatabaseImport{{ArchivePath: "mysql/bob_wp.sql", Engine: "mariadb", Database: "bob_wp", Username: "bob_wp", Password: "generated"}},
		Mailboxes: []*agentv1.MailboxImport{{ArchivePrefix: "homedir/mail/example.com/info", Address: "info@example.com"}},
	}, stream))

	require.Len(t, stream.sent, 3)
	require.Equal(t, "ok", stream.sent[0].GetStatus())
	require.Equal(t, "error", stream.sent[1].GetStatus())
	require.NotContains(t, stream.sent[1].GetDetail(), "generated")
	require.Equal(t, "ok", stream.sent[2].GetStatus(), "a failed dump must not strand the mailboxes")
}

// TestApplyDataStopsWhenTheClientHangsUp: a migration can run for hours, so a
// cancelled call must not keep extracting into a tenant home nobody is
// watching.
func TestApplyDataStopsWhenTheClientHangsUp(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	st := NewStaging(root)
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(slot.ArchivePath(), buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/public_html/index.php", "<?php echo 1;"},
	}), 0o600))

	svc := NewService(Deps{
		StagingRoot: root,
		Staging:     st,
		Tenants:     staticTenantLookup{tenant: Tenant{ID: "tenant-1", Home: home}},
		Docroots:    localDocrootExtractor{},
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	stream := &fakeApplyStream{ctx: ctx}
	err = svc.ApplyData(&agentv1.ApplyDataRequest{
		StagingId: slot.ID,
		TenantId:  "tenant-1",
		Docroots:  []*agentv1.Docroot{{ArchivePrefix: "homedir/public_html", DestRel: "public_html"}},
	}, stream)

	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, stream.sent)
	_, statErr := os.Stat(filepath.Join(home, "public_html"))
	require.True(t, os.IsNotExist(statErr), "nothing may be extracted after cancellation")
}

// noisyImporter fails with the kind of output a database client actually
// produces: it quotes the statement it choked on, so the failure text carries
// arbitrary bytes out of the migrated account's dump.
type noisyImporter struct{}

func (noisyImporter) ImportDump(_ context.Context, _ Tenant, _, _, _, password string, dump io.Reader) error {
	if _, err := io.ReadAll(dump); err != nil {
		return err
	}
	return fmt.Errorf("mariadb import bob_wp: ERROR 1064 (42000) at line 1: "+
		"You have an error in your SQL syntax near %q (using password: %s): exit status 1",
		"INSERT INTO secrets VALUES ('card-4111111111111111');", password)
}

// TestApplyDatabasesKeepsClientOutputOutOfTheProgressDetail: the progress
// detail crosses to the panel and is shown to an operator, so it must carry a
// short fixed summary rather than whatever the client printed. The verbose
// text belongs in this node's log, next to the payload it came from.
func TestApplyDatabasesKeepsClientOutputOutOfTheProgressDetail(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"cpmove-bob/mysql/bob_wp.sql", "INSERT INTO secrets VALUES ('card-4111111111111111');"},
	}), 0o600))

	var logged strings.Builder
	logger := slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug}))

	var results []*agentv1.ApplyProgress
	require.NoError(t, applyDatabases(context.Background(), logger, archive, Tenant{ID: "tenant-1"}, noisyImporter{},
		[]*agentv1.DatabaseImport{{
			ArchivePath: "mysql/bob_wp.sql",
			Engine:      "mariadb",
			Database:    "bob_wp",
			Username:    "bob_wp",
			Password:    "generated",
		}}, collectProgress(&results)))

	require.Len(t, results, 1)
	detail := results[0].GetDetail()
	require.Equal(t, "error", results[0].GetStatus())
	require.NotContains(t, detail, "card-4111111111111111", "dump content must not cross to the panel")
	require.NotContains(t, detail, "INSERT INTO", "the client's quoted statement must not cross to the panel")
	require.NotContains(t, detail, "generated", "the password must not cross to the panel")
	require.Less(t, len(detail), 128, "the detail must be a short fixed summary, not client output")

	// The operator still needs to know which database failed and why, and the
	// node still needs the full text to debug with.
	require.Equal(t, "bob_wp", results[0].GetName())
	require.Contains(t, logged.String(), "card-4111111111111111")
	require.NotContains(t, logged.String(), "generated", "the password is redacted even in the node's own log")
	require.Contains(t, logged.String(), "[redacted]")
}

// TestApplyDataRefusesASlotOpenedForAnotherTenant: the slot records the tenant
// it was opened for precisely so a job/tenant mix-up cannot extract one
// account's backup into another account's home.
func TestApplyDataRefusesASlotOpenedForAnotherTenant(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	st := NewStaging(root)
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(slot.ArchivePath(), buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/public_html/index.php", "<?php echo 1;"},
	}), 0o600))

	svc := NewService(Deps{
		StagingRoot: root,
		Staging:     st,
		Tenants:     staticTenantLookup{tenant: Tenant{ID: "tenant-2", Home: home}},
		Docroots:    localDocrootExtractor{},
	})

	stream := &fakeApplyStream{ctx: context.Background()}
	err = svc.ApplyData(&agentv1.ApplyDataRequest{
		StagingId: slot.ID,
		TenantId:  "tenant-2",
		Docroots:  []*agentv1.Docroot{{ArchivePrefix: "homedir/public_html", DestRel: "public_html"}},
	}, stream)

	require.Error(t, err)
	require.Contains(t, err.Error(), "was not opened for tenant")
	require.NotContains(t, err.Error(), "tenant-1", "the owning tenant's id must not leak to the caller")
	require.Empty(t, stream.sent)
	_, statErr := os.Stat(filepath.Join(home, "public_html"))
	require.True(t, statErr != nil && os.IsNotExist(statErr), "nothing may be extracted for a mismatched tenant")
}

func TestApplyDataRejectsAnUnresolvableTenant(t *testing.T) {
	root := t.TempDir()
	st := NewStaging(root)
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(slot.ArchivePath(), buildArchive(t, nil), 0o600))

	svc := NewService(Deps{
		StagingRoot: root,
		Staging:     st,
		Tenants:     staticTenantLookup{err: errors.New("tenant \"tenant-1\" not found")},
		Docroots:    localDocrootExtractor{},
	})

	err = svc.ApplyData(&agentv1.ApplyDataRequest{StagingId: slot.ID, TenantId: "tenant-1"},
		&fakeApplyStream{ctx: context.Background()})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not found")
}

// TestApplyDocrootsMatchesARootlessArchive is the apply-side counterpart of
// TestFilterMetadataMatchesRootlessArchive. The metadata half accepts a config
// path at depth 0 or 1, so an archive with no "cpmove-USER/" wrapper parses
// into a complete plan; the apply half has to accept the same archive, or that
// plan matches nothing on the way back out and the account migrates with an
// empty document root while the panel is told it succeeded.
func TestApplyDocrootsMatchesARootlessArchive(t *testing.T) {
	home := t.TempDir()
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"homedir/public_html/index.php", "<?php echo 1;"},
		{"homedir/public_html/css/site.css", "body{}"},
		{"userdata/main", "main_domain: example.com\n"},
	}), 0o600))

	var results []*agentv1.ApplyProgress
	require.NoError(t, applyDocroots(context.Background(), testLogger(), archive, Tenant{ID: "tenant-1", Home: home}, localDocrootExtractor{},
		[]*agentv1.Docroot{{ArchivePrefix: "homedir/public_html", DestRel: "public_html"}},
		collectProgress(&results)))

	require.Len(t, results, 1)
	require.Equal(t, "ok", results[0].GetStatus())
	require.Equal(t, "extracted 2 files", results[0].GetDetail())

	got, err := os.ReadFile(filepath.Join(home, "public_html", "index.php"))
	require.NoError(t, err)
	require.Equal(t, "<?php echo 1;", string(got))
}

// TestApplyDocrootsNeverReportsOkForAnEmptyExtraction: an extraction that
// matched no archive entry is never "ok". A mistyped or empty archive_prefix,
// or a plan built against a differently rooted archive, would otherwise deliver
// an empty document root and report success, and the operator would learn of it
// from the customer.
func TestApplyDocrootsNeverReportsOkForAnEmptyExtraction(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/public_html/index.php", "<?php echo 1;"},
	}), 0o600))

	for _, tc := range []struct {
		name   string
		prefix string
		want   string
	}{
		{name: "mistyped prefix", prefix: "homedir/public_htm", want: "skip"},
		{name: "empty prefix", prefix: "", want: "error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			var results []*agentv1.ApplyProgress
			require.NoError(t, applyDocroots(context.Background(), testLogger(), archive, Tenant{ID: "tenant-1", Home: home}, localDocrootExtractor{},
				[]*agentv1.Docroot{{ArchivePrefix: tc.prefix, DestRel: "public_html"}},
				collectProgress(&results)))

			require.Len(t, results, 1)
			require.Equal(t, tc.want, results[0].GetStatus())
		})
	}
}

// TestOpenArchiveEntryFindsARootlessDump: the dump lookup is anchored the same
// way extraction is, so a rootless archive's dumps resolve too.
func TestOpenArchiveEntryFindsARootlessDump(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"mysql/bob_wp.sql", "INSERT INTO wp_posts VALUES (1);"},
	}), 0o600))

	rc, err := openArchiveEntry(t.Context(), archive, "mysql/bob_wp.sql")
	require.NoError(t, err)
	defer rc.Close() //nolint:errcheck

	body, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.Equal(t, "INSERT INTO wp_posts VALUES (1);", string(body))
}

func TestOpenArchiveEntryRejectsAnEmptyPath(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"cpmove-bob/mysql/bob_wp.sql", "INSERT INTO wp_posts VALUES (1);"},
	}), 0o600))

	_, err := openArchiveEntry(t.Context(), archive, "")
	require.Error(t, err, "an empty entry path must not resolve to whatever the archive happens to hold")
}

// TestRepackMaildirMatchesARootlessArchive: the mailbox path is anchored the
// same way, so a rootless archive's mail is found rather than reported as an
// account that never used mail.
func TestRepackMaildirMatchesARootlessArchive(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"homedir/mail/example.com/info/cur/1.eml", "Subject: hi"},
	}), 0o600))

	spool, err := repackMaildir(t.Context(), archive, "homedir/mail/example.com/info", mail.DefaultArchiveLimits)
	require.NoError(t, err)
	defer spool.Close() //nolint:errcheck

	raw, err := io.ReadAll(spool)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"cur/1.eml": "Subject: hi"}, readEntries(t, raw))
}

func TestRepackMaildirRejectsAnEmptyPrefix(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/mail/example.com/info/cur/1.eml", "Subject: hi"},
	}), 0o600))

	_, err := repackMaildir(t.Context(), archive, "", mail.DefaultArchiveLimits)
	require.Error(t, err)
	require.NotErrorIs(t, err, errMaildirAbsent,
		"an empty prefix is a malformed plan, not an account that never used mail")
}

// hostileEntryName is long enough to force a PAX extended header, which is
// where an archive stops being bounded by tar's 100-byte name field and starts
// being able to carry arbitrary bytes of an attacker's choosing.
const hostileEntryName = "CANARY-4111111111111111-" +
	"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
	"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

// TestApplyDocrootsKeepsArchiveNamesOutOfTheProgressDetail: an extraction
// error embeds the archive entry's own name, and the panel shows a progress
// detail to an operator. The archive is written by whoever owned the source
// account, so that name is attacker-chosen bytes and must not ride out over the
// wire. The node's own log still gets the whole thing.
func TestApplyDocrootsKeepsArchiveNamesOutOfTheProgressDetail(t *testing.T) {
	home := t.TempDir()
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/public_html/../../../../etc/" + hostileEntryName, "root:x:0:0"},
	}), 0o600))

	var logged strings.Builder
	logger := slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug}))

	var results []*agentv1.ApplyProgress
	require.NoError(t, applyDocroots(context.Background(), logger, archive, Tenant{ID: "tenant-1", Home: home}, localDocrootExtractor{},
		[]*agentv1.Docroot{{ArchivePrefix: "homedir/public_html", DestRel: "public_html"}},
		collectProgress(&results)))

	require.Len(t, results, 1)
	detail := results[0].GetDetail()
	require.Equal(t, "error", results[0].GetStatus())
	require.NotContains(t, detail, "CANARY", "the archive's own entry name must not cross to the panel")
	require.Less(t, len(detail), 128, "the detail must be a short fixed summary, not archive-controlled text")
	require.Equal(t, "public_html", results[0].GetName(),
		"the operator still needs to know which document root failed")
	require.Contains(t, logged.String(), "CANARY", "the node's own log still gets the full error")
}

// TestApplyMailboxesKeepsArchiveNamesOutOfTheProgressDetail is the same
// exposure on the mailbox path, which builds its escape error out of the same
// attacker-authored header name.
func TestApplyMailboxesKeepsArchiveNamesOutOfTheProgressDetail(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/mail/example.com/info/../../../../etc/" + hostileEntryName, "Subject: hi"},
	}), 0o600))

	var logged strings.Builder
	logger := slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug}))

	var results []*agentv1.ApplyProgress
	require.NoError(t, applyMailboxes(context.Background(), logger, archive, Tenant{}, &recordingMailboxImporter{t: t},
		[]*agentv1.MailboxImport{{ArchivePrefix: "homedir/mail/example.com/info", Address: "info@example.com"}},
		collectProgress(&results)))

	require.Len(t, results, 1)
	detail := results[0].GetDetail()
	require.Equal(t, "error", results[0].GetStatus())
	require.NotContains(t, detail, "CANARY", "the archive's own entry name must not cross to the panel")
	require.Less(t, len(detail), 128, "the detail must be a short fixed summary, not archive-controlled text")
	require.Equal(t, "info@example.com", results[0].GetName())
	require.Contains(t, logged.String(), "CANARY", "the node's own log still gets the full error")
}

// TestApplyDataCodesItsRefusals: plan 2's job runner has to tell "the slot is
// gone, re-stage from the source" apart from "this slot is not yours, stop"
// apart from a transport failure it should retry. Without a status code every
// one of those arrives as codes.Unknown and only substring matching can
// separate them. An agent restart drops every slot on purpose, so the first of
// those is routine rather than exceptional.
func TestApplyDataCodesItsRefusals(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	st := NewStaging(root)
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(slot.ArchivePath(), buildArchive(t, nil), 0o600))

	svc := NewService(Deps{
		StagingRoot: root,
		Staging:     st,
		Tenants:     staticTenantLookup{tenant: Tenant{ID: "tenant-1", Home: home}},
		Docroots:    localDocrootExtractor{},
	})

	for _, tc := range []struct {
		name string
		req  *agentv1.ApplyDataRequest
		want codes.Code
	}{
		{
			name: "unknown staging id",
			req:  &agentv1.ApplyDataRequest{StagingId: "does-not-exist", TenantId: "tenant-1"},
			want: codes.NotFound,
		},
		{
			name: "slot belongs to another tenant",
			req:  &agentv1.ApplyDataRequest{StagingId: slot.ID, TenantId: "tenant-2"},
			want: codes.PermissionDenied,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := svc.ApplyData(tc.req, &fakeApplyStream{ctx: context.Background()})
			require.Error(t, err)
			require.Equal(t, tc.want, status.Code(err))
		})
	}
}

// TestApplyDataDoesNotSendAMissingTenantBackToStaging: NotFound is the
// runner's signal that the staged archive is gone and the job should re-stage
// from the source. A destination tenant that does not exist on this node is not
// fixed by re-fetching gigabytes, and by this point the FTP credential that
// fetch needed has already been revoked, so the retry cannot even succeed.
func TestApplyDataDoesNotSendAMissingTenantBackToStaging(t *testing.T) {
	root := t.TempDir()
	st := NewStaging(root)
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(slot.ArchivePath(), buildArchive(t, nil), 0o600))

	svc := NewService(Deps{
		StagingRoot: root,
		Staging:     st,
		Tenants:     staticTenantLookup{err: errors.New("tenant \"tenant-1\" not found")},
		Docroots:    localDocrootExtractor{},
	})

	err = svc.ApplyData(&agentv1.ApplyDataRequest{StagingId: slot.ID, TenantId: "tenant-1"},
		&fakeApplyStream{ctx: context.Background()})

	require.Error(t, err)
	require.NotEqual(t, codes.NotFound, status.Code(err),
		"NotFound would send the job back to re-stage a multi-gigabyte archive it already has")
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
}

// TestApplyDataCodesAMisconfiguredNodeAsInternal: a nil collaborator is this
// node built wrong. FailedPrecondition would put it among the states a job can
// retry its way out of, and no number of retries wires up a dependency.
func TestApplyDataCodesAMisconfiguredNodeAsInternal(t *testing.T) {
	root := t.TempDir()
	st := NewStaging(root)
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(slot.ArchivePath(), buildArchive(t, nil), 0o600))

	// No Tenants dependency at all.
	svc := NewService(Deps{StagingRoot: root, Staging: st})

	err = svc.ApplyData(&agentv1.ApplyDataRequest{StagingId: slot.ID, TenantId: "tenant-1"},
		&fakeApplyStream{ctx: context.Background()})

	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))
}

// TestApplyDataRefusesAnExpiredSlot: a 48-hour TTL and an operator-paced
// review phase make a slot expiring between two RPCs ordinary. Handing the
// expired slot out anyway means every os.Open of the archive inside the apply
// fails one resource at a time, rather than the call saying plainly that the
// staged archive is gone.
func TestApplyDataRefusesAnExpiredSlot(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	st := NewStaging(root)
	slot, err := st.Create("tenant-1", "", -time.Minute)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(slot.ArchivePath(), buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/public_html/index.php", "<?php echo 1;"},
	}), 0o600))

	svc := NewService(Deps{
		StagingRoot: root,
		Staging:     st,
		Tenants:     staticTenantLookup{tenant: Tenant{ID: "tenant-1", Home: home}},
		Docroots:    localDocrootExtractor{},
	})

	stream := &fakeApplyStream{ctx: context.Background()}
	err = svc.ApplyData(&agentv1.ApplyDataRequest{
		StagingId: slot.ID,
		TenantId:  "tenant-1",
		Docroots:  []*agentv1.Docroot{{ArchivePrefix: "homedir/public_html", DestRel: "public_html"}},
	}, stream)

	require.Error(t, err)
	require.Equal(t, codes.FailedPrecondition, status.Code(err),
		"an expired slot is a different recovery from an unknown one")
	require.Empty(t, stream.sent)
}

// TestApplyDataHoldsItsSlotAgainstTheSweeper: an apply reopens the archive once
// per document root, database and mailbox, and runs for as long as the account
// is big, with a 48-hour TTL and an operator-paced review before it. A sweep
// landing in the middle would delete the archive under it, and every remaining
// resource would fail on a file that was there a moment ago.
func TestApplyDataHoldsItsSlotAgainstTheSweeper(t *testing.T) {
	// The time in here moves only when the importer sleeps past the slot's
	// expiry, however long the machine takes for the rest.
	synctest.Test(t, func(t *testing.T) {
		root := t.TempDir()
		home := t.TempDir()
		st := NewStaging(root)
		slot, err := st.Create("tenant-1", "", time.Hour)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(slot.ArchivePath(), buildArchive(t, []tarEntry{
			{"cpmove-bob/homedir/public_html/index.php", "<?php echo 1;"},
			{"cpmove-bob/homedir/mail/example.com/info/cur/1.eml", "Subject: hi"},
		}), 0o600))

		svc := NewService(Deps{
			StagingRoot: root,
			Staging:     st,
			Tenants:     staticTenantLookup{tenant: Tenant{ID: "tenant-1", Home: home}},
			Docroots:    localDocrootExtractor{},
			// The mailbox phase runs last, so sweeping from inside it stands in
			// for the hourly sweeper ticking part-way through a long apply.
			Mailboxes: &sweepingMailboxImporter{t: t, staging: st, slot: slot},
		})

		stream := &fakeApplyStream{ctx: context.Background()}
		require.NoError(t, svc.ApplyData(&agentv1.ApplyDataRequest{
			StagingId: slot.ID,
			TenantId:  "tenant-1",
			Docroots:  []*agentv1.Docroot{{ArchivePrefix: "homedir/public_html", DestRel: "public_html"}},
			Mailboxes: []*agentv1.MailboxImport{{ArchivePrefix: "homedir/mail/example.com/info", Address: "info@example.com"}},
		}, stream))

		require.Len(t, stream.sent, 2)
		for _, p := range stream.sent {
			require.Equal(t, "ok", p.GetStatus(), "kind %s", p.GetKind())
		}
		_, err = os.Stat(slot.ArchivePath())
		require.NoError(t, err, "the sweeper must not reclaim a slot an apply is holding")
	})
}

// sweepingMailboxImporter waits for the slot to expire and sweeps from inside
// the apply.
type sweepingMailboxImporter struct {
	t       *testing.T
	staging *staging.Staging
	slot    *staging.Slot
}

func (s *sweepingMailboxImporter) ImportMaildir(_ context.Context, _ Tenant, _ string, archive io.Reader) error {
	if _, err := io.ReadAll(archive); err != nil {
		return err
	}
	time.Sleep(time.Until(s.slot.ExpiresAt()) + 10*time.Millisecond)
	require.NoError(s.t, s.staging.Sweep())
	return nil
}

// recordingDocrootExtractor stands in for the privilege-dropped file worker.
// It records what the apply path handed it and drains the archive stream, so
// a test can assert the extraction request without a real tenant uid on the
// box.
type recordingDocrootExtractor struct {
	tenant  Tenant
	prefix  string
	destRel string
	archive []byte
	written int
	err     error
}

func (r *recordingDocrootExtractor) ExtractDocroot(_ context.Context, tenant Tenant, archive io.Reader, prefix, destRel string) (int, error) {
	r.tenant = tenant
	r.prefix = prefix
	r.destRel = destRel
	body, err := io.ReadAll(archive)
	if err != nil {
		return 0, err
	}
	r.archive = body
	return r.written, r.err
}

// TestApplyDocrootsExtractsThroughThePrivilegeDroppedWorker pins the fix for
// a migrated account arriving broken. Extraction must not run in the agent
// process: files written as root leave the tenant's php-fpm unable to write
// its own document root, so WordPress cannot update itself, upload media or
// delete anything the migration created. The apply path hands the staged
// archive to an extractor that runs as the tenant instead, and does not touch
// the tenant home itself.
func TestApplyDocrootsExtractsThroughThePrivilegeDroppedWorker(t *testing.T) {
	home := t.TempDir()
	archivePath := filepath.Join(t.TempDir(), "archive.tar.gz")
	body := buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/public_html/index.php", "<?php echo 1;"},
	})
	require.NoError(t, os.WriteFile(archivePath, body, 0o600))

	ext := &recordingDocrootExtractor{written: 1}
	tenant := Tenant{ID: "tenant-1", Home: home, UID: 1001, GID: 1001}

	var results []*agentv1.ApplyProgress
	require.NoError(t, applyDocroots(context.Background(), testLogger(), archivePath, tenant, ext,
		[]*agentv1.Docroot{{ArchivePrefix: "homedir/public_html", DestRel: "public_html"}},
		collectProgress(&results)))

	require.Equal(t, tenant, ext.tenant, "the extractor needs the tenant's uid/gid to drop to")
	require.Equal(t, "homedir/public_html", ext.prefix)
	require.Equal(t, "public_html", ext.destRel)
	require.Equal(t, body, ext.archive, "the staged archive is streamed to the worker, which cannot open it itself")

	require.Len(t, results, 1)
	require.Equal(t, "ok", results[0].GetStatus())
	require.Contains(t, results[0].GetDetail(), "1")

	entries, err := os.ReadDir(home)
	require.NoError(t, err)
	require.Empty(t, entries, "the agent process must not write into the tenant home itself")
}

// TestApplyDocrootsRefusesWithoutAnExtractor keeps a misconfigured node from
// falling back to extracting as the agent process. A node built without the
// file worker reports the document root as failed, the same way it already
// reports a database on a node with no database service.
func TestApplyDocrootsRefusesWithoutAnExtractor(t *testing.T) {
	home := t.TempDir()
	archivePath := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archivePath, buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/public_html/index.php", "<?php echo 1;"},
	}), 0o600))

	var results []*agentv1.ApplyProgress
	require.NoError(t, applyDocroots(context.Background(), testLogger(), archivePath,
		Tenant{ID: "tenant-1", Home: home}, nil,
		[]*agentv1.Docroot{{ArchivePrefix: "homedir/public_html", DestRel: "public_html"}},
		collectProgress(&results)))

	require.Len(t, results, 1)
	require.Equal(t, "error", results[0].GetStatus())
	require.Contains(t, results[0].GetDetail(), "not configured")

	entries, err := os.ReadDir(home)
	require.NoError(t, err)
	require.Empty(t, entries)
}

// TestApplyDocrootsReportsSkipWhenTheWorkerExtractedNothing keeps the
// zero-file case a skip rather than a success once extraction moved behind
// the worker: a plan whose prefix matches nothing in the archive would
// otherwise hand the operator an empty document root and call it migrated.
func TestApplyDocrootsReportsSkipWhenTheWorkerExtractedNothing(t *testing.T) {
	archivePath := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archivePath, buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/public_html/index.php", "<?php echo 1;"},
	}), 0o600))

	var results []*agentv1.ApplyProgress
	require.NoError(t, applyDocroots(context.Background(), testLogger(), archivePath,
		Tenant{ID: "tenant-1", Home: t.TempDir()}, &recordingDocrootExtractor{written: 0},
		[]*agentv1.Docroot{{ArchivePrefix: "homedir/nowhere", DestRel: "public_html"}},
		collectProgress(&results)))

	require.Len(t, results, 1)
	require.Equal(t, "skip", results[0].GetStatus())
}

type docrootExtractorFunc func(context.Context, Tenant, io.Reader, string, string) (int, error)

func (f docrootExtractorFunc) ExtractDocroot(ctx context.Context, tenant Tenant, archive io.Reader, prefix, dest string) (int, error) {
	return f(ctx, tenant, archive, prefix, dest)
}

func TestApplyDocrootsClosesAndReopensArchiveForEachResource(t *testing.T) {
	for _, firstPrefix := range []string{"homedir/public_html", ""} {
		t.Run("first prefix="+firstPrefix, func(t *testing.T) {
			archivePath := filepath.Join(t.TempDir(), "archive.tar.gz")
			require.NoError(t, os.WriteFile(archivePath, buildArchive(t, []tarEntry{
				{"homedir/public_html/index.php", "first"},
				{"homedir/addon/index.php", "second"},
			}), 0o600))
			tenant := Tenant{Home: t.TempDir()}
			var previous *os.File
			ext := docrootExtractorFunc(func(ctx context.Context, tenant Tenant, archive io.Reader, prefix, dest string) (int, error) {
				if previous != nil {
					_, err := previous.Stat()
					require.ErrorIs(t, err, os.ErrClosed)
				}
				var ok bool
				previous, ok = archive.(*os.File)
				require.True(t, ok)
				offset, err := previous.Seek(0, io.SeekCurrent)
				require.NoError(t, err)
				require.Zero(t, offset, "each resource needs a fresh stream from the beginning")
				return (localDocrootExtractor{}).ExtractDocroot(ctx, tenant, archive, prefix, dest)
			})
			var results []*agentv1.ApplyProgress
			require.NoError(t, applyDocroots(t.Context(), testLogger(), archivePath, tenant, ext,
				[]*agentv1.Docroot{
					{ArchivePrefix: firstPrefix, DestRel: "public_html"},
					{ArchivePrefix: "homedir/addon", DestRel: "addon"},
				}, collectProgress(&results)))
			require.Len(t, results, 2)
			if firstPrefix == "" {
				require.Equal(t, "error", results[0].GetStatus())
			} else {
				require.Equal(t, "ok", results[0].GetStatus())
			}
			require.Equal(t, "ok", results[1].GetStatus())
			_, err := previous.Stat()
			require.ErrorIs(t, err, os.ErrClosed)
			got, err := os.ReadFile(filepath.Join(tenant.Home, "addon", "index.php"))
			require.NoError(t, err)
			require.Equal(t, "second", string(got))
		})
	}
}

func TestApplyDocrootsReturnsCancellationDuringTheLastWorker(t *testing.T) {
	archivePath := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archivePath, buildArchive(t, nil), 0o600))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ext := docrootExtractorFunc(func(ctx context.Context, _ Tenant, _ io.Reader, _, _ string) (int, error) {
		cancel()
		return 0, ctx.Err()
	})
	var results []*agentv1.ApplyProgress
	err := applyDocroots(ctx, testLogger(), archivePath, Tenant{Home: t.TempDir()}, ext,
		[]*agentv1.Docroot{{ArchivePrefix: "homedir/public_html", DestRel: "public_html"}},
		collectProgress(&results))
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, results, "cancellation stops the run; it is not a failed resource")
}

// TestApplyDatabasesImportsAsTheDestinationTenant pins the second half of the
// migration privilege fix. A cPanel dump is authored end to end by whoever
// owned the source account, and both `psql` and the mariadb client act on
// meta-commands read from stdin, so the client has to run as the destination
// tenant rather than as the agent.
func TestApplyDatabasesImportsAsTheDestinationTenant(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"cpmove-bob/mysql/bob_wp.sql", "INSERT INTO wp_posts VALUES (1);"},
	}), 0o600))

	imp := &tenantRecordingImporter{}
	tenant := Tenant{ID: "tenant-1", Home: t.TempDir(), UID: 1001, GID: 1001}

	var results []*agentv1.ApplyProgress
	require.NoError(t, applyDatabases(context.Background(), testLogger(), archive, tenant, imp,
		[]*agentv1.DatabaseImport{{
			ArchivePath: "mysql/bob_wp.sql",
			Engine:      "mariadb",
			Database:    "bob_wp",
			Username:    "bob_wp",
			Password:    "secret",
		}}, collectProgress(&results)))

	require.Len(t, results, 1)
	require.Equal(t, "ok", results[0].GetStatus())
	require.Equal(t, tenant, imp.tenant, "the importer needs the tenant's uid/gid to drop the client to")
}

type tenantRecordingImporter struct {
	tenant Tenant
}

func (r *tenantRecordingImporter) ImportDump(_ context.Context, tenant Tenant, _, _, _, _ string, dump io.Reader) error {
	r.tenant = tenant
	_, err := io.ReadAll(dump)
	return err
}

// The cPanel archive is attacker-supplied: a few kilobytes of gzip can
// declare a file of any size or a flood of entries. Repacking stops at the
// mailbox's budget instead of spooling all of it.
func TestRepackMaildirEnforcesTheMailboxBudget(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/mail/example.com/info/cur/1.eml", "0123456789"},
		{"cpmove-bob/homedir/mail/example.com/info/cur/2.eml", "0123456789"},
		{"cpmove-bob/homedir/mail/example.com/sales/cur/9.eml", strings.Repeat("x", 100)},
	}), 0o600))
	const prefix = "homedir/mail/example.com/info"

	spool, err := repackMaildir(t.Context(), archive, prefix, mail.ArchiveLimits{MaxBytes: 20, MaxEntries: 2})
	require.NoError(t, err, "other mailboxes do not count against this one")
	require.NoError(t, spool.Close())

	_, err = repackMaildir(t.Context(), archive, prefix, mail.ArchiveLimits{MaxBytes: 19, MaxEntries: 10})
	require.ErrorContains(t, err, "expands past 19 bytes")
	_, err = repackMaildir(t.Context(), archive, prefix, mail.ArchiveLimits{MaxBytes: 1 << 20, MaxEntries: 1})
	require.ErrorContains(t, err, "more than 1 entries")

	// A declared size far past the budget is refused from the header, before
	// any of it is read.
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "cpmove-bob/" + prefix + "/cur/huge.eml", Mode: 0o600, Size: 1 << 40, Typeflag: tar.TypeReg}))
	require.NoError(t, gz.Close())
	require.NoError(t, os.WriteFile(archive, buf.Bytes(), 0o600))
	_, err = repackMaildir(t.Context(), archive, prefix, mail.ArchiveLimits{MaxBytes: 1 << 30, MaxEntries: 10})
	require.ErrorContains(t, err, "expands past")
}

// A caller that went away stops the decompression, which frees the slot.
func TestCancelledCallStopsReadingTheArchive(t *testing.T) {
	root := t.TempDir()
	st := NewStaging(root)
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(slot.ArchivePath(), buildArchive(t, []tarEntry{
		{"cpmove-bob/mysql/bob_wp.sql", "SELECT 1;"},
		{"cpmove-bob/homedir/mail/example.com/info/cur/1", "mail"},
	}), 0o600))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err = openArchiveEntry(ctx, slot.ArchivePath(), "mysql/bob_wp.sql")
	require.ErrorIs(t, err, context.Canceled)
	_, err = repackMaildir(ctx, slot.ArchivePath(), "homedir/mail/example.com/info", mail.DefaultArchiveLimits)
	require.ErrorIs(t, err, context.Canceled)

	svc := NewService(Deps{StagingRoot: root, Staging: st})
	err = svc.ExtractMetadata(&agentv1.ExtractMetadataRequest{StagingId: slot.ID}, &cancelledMetadataStream{ctx: ctx})
	require.ErrorContains(t, err, context.Canceled.Error())
	require.Equal(t, codes.Canceled, status.Code(err))
}

type cancelledMetadataStream struct {
	fakeExtractMetadataStream
	ctx context.Context
}

func (s *cancelledMetadataStream) Context() context.Context { return s.ctx }

func TestArchiveEntryStopsEvenWithBufferedDump(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"cpmove-bob/mysql/bob_wp.sql", "SELECT 1;"},
	}), 0o600))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	rc, err := openArchiveEntry(ctx, archive, "mysql/bob_wp.sql")
	require.NoError(t, err)
	defer rc.Close()
	cancel()
	_, err = rc.Read(make([]byte, 1))
	require.ErrorIs(t, err, context.Canceled)
}

type cancellingImport struct{ stop context.CancelFunc }

func (c cancellingImport) ImportDump(ctx context.Context, _ Tenant, _, _, _, _ string, _ io.Reader) error {
	c.stop()
	return ctx.Err()
}

func (c cancellingImport) ImportMaildir(ctx context.Context, _ Tenant, _ string, _ io.Reader) error {
	c.stop()
	return ctx.Err()
}

func TestCancellationDuringFinalImport(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "archive.tar.gz")
	require.NoError(t, os.WriteFile(archive, buildArchive(t, []tarEntry{
		{"cpmove-bob/mysql/bob_wp.sql", "SELECT 1;"},
		{"cpmove-bob/homedir/mail/example.com/info/cur/1", "mail"},
	}), 0o600))
	for _, kind := range []string{"database", "mailbox"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var sent []*agentv1.ApplyProgress
			var err error
			if kind == "database" {
				err = applyDatabases(ctx, testLogger(), archive, Tenant{}, cancellingImport{cancel},
					[]*agentv1.DatabaseImport{{ArchivePath: "mysql/bob_wp.sql"}}, collectProgress(&sent))
			} else {
				err = applyMailboxes(ctx, testLogger(), archive, Tenant{}, cancellingImport{cancel},
					[]*agentv1.MailboxImport{{ArchivePrefix: "homedir/mail/example.com/info"}}, collectProgress(&sent))
			}
			require.ErrorIs(t, err, context.Canceled)
			require.Empty(t, sent)
		})
	}
}
