package migration

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/databases"
	"github.com/pidginhost/phpanel-server-agent/internal/files"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/mail"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

func TestTenantLookupResolvesTheAccountHome(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer store.Close() //nolint:errcheck

	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "tenant-1", Username: "bob"}},
	}))

	lookup := NewTenantLookup(files.NewTenantResolver(store, "/home"))

	tenant, err := lookup.Lookup(context.Background(), "tenant-1")
	require.NoError(t, err)
	require.Equal(t, "tenant-1", tenant.ID)
	require.Equal(t, "bob", tenant.Username)
	require.Equal(t, "/home/bob", tenant.Home)

	_, err = lookup.Lookup(context.Background(), "tenant-absent")
	require.Error(t, err)
}

// TestMailboxImporterIsNilWithoutAMailProvisioner: a node with mail disabled
// must produce a nil importer, not an interface wrapping a nil pointer, so
// ApplyData reports the mailboxes it could not take instead of panicking on
// the first one.
func TestMailboxImporterIsNilWithoutAMailProvisioner(t *testing.T) {
	require.Nil(t, NewMailboxImporter(nil, nil))

	var results []*agentv1.ApplyProgress
	require.NoError(t, applyMailboxes(context.Background(), testLogger(), "unused.tar.gz", Tenant{}, NewMailboxImporter(nil, nil),
		[]*agentv1.MailboxImport{{ArchivePrefix: "homedir/mail/example.com/info", Address: "info@example.com"}},
		collectProgress(&results)))

	require.Len(t, results, 1)
	require.Equal(t, "error", results[0].GetStatus())
	require.Contains(t, results[0].GetDetail(), "mail is not enabled")
}

// The mailbox step checks the mailbox and opens its Maildir under the tenant
// lock, so it waits for a provision, mailbox removal or deprovision of the
// same tenant to finish before it writes mail storage.
func TestMailboxImporterWaitsForTheTenantLock(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	if os.Geteuid() == 0 {
		uid, gid = 1001, 1001
	}
	home, dataDir := t.TempDir(), t.TempDir()
	row := fmt.Sprintf("info@example.com:unused:%d:%d::%s::\n", uid, gid, filepath.Join(home, "Maildir", "example.com", "info"))
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "passwd"), []byte(row), 0o600))
	store := mailboxImportStore(t, dataDir, row)
	locks := store.TenantLocks()
	imp := NewMailboxImporter(mail.NewProvisioner(nil, dataDir, testMailArchiveWorker()), store)
	tenant := Tenant{ID: "tenant-1", Home: home, UID: uid, GID: gid}
	maildir := buildArchive(t, []tarEntry{{"cur/1.eml", "Subject: migrated"}})

	unlock, err := locks.Lock(context.Background(), "tenant-1")
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	err = imp.ImportMaildir(ctx, tenant, "info@example.com", bytes.NewReader(maildir))
	cancel()
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.NoDirExists(t, filepath.Join(home, "Maildir"), "nothing is written while the tenant is held")
	unlock()

	require.NoError(t, imp.ImportMaildir(context.Background(), tenant, "info@example.com", bytes.NewReader(maildir)))
	assert.FileExists(t, filepath.Join(home, "Maildir", "example.com", "info", "Maildir", "cur", "1.eml"))
	waitCtx, waitCancel := context.WithTimeout(context.Background(), time.Second)
	defer waitCancel()
	unlock, err = locks.Lock(waitCtx, "tenant-1")
	require.NoError(t, err, "the import must release the tenant lock")
	unlock()
}

func TestMailboxImporterRefusesRemovedDesiredMailbox(t *testing.T) {
	for _, removedTenant := range []bool{false, true} {
		t.Run(fmt.Sprintf("tenant removed=%t", removedTenant), func(t *testing.T) {
			uid, gid := os.Getuid(), os.Getgid()
			if os.Geteuid() == 0 {
				uid, gid = 1001, 1001
			}
			home, dataDir := t.TempDir(), t.TempDir()
			row := fmt.Sprintf("info@example.com:unused:%d:%d::%s::\n", uid, gid, filepath.Join(home, "Maildir", "example.com", "info"))
			require.NoError(t, os.WriteFile(filepath.Join(dataDir, "passwd"), []byte(row), 0o600))
			store := mailboxImportStore(t, dataDir, row)
			imp := NewMailboxImporter(mail.NewProvisioner(nil, dataDir, testMailArchiveWorker()), store)
			desired := &agentv1.DesiredState{}
			if !removedTenant {
				desired.Tenants = []*agentv1.Tenant{{Id: "tenant-1", Username: "bob"}}
			}
			// Deletion persisted its intent after mail withdrawal failed. Its
			// old passwd row cannot authorize a new import under that lock.
			require.NoError(t, orchestrator.SaveDesiredState(store, desired))
			err := imp.ImportMaildir(context.Background(), Tenant{ID: "tenant-1", Home: home, UID: uid, GID: gid},
				"info@example.com", bytes.NewReader(buildArchive(t, []tarEntry{{"cur/mail", "private mail"}})))
			require.Error(t, err)
			assert.NoDirExists(t, filepath.Join(home, "Maildir"))
		})
	}
}

func mailboxImportStore(t *testing.T, dataDir, row string) *state.Store {
	t.Helper()
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "tenant-1", Username: "bob", Emails: []*agentv1.EmailAccount{{Address: "info@example.com"}},
	}}}))
	td := filepath.Join(dataDir, "tenants", "bob")
	require.NoError(t, os.MkdirAll(td, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(td, "dovecot-users"), []byte(row), 0o600))
	return store
}

func TestDatabaseImporterRefusesAnUnresolvedSystemAccount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires a root agent")
	}
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "tenant-1", Username: "phpanel-test-missing-account"}},
	}))
	tenant, err := NewTenantLookup(files.NewTenantResolver(store, "/home")).Lookup(context.Background(), "tenant-1")
	require.NoError(t, err)
	require.Zero(t, tenant.UID)
	require.Zero(t, tenant.GID)
	for _, engine := range []string{"mariadb", "postgresql"} {
		t.Run(engine, func(t *testing.T) {
			err := NewDatabaseImporter(databases.NewService(nil)).ImportDump(context.Background(), tenant,
				engine, "app_db", "alice", "secret", strings.NewReader("SELECT 1;"))
			require.ErrorContains(t, err, "cannot run a tenant command as root")
		})
	}
}

func TestApplyDataChecksMailboxOwnerThroughProvisioner(t *testing.T) {
	for _, tc := range []struct {
		name       string
		otherHome  bool
		systemUID  bool
		wantStatus string
	}{
		{name: "slot tenant", wantStatus: "ok"},
		{name: "other tenant home", otherHome: true, wantStatus: "error"},
		{name: "matching system uid", systemUID: true, wantStatus: "error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.systemUID && os.Geteuid() != 0 {
				t.Skip("requires a root agent to enforce the tenant id floor")
			}
			uid, gid := os.Getuid(), os.Getgid()
			if os.Geteuid() == 0 {
				uid, gid = 1001, 1001
			}
			if tc.systemUID {
				uid = 1
			}
			home, dataDir := t.TempDir(), t.TempDir()
			mailHome := home
			if tc.otherHome {
				mailHome = t.TempDir()
			}
			row := fmt.Sprintf("info@example.com:unused:%d:%d::%s::\n", uid, gid,
				filepath.Join(mailHome, "Maildir", "example.com", "info"))
			require.NoError(t, os.WriteFile(filepath.Join(dataDir, "passwd"), []byte(row), 0o600))
			stagingRoot := t.TempDir()
			staging := NewStaging(stagingRoot)
			slot, err := staging.Create("tenant-1", "", time.Hour)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(slot.ArchivePath(), buildArchive(t, []tarEntry{
				{"cpmove-bob/homedir/mail/example.com/info/cur/1.eml", "Subject: migrated"},
			}), 0o600))
			svc := NewService(Deps{
				StagingRoot: stagingRoot,
				Staging:     staging,
				Tenants:     staticTenantLookup{tenant: Tenant{ID: "tenant-1", Home: home, UID: uid, GID: gid}},
				Mailboxes:   NewMailboxImporter(mail.NewProvisioner(nil, dataDir, testMailArchiveWorker()), mailboxImportStore(t, dataDir, row)),
			})
			stream := &fakeApplyStream{ctx: context.Background()}

			require.NoError(t, svc.ApplyData(&agentv1.ApplyDataRequest{
				StagingId: slot.ID,
				TenantId:  "tenant-1",
				Mailboxes: []*agentv1.MailboxImport{{ArchivePrefix: "homedir/mail/example.com/info", Address: "info@example.com"}},
			}, stream))

			require.Len(t, stream.sent, 1)
			assert.Equal(t, tc.wantStatus, stream.sent[0].GetStatus())
			if tc.wantStatus == "error" {
				assert.NoDirExists(t, filepath.Join(mailHome, "Maildir"))
				return
			}
			body, err := os.ReadFile(filepath.Join(mailHome, "Maildir", "example.com", "info", "Maildir", "cur", "1.eml"))
			require.NoError(t, err)
			assert.Equal(t, "Subject: migrated", string(body))
		})
	}
}

// testMailArchiveWorker extracts mailbox imports in the test process, as the
// file worker does as the mailbox owner; internal/files tests the drop.
func testMailArchiveWorker() mail.Option {
	return mail.WithArchiveWorker(func(ctx context.Context, maildir *os.File, _ string, uid, gid int, archive io.Reader, limits mail.ArchiveLimits) error {
		dir, err := tenantfs.FromFile(maildir)
		if err != nil {
			return err
		}
		defer dir.Close() //nolint:errcheck
		return mail.ExtractMaildirArchive(ctx, dir, uid, gid, archive, limits)
	})
}
