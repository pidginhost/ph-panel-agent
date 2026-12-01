// Package migration: adapters.go bridges the narrow interfaces apply.go
// consumes to the node's real collaborators. Keeping the bridge here means
// the apply logic stays testable without a tenant home, a database server or
// a running Dovecot, and the concrete dependencies enter at exactly one point.
package migration

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/databases"
	"github.com/pidginhost/phpanel-server-agent/internal/files"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/mail"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// NewTenantLookup resolves tenants through the same resolver the file
// service uses, so a migration and a file-manager session never disagree
// about where an account's home is or which uid owns it.
func NewTenantLookup(resolver *files.TenantResolver) TenantLookup {
	return tenantLookupAdapter{resolver: resolver}
}

type tenantLookupAdapter struct {
	resolver *files.TenantResolver
}

// Lookup ignores ctx because the resolver reads the agent's local desired
// state, which involves no I/O worth cancelling.
func (a tenantLookupAdapter) Lookup(_ context.Context, tenantID string) (Tenant, error) {
	info, err := a.resolver.Resolve(tenantID)
	if err != nil {
		return Tenant{}, err
	}
	return Tenant{ID: tenantID, Username: info.Username, Home: info.HomeDir, UID: info.UID, GID: info.GID,
		DiskQuotaBytes: info.DiskQuotaBytes, InodesHard: info.InodesHard}, nil
}

// NewDocrootExtractor extracts document roots through the same file worker
// the file manager uses, which re-executes the agent binary under the
// tenant's own uid and gid. That is what keeps a migrated account usable: a
// document root extracted by the agent process lands root-owned, and the
// tenant's php-fpm then cannot update WordPress, upload media, or delete
// anything the migration created.
//
// A node with no file worker gets a nil extractor rather than one that wraps
// a nil pointer, so ApplyData reports the document roots it could not take
// instead of panicking on the first one.
func NewDocrootExtractor(worker *files.WorkerClient) DocrootExtractor {
	if worker == nil {
		return nil
	}
	return docrootExtractorAdapter{worker: worker}
}

type docrootExtractorAdapter struct {
	worker *files.WorkerClient
}

func (a docrootExtractorAdapter) ExtractDocroot(ctx context.Context, tenant Tenant, archive io.Reader, prefix, destRel string) (int, error) {
	return a.worker.ExtractCpanelDocroot(ctx, &files.TenantInfo{
		HomeDir: tenant.Home,
		UID:     tenant.UID,
		GID:     tenant.GID,
	}, archive, prefix, destRel)
}

// NewDatabaseImporter restores dumps through the node's own database service,
// which owns the mariadb/psql client invocation and keeps the tenant's
// password out of argv.
func NewDatabaseImporter(svc *databases.Service) DatabaseImporter {
	return databaseImporterAdapter{svc: svc}
}

type databaseImporterAdapter struct {
	svc *databases.Service
}

// ImportDump addresses the migrated database by its own name and credentials,
// which the panel minted for this account and the run has already created on
// this node. The tenant is carried through for its uid and gid: the database
// client runs as the destination account, so a dump that reaches for a client
// meta-command gets the tenant's own reach and no more.
func (a databaseImporterAdapter) ImportDump(ctx context.Context, tenant Tenant, engine, database, username, password string, dump io.Reader) error {
	return a.svc.ImportCpanelDump(ctx, &tenantcmd.Credential{UID: tenant.UID, GID: tenant.GID}, tenant.Username, engine, database, username, password, dump)
}

// NewMailboxImporter places Maildirs through the node's mail provisioner,
// which owns the mailbox path lookup and the uid/gid the mail store expects.
// A node with no mail provisioner gets a nil importer rather than one that
// wraps a nil pointer, so ApplyData can report the mailboxes it could not
// take instead of panicking on the first one.
//
// store supplies desired ownership and the agent's shared tenant locks.
func NewMailboxImporter(prov *mail.Provisioner, store *state.Store) MailboxImporter {
	if prov == nil {
		return nil
	}
	return mailboxImporterAdapter{prov: prov, store: store}
}

type mailboxImporterAdapter struct {
	prov  *mail.Provisioner
	store *state.Store
}

// ImportMaildir places the Maildir only when address is a mailbox of tenant:
// the panel names the address from the source account's backup, and a slot
// opened for one tenant must never fill another tenant's mailbox. Like the
// MailService mailbox RPCs it holds the tenant lock while it checks the
// mailbox and opens its Maildir, so that step cannot interleave with a
// provision, mailbox removal or deprovision of the tenant, and extracts into
// the open Maildir after releasing it.
func (a mailboxImporterAdapter) ImportMaildir(ctx context.Context, tenant Tenant, address string, archive io.Reader) error {
	mailbox, limits, err := a.open(ctx, tenant, address)
	if err != nil {
		return err
	}
	return errors.Join(mailbox.ImportArchiveWithin(ctx, archive, limits), mailbox.Close())
}

func (a mailboxImporterAdapter) open(ctx context.Context, tenant Tenant, address string) (*mail.Mailbox, mail.ArchiveLimits, error) {
	if a.store == nil {
		return nil, mail.ArchiveLimits{}, errors.New("mailbox state store is not configured")
	}
	unlock, err := a.store.TenantLocks().Lock(ctx, tenant.ID)
	if err != nil {
		return nil, mail.ArchiveLimits{}, err
	}
	defer unlock()
	desired, err := orchestrator.LoadDesiredState(a.store)
	if err != nil {
		return nil, mail.ArchiveLimits{}, fmt.Errorf("load mailbox ownership: %w", err)
	}
	want := strings.ToLower(strings.TrimSpace(address))
	username := ""
	var limits mail.ArchiveLimits
	for _, current := range desired.GetTenants() {
		for _, email := range current.GetEmails() {
			if strings.ToLower(strings.TrimSpace(email.GetAddress())) != want {
				continue
			}
			if current.GetId() != tenant.ID {
				return nil, mail.ArchiveLimits{}, errors.New("mailbox is listed by another tenant")
			}
			username = current.GetUsername()
			limits = mail.ArchiveLimitsFor(current.GetLimits().GetDiskQuotaBytes(), current.GetLimits().GetInodesHard())
		}
	}
	if username == "" {
		return nil, mail.ArchiveLimits{}, errors.New("mailbox is no longer in the tenant's desired state")
	}
	mailbox, err := a.prov.OpenTenantMailboxForImport(mail.MailboxOwner{Username: username, Home: tenant.Home, UID: tenant.UID, GID: tenant.GID}, address)
	return mailbox, limits, err
}
