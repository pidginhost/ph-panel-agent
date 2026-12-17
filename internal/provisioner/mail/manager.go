package mail

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math"
	stdmail "net/mail"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// Provisioner manages Postfix and Dovecot tables for the agent's
// per-tenant mailboxes plus the DKIM keys and rspamd signing key map
// that outbound signing relies on.
//
// The provisioner keeps each tenant's contributions in a private
// subdirectory (`<dataDir>/<tenant>/...`) so a Deprovision for
// tenant A never has to know what tenant B owns. After each
// per-tenant write it rebuilds the aggregate map files Postfix
// and Dovecot are pointed at — `<dataDir>/{mailboxes,aliases,
// domains,passwd}` — by walking every per-tenant subdir on disk.
// That rebuild step is what lets Postfix's `virtual_mailbox_maps`
// be a single static path instead of a per-tenant include list.
type Provisioner struct {
	exec    platform.Executor
	dataDir string
	// vmailHome mirrors Postfix's legacy virtual mailbox base.
	// Phase 6 Dovecot storage resolves from passwd-file userdb home,
	// but deprovision still sweeps this root to remove pre-migration
	// mailbox trees.
	vmailHome string
	// ratelimitPath points at rspamd's local.d/ratelimit.conf when
	// the agent should maintain per-tenant outbound caps. Empty means
	// bootstrap's static node default remains untouched.
	ratelimitPath          string
	spamSettingsPath       string
	defaultOutboundPerHour int
	defaultOutboundBurst   int

	// reloadMu serialises the full fragment/aggregate/reload sequence. The
	// orchestrator can provision tenants concurrently; locking only the
	// systemctl calls allowed a delayed aggregate rebuild to overwrite a
	// newer tenant snapshot and made pending-reload bookkeeping racy.
	reloadMu sync.Mutex

	// events receives warnings for the panel; nil disables them. warned
	// records the foreign-domain mailboxes already reported since start,
	// guarded by reloadMu, so a reconcile tick does not repeat them.
	events EventEmitter
	warned map[string]struct{}

	// archiveWorker extracts mailbox imports as the mailbox owner. A root
	// agent refuses imports without one.
	archiveWorker ArchiveWorker

	// hostAddrs lists the host's interface addresses; nil means
	// platform.HostAddresses.
	hostAddrs func() []netip.Addr
}

// Warning is a mail condition the panel should see. Type is the event type
// it is reported under.
type Warning struct {
	Type     string
	Message  string
	Metadata map[string]string
}

// EventEmitter publishes mail warnings to the panel.
type EventEmitter interface {
	EmitMailWarning(Warning)
}

const (
	defaultRspamdOutboundPerHour = 100
	defaultRspamdOutboundBurst   = 200
	tenantRatelimitFile          = "ratelimits"
	tenantSpamSettingsFile       = "spam-settings"
	defaultVmailHome             = "/var/mail/vhosts"
	managedSieveFile             = ".phpanel-autoresponder.sieve"
	managedFilterSieveFile       = ".phpanel-filters.sieve"
	reloadRequiredFile           = ".reload-required"
	maxSpamSenderListEntries     = 256
	maxSpamScoreThreshold        = 1000.0
	blocklistSymbolScore         = 1000000.0
)

// Option customises the mail provisioner.
type Option func(*Provisioner)

// WithRatelimitConfig lets the provisioner own rspamd's ratelimit
// override so tenant-specific outbound caps can be rendered from
// desired state alongside the mailbox maps.
func WithRatelimitConfig(path string, defaultPerHour, defaultBurst int) Option {
	return func(p *Provisioner) {
		p.ratelimitPath = path
		p.defaultOutboundPerHour = defaultPerHour
		p.defaultOutboundBurst = defaultBurst
	}
}

// WithSpamSettingsConfig lets the provisioner own rspamd's settings
// override for tenant-level inbound spam threshold controls.
func WithSpamSettingsConfig(path string) Option {
	return func(p *Provisioner) {
		p.spamSettingsPath = path
	}
}

// WithEventEmitter reports mail warnings, such as a mailbox kept on a domain
// the tenant no longer owns, to the panel.
func WithEventEmitter(events EventEmitter) Option {
	return func(p *Provisioner) {
		p.events = events
	}
}

// WithArchiveWorker has mailbox imports extract through worker, which runs
// as the mailbox owner; see Mailbox.ImportArchive.
func WithArchiveWorker(worker ArchiveWorker) Option {
	return func(p *Provisioner) {
		p.archiveWorker = worker
	}
}

// WithVmailHome overrides the legacy virtual mailbox root used only for
// deprovision cleanup. Production uses /var/mail/vhosts, while unit tests
// point it at a temp directory.
func WithVmailHome(path string) Option {
	return func(p *Provisioner) {
		p.vmailHome = path
	}
}

// NewProvisioner creates a mail Provisioner using exec for external
// commands and dataDir as the directory where map/passwd files are
// written. The bootstrap step must have run first so the postfix
// main.cf snippet, dovecot 99-phpanel.conf, and aggregate maps
// already exist.
func NewProvisioner(exec platform.Executor, dataDir string, opts ...Option) *Provisioner {
	p := &Provisioner{exec: exec, dataDir: dataDir, vmailHome: defaultVmailHome}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// Name returns the provisioner identifier.
func (p *Provisioner) Name() string { return "mail" }

// tenantDir is the per-tenant scratch directory for mail-stack
// fragments. Created on demand inside Provision/Deprovision.
func (p *Provisioner) tenantDir(username string) string {
	return filepath.Join(p.dataDir, "tenants", username)
}

// HasMailState keeps the mail stage scheduled after its last desired resource
// disappears, so failed withdrawals and pending storage cleanup can converge.
func (p *Provisioner) HasMailState(username string) (bool, error) {
	if err := platform.ValidateUsername(username); err != nil {
		return false, err
	}
	info, err := os.Lstat(p.tenantDir(username))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.IsDir() {
		return false, fmt.Errorf("tenant mail state is not a directory")
	}
	return true, nil
}

// Provision writes the tenant's contributions (mailboxes, aliases,
// passwd entries, owned domains) to its per-tenant subdir, then
// rebuilds aggregate map files from every tenant subdir on disk.
// It also generates DKIM keys for any newly-mail-bearing domain.
//
// Empty Emails slices are a valid input: a tenant with no
// mailboxes still contributes its domains to virtual_mailbox_domains
// so inbound mail isn't bounced as "not local" before the first
// mailbox lands.
func (p *Provisioner) Provision(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	p.reloadMu.Lock()
	defer p.reloadMu.Unlock()

	td := p.tenantDir(tenant.Username)
	plan, err := p.planTenantMail(td, tenant)
	if err != nil {
		return nil, err
	}
	// A failed deletion may be followed by recreation of the same address.
	// Finish withdrawing and cleaning the old mailbox before publishing the
	// new one. The persisted removal list survives both stages and restarts.
	withdraw := *tenant
	withdraw.Emails = nil
	for _, email := range tenant.Emails {
		address, _, _, _ := splitAddress(email.Address)
		if _, pending := plan.removals[address]; !pending {
			withdraw.Emails = append(withdraw.Emails, email)
		}
	}
	previousChanges := 0
	if len(withdraw.Emails) != len(tenant.Emails) {
		withdrawPlan, err := p.planTenantMail(td, &withdraw)
		if err != nil {
			return nil, err
		}
		result, err := p.provisionMail(ctx, &withdraw, withdrawPlan)
		if err != nil {
			return nil, err
		}
		previousChanges = result.Changed
		plan, err = p.planTenantMail(td, tenant)
		if err != nil {
			return nil, err
		}
	}
	result, err := p.provisionMail(ctx, tenant, plan)
	if err == nil {
		result.Changed += previousChanges
	}
	return result, err
}

// provisionMail applies a validated pass while the caller holds reloadMu.
func (p *Provisioner) provisionMail(ctx context.Context, tenant *provisioner.TenantInfo, plan *tenantMailPlan) (*provisioner.Result, error) {
	td := p.tenantDir(tenant.Username)
	if err := os.MkdirAll(td, 0750); err != nil {
		return nil, fmt.Errorf("create tenant mail dir: %w", err)
	}
	if err := saveMailboxRemovals(td, plan.removals); err != nil {
		return nil, err
	}
	rowsChanged, err := dovecotRowsChanged(td, plan.passwd)
	if err != nil {
		return nil, err
	}
	if err := recordPendingKicks(td, tenant.Emails, rowsChanged); err != nil {
		return nil, err
	}
	fragmentsChanged, err := writeTenantFragments(td, tenant, plan)
	if err != nil {
		return nil, err
	}
	p.warnForeignMailboxes(tenant, plan.foreign)
	sieveChanged, err := p.reconcileAutoresponders(tenant, plan.unverified)
	if err != nil {
		return nil, err
	}
	aggregatesChanged, aggregateErr := p.rebuildAggregates(ctx)
	if aggregatesChanged {
		if err := p.markReloadRequired(); err != nil {
			return nil, errors.Join(aggregateErr, err)
		}
	}
	if aggregateErr != nil {
		return nil, aggregateErr
	}
	dkimChanged, err := p.ensureDKIMForDomains(plan.mailDomains)
	if err != nil {
		return nil, err
	}

	// The reconciler re-applies desired state every tick, so reloading
	// unconditionally bounced postfix, dovecot, opendkim and rspamd on
	// every node every five minutes, and reported drift it had not
	// corrected. Persisting the reload requirement makes a failed reload
	// retryable even though the next pass finds the files already converged.
	changed := fragmentsChanged || sieveChanged || aggregatesChanged || dkimChanged
	if changed {
		if err := p.markReloadRequired(); err != nil {
			return nil, err
		}
	}
	reloaded, err := p.reloadPendingServices(ctx)
	if err != nil {
		return nil, err
	}
	kicked, err := p.kickPendingSessions(ctx, td)
	if err != nil {
		return nil, err
	}
	// Storage goes last: once the maps and passwd-file no longer route mail
	// to a removed mailbox, no delivery can recreate it.
	cleanup := *tenant
	cleanup.RemovedEmails = nil
	for address := range plan.removals {
		cleanup.RemovedEmails = append(cleanup.RemovedEmails, provisioner.EmailInfo{Address: address})
	}
	storageRemoved, err := p.removeDroppedMailboxStorage(&cleanup)
	if err != nil {
		return nil, err
	}
	if err := saveMailboxRemovals(td, nil); err != nil {
		return nil, err
	}
	if !changed && !reloaded && !kicked && !storageRemoved {
		return &provisioner.Result{Messages: plan.messages}, nil
	}
	return &provisioner.Result{Changed: mailChangeCount(tenant), Messages: plan.messages}, nil
}

// Deprovision wipes the tenant's per-tenant fragments and rebuilds
// the aggregate maps and DKIM tables. DKIM keys for domains the tenant
// owned are left in place but stop signing: a re-add of the same
// domain by the same or a different tenant should reuse the same key
// so receivers' caches stay valid.
//
// Active Phase 6 mailbox storage below tenant.HomeDir/Maildir and legacy
// mailbox storage under <vmailHome>/<domain>/<local> are both wiped here.
// Keeping the legacy sweep prevents pre-migration vmail trees from resurfacing
// if an operator rolls storage back or runs mixed-version agents.
func (p *Provisioner) Deprovision(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	p.reloadMu.Lock()
	defer p.reloadMu.Unlock()

	td := p.tenantDir(tenant.Username)
	// Removing each domain tree also removes its managed Sieve scripts.
	// Opening individual mailbox homes first would let a tenant block
	// deprovision with a symlink that the tree remover can safely unlink.
	// Keep validating all mailbox rows before making any storage changes.
	for _, emails := range [][]provisioner.EmailInfo{tenant.Emails, tenant.RemovedEmails} {
		for _, email := range emails {
			if _, _, err := tenantMailboxHome(tenant, email.Address); err != nil {
				return nil, err
			}
		}
	}
	if err := p.removeMailboxStorage(tenant); err != nil {
		return nil, err
	}
	if err := removeTenantDovecotStorage(tenant); err != nil {
		return nil, err
	}
	if err := os.RemoveAll(td); err != nil {
		return nil, fmt.Errorf("remove tenant mail dir: %w", err)
	}
	aggregatesChanged, err := p.rebuildAggregates(ctx)
	if aggregatesChanged {
		if markerErr := p.markReloadRequired(); markerErr != nil {
			return nil, errors.Join(err, markerErr)
		}
	}
	if err != nil {
		return nil, err
	}
	if _, err := p.rebuildDKIMTables(); err != nil {
		return nil, err
	}
	// Storage and per-tenant fragments were removed even when their aggregate
	// happened to be empty already, so deprovision always requires a reload.
	if err := p.markReloadRequired(); err != nil {
		return nil, err
	}
	if _, err := p.reloadPendingServices(ctx); err != nil {
		return nil, err
	}
	return &provisioner.Result{Changed: mailChangeCount(tenant)}, nil
}

func mailChangeCount(tenant *provisioner.TenantInfo) int {
	count := len(tenant.Emails) + len(tenant.Forwarders)
	if count == 0 {
		return 1
	}
	return count
}

// removeMailboxStorage drops legacy <vmailHome>/<domain>/ trees for every
// domain the tenant owned plus the per-address domains for any addresses in
// tenant.Emails / tenant.RemovedEmails. Active Phase 6 mailbox data is swept
// separately from tenant.HomeDir/Maildir.
func (p *Provisioner) removeMailboxStorage(tenant *provisioner.TenantInfo) error {
	if p.vmailHome == "" {
		return nil
	}
	seen := map[string]struct{}{}
	domains := make([]string, 0, len(tenant.Domains))
	for _, d := range tenant.Domains {
		name := strings.ToLower(strings.TrimSpace(d.Name))
		if !safeMailPathSegment(name) {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		domains = append(domains, name)
	}
	for _, addrs := range [][]provisioner.EmailInfo{tenant.Emails, tenant.RemovedEmails} {
		for _, e := range addrs {
			_, domain, ok := splitMailboxAddress(e.Address)
			if !ok {
				continue
			}
			if _, dup := seen[domain]; dup {
				continue
			}
			seen[domain] = struct{}{}
			domains = append(domains, domain)
		}
	}
	for _, domain := range domains {
		target := filepath.Join(p.vmailHome, domain)
		if err := os.RemoveAll(target); err != nil {
			return fmt.Errorf("remove mailbox storage %s: %w", target, err)
		}
	}
	return nil
}

func removeTenantDovecotStorage(tenant *provisioner.TenantInfo) error {
	if tenant == nil {
		return fmt.Errorf("tenant is required")
	}
	seen := map[string]struct{}{}
	domains := make([]string, 0, len(tenant.Domains))
	for _, d := range tenant.Domains {
		name := strings.ToLower(strings.TrimSpace(d.Name))
		if !safeDovecotAddressSegment(name) ||
			strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		domains = append(domains, name)
	}
	for _, addrs := range [][]provisioner.EmailInfo{tenant.Emails, tenant.RemovedEmails} {
		for _, e := range addrs {
			_, domain, _, ok := splitAddress(e.Address)
			if !ok {
				continue
			}
			if _, dup := seen[domain]; dup {
				continue
			}
			seen[domain] = struct{}{}
			domains = append(domains, domain)
		}
	}
	if len(domains) == 0 {
		return nil
	}
	homeBase, err := normalizeMailHomeBase(tenant.HomeDir)
	if err != nil {
		return fmt.Errorf("tenant dovecot storage: %w", err)
	}
	// Walk to <home>/Maildir without following a link and remove each domain
	// tree relative to it: a tenant that points Maildir, or anything below it,
	// at another tree must not make root delete that tree.
	maildir, ok, err := openTenantPath(homeBase, tenantMaildirRoot)
	if err != nil {
		return fmt.Errorf("tenant dovecot storage: %w", err)
	}
	if !ok {
		return nil
	}
	for _, domain := range domains {
		if err := maildir.RemoveAll(domain); err != nil {
			return errors.Join(fmt.Errorf("remove tenant dovecot storage %s: %w", filepath.Join(maildir.Path(), domain), err), maildir.Close())
		}
	}
	return maildir.Close()
}

// removeDroppedMailboxStorage deletes the storage of every mailbox removed
// from the tenant's desired state, so a mailbox created again under the same
// address starts empty: its Dovecot home, which holds the Maildir with its
// index and quota files and the managed Sieve scripts, and any legacy
// <vmailHome>/<domain>/<local> tree the startup migration would move back.
// RemovedEmails lists only mailboxes an Email DELETE or a full SyncState
// dropped from stored desired state. An address still in tenant.Emails, in
// any letter case, is the same mailbox and keeps its storage. Like
// deprovision, a link at the mailbox entry is unlinked and never followed; a
// link above it fails the pass.
func (p *Provisioner) removeDroppedMailboxStorage(tenant *provisioner.TenantInfo) (bool, error) {
	if len(tenant.RemovedEmails) == 0 {
		return false, nil
	}
	homeBase, err := normalizeMailHomeBase(tenant.HomeDir)
	if err != nil {
		return false, fmt.Errorf("remove mailbox storage: %w", err)
	}
	live := make(map[string]struct{}, len(tenant.Emails))
	for _, e := range tenant.Emails {
		if address, _, _, ok := splitAddress(e.Address); ok {
			live[address] = struct{}{}
		}
	}
	removed := false
	for _, e := range tenant.RemovedEmails {
		address, domain, local, ok := splitAddress(e.Address)
		if !ok {
			return removed, fmt.Errorf("remove mailbox storage: invalid email address %q", e.Address)
		}
		if _, ok := live[address]; ok {
			continue
		}
		gone, err := removeEntryBelow(homeBase, local, tenantMaildirRoot, domain)
		if err != nil {
			return removed, fmt.Errorf("remove mailbox storage %s: %w", address, err)
		}
		removed = removed || gone
		if p.vmailHome == "" {
			continue
		}
		gone, err = removeEntryBelow(p.vmailHome, local, domain)
		if err != nil {
			return removed, fmt.Errorf("remove legacy mailbox storage %s: %w", address, err)
		}
		removed = removed || gone
	}
	return removed, nil
}

// removeEntryBelow removes name, and everything under it, from the directory
// at parents below base without following a link on the way, and reports
// whether name existed. A missing base or parent leaves nothing to remove.
func removeEntryBelow(base, name string, parents ...string) (bool, error) {
	dir, ok, err := openTenantPath(base, parents...)
	if err != nil || !ok {
		return false, err
	}
	_, err = dir.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, dir.Close()
	}
	if err == nil {
		err = dir.RemoveAll(name)
	}
	if err := errors.Join(err, dir.Close()); err != nil {
		return false, err
	}
	return true, nil
}

// checkRetainedMailboxes adds removed domains without a prior sender grant
// to unverified. Suspension must compare against the same plan as Provision.
func (p *Provisioner) checkRetainedMailboxes(tenant *provisioner.TenantInfo, unverified map[string]struct{}) ([]foreignMailbox, error) {
	published, err := p.publishedMailboxes(tenant.Username)
	if err != nil {
		return nil, err
	}
	foreign, err := checkMailboxDomains(tenant.Emails, tenant.Domains, published)
	if err != nil {
		return nil, fmt.Errorf("validate mailboxes: %w", err)
	}
	return p.verifiedForeignMailboxes(tenant.Username, foreign, unverified)
}

// Suspend leaves mail running: mailboxes stay reachable while a tenant is
// suspended, so changes to them made meanwhile, a removed mailbox included,
// apply as in Provision. Resume does not see such a removal again. The
// suspend chain hands mail positive ids only for an account the system stage
// verified; without one, mail is left as it is and a removal is reported
// rather than dropped.
func (p *Provisioner) Suspend(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	if tenant.UID > 0 && tenant.GID > 0 {
		return p.Provision(ctx, tenant)
	}
	p.reloadMu.Lock()
	defer p.reloadMu.Unlock()
	if err := platform.ValidateUsername(tenant.Username); err != nil {
		return nil, err
	}
	td := p.tenantDir(tenant.Username)
	provisioned, err := provisionedMailboxes(td)
	if err != nil {
		return nil, err
	}
	pending, err := planMailboxRemovals(td, tenant, provisioned)
	if err != nil {
		return nil, err
	}
	if len(pending) > 0 {
		return nil, fmt.Errorf("remove mailboxes of suspended tenant %s: account not verified", tenant.Username)
	}
	// Do not release an address while an unverified account still sends
	// through it. A verified pass must publish and activate the change.
	unverified := unverifiedMailDomains(tenant.Domains)
	if tenant.Addresses != nil && len(tenant.Addresses.IPs) != 0 && len(tenant.Emails) != 0 {
		if _, err := p.checkRetainedMailboxes(tenant, unverified); err != nil {
			return nil, err
		}
	}
	rows, service, _, err := p.planDedicatedTransport(tenant, unverified)
	if err != nil {
		return nil, err
	}
	for file, want := range map[string]string{senderTransportMapFile: rows, smtpTransportsFile: service} {
		body, err := os.ReadFile(filepath.Join(td, file)) // #nosec G304 -- fixed fragment names in the validated tenant's managed mail directory
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("read %s: %w", file, err)
		}
		if string(body) != want {
			return nil, fmt.Errorf("change mail transport of suspended tenant %s: account not verified", tenant.Username)
		}
	}
	return &provisioner.Result{}, nil
}

// Resume re-provisions the tenant's mailboxes.
func (p *Provisioner) Resume(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	return p.Provision(ctx, tenant)
}

// Validate checks that postmap is present by querying its version.
func (p *Provisioner) Validate(ctx context.Context) error {
	res, err := p.exec.Run(ctx, "postmap", "--version")
	if err != nil {
		return fmt.Errorf("postmap not found: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("postmap --version exited %d: %s", res.ExitCode, res.Stderr)
	}
	return nil
}

// CreateMailbox is unused — the orchestrator drives full-state
// Provision calls instead of incremental mailbox edits.
func (p *Provisioner) CreateMailbox(_ context.Context, _ provisioner.EmailInfo) error {
	return fmt.Errorf("CreateMailbox: use Provision() for full-state sync")
}

// DeleteMailbox is unused — see CreateMailbox.
func (p *Provisioner) DeleteMailbox(_ context.Context, _ string) error {
	return fmt.Errorf("DeleteMailbox: use Deprovision() for full-state sync")
}

// rebuildAggregates concatenates every tenant's fragments into the
// aggregate map files Postfix/Dovecot are pointed at, then rebuilds
// the postfix hash maps. Idempotent — call as many times as you
// like, the output is purely a function of what's on disk.
func (p *Provisioner) rebuildAggregates(ctx context.Context) (bool, error) {
	tenantsRoot := filepath.Join(p.dataDir, "tenants")
	entries, err := os.ReadDir(tenantsRoot)
	if err != nil && !os.IsNotExist(err) {
		return false, fmt.Errorf("read tenants dir: %w", err)
	}

	// Sort the tenant order so the aggregate file content is
	// deterministic — easier to diff and easier to test against.
	tenantNames := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			tenantNames = append(tenantNames, e.Name())
		}
	}
	sort.Strings(tenantNames)

	var domains, mailboxes, aliases, passwd, uidMap, gidMap, senderLogins, loginSenders, suspendedRecipients, suspendedTransport, suspendedLogins, ratelimits, spamSettings, mtaSts, senderTransports, smtpTransports strings.Builder
	seenSenderTransports := make(map[string]string)
	seenServices := make(map[string]string)
	seenMailboxes := make(map[string]string)
	seenAliases := make(map[string]string)
	seenUIDs := make(map[string]string)
	seenGIDs := make(map[string]string)
	seenSenders := make(map[string]string)
	seenLogins := make(map[string]string)
	seenRefusedRecipients := make(map[string]string)
	seenRefusedTransports := make(map[string]string)
	seenRefusedLogins := make(map[string]string)
	for _, name := range tenantNames {
		dir := filepath.Join(tenantsRoot, name)
		appendFile(&domains, filepath.Join(dir, "domains"))
		if err := appendUniquePostfixMap(&uidMap, filepath.Join(dir, virtualUIDMapFile), "uid_map", name, seenUIDs); err != nil {
			return false, err
		}
		if err := appendUniquePostfixMap(&gidMap, filepath.Join(dir, virtualGIDMapFile), "gid_map", name, seenGIDs); err != nil {
			return false, err
		}
		if err := appendUniquePostfixMap(&mailboxes, filepath.Join(dir, virtualMailboxMapFile), virtualMailboxMapFile, name, seenMailboxes); err != nil {
			return false, err
		}
		if err := appendUniquePostfixMap(&aliases, filepath.Join(dir, virtualAliasMapFile), virtualAliasMapFile, name, seenAliases); err != nil {
			return false, err
		}
		if err := appendUniquePostfixMap(&senderLogins, filepath.Join(dir, senderLoginMapFile), senderLoginMapFile, name, seenSenders); err != nil {
			return false, err
		}
		if err := appendUniquePostfixMap(&loginSenders, filepath.Join(dir, loginSenderMapFile), loginSenderMapFile, name, seenLogins); err != nil {
			return false, err
		}
		if err := appendUniquePostfixMap(&suspendedRecipients, filepath.Join(dir, suspendedRecipientsMapFile), suspendedRecipientsMapFile, name, seenRefusedRecipients); err != nil {
			return false, err
		}
		if err := appendUniquePostfixMap(&suspendedTransport, filepath.Join(dir, suspendedTransportMapFile), suspendedTransportMapFile, name, seenRefusedTransports); err != nil {
			return false, err
		}
		if err := appendUniquePostfixMap(&suspendedLogins, filepath.Join(dir, suspendedLoginsMapFile), suspendedLoginsMapFile, name, seenRefusedLogins); err != nil {
			return false, err
		}
		appendFile(&passwd, filepath.Join(dir, dovecotPasswdFile))
		appendFile(&ratelimits, filepath.Join(dir, tenantRatelimitFile))
		appendFile(&spamSettings, filepath.Join(dir, tenantSpamSettingsFile))
		appendFile(&mtaSts, filepath.Join(dir, mtaSTSFragmentFile))
		var rows, service strings.Builder
		if err := appendUniquePostfixMap(&rows, filepath.Join(dir, senderTransportMapFile), senderTransportMapFile, name, seenSenderTransports); err != nil {
			return false, err
		}
		if err := appendUniquePostfixMap(&service, filepath.Join(dir, smtpTransportsFile), smtpTransportsFile, name, seenServices); err != nil {
			return false, err
		}
		if err := validateTransportPair(rows.String(), service.String()); err != nil {
			return false, fmt.Errorf("tenant %q: %w", name, err)
		}
		senderTransports.WriteString(rows.String())
		smtpTransports.WriteString(service.String())
	}

	// Forwarding into an incoming-suspended mailbox is withdrawn across the
	// node, since another tenant may forward into it, and so is forwarding
	// that only ever reached one.
	aliasMap, refusals, transports, senderMap := aliases.String(), suspendedRecipients.String(), suspendedTransport.String(), senderLogins.String()
	if strings.TrimSpace(refusals) != "" || strings.TrimSpace(suspendedLogins.String()) != "" {
		split, err := p.addressSplitting(ctx)
		if err != nil {
			return false, err
		}
		aliasMap, refusals = withdrawSuspendedForwarding(aliasMap, refusals, mailboxes.String(), split)
		refusals, transports, senderMap = keepSeparateTaggedAddresses(aliasMap, refusals, transports, mailboxes.String(), senderMap, split)
	}

	type aggregateFile struct {
		path  string
		body  string
		mode  os.FileMode
		group string
	}
	changed := false
	// publish writes each aggregate source, then rebuilds the .db files
	// Postfix actually consults for maps. The passwd file and the MTA-STS
	// manifest are read as flat files, so they have no map name.
	//
	// Only maps whose source changed are recompiled: postmap on an
	// unchanged map is a process and a rewritten .db file per map on
	// every reconcile tick. A missing or older .db is still compiled, so a
	// half-provisioned node repairs itself, but that is not desired-state
	// drift: the source map the panel asked for is already correct.
	publish := func(files []aggregateFile, maps []string) error {
		changedMaps := make(map[string]bool)
		for _, w := range files {
			wrote, err := atomicWriteFileGroup(w.path, []byte(w.body), w.mode, w.group)
			if err != nil {
				return fmt.Errorf("aggregate %s: %w", w.path, err)
			}
			if wrote {
				changed = true
				changedMaps[filepath.Base(w.path)] = true
			}
		}
		for _, name := range maps {
			path := filepath.Join(p.dataDir, name)
			if !changedMaps[name] {
				current, err := postfixDatabaseCurrent(path)
				if err != nil {
					return err
				}
				if current {
					continue
				}
			}
			if err := p.postmap(ctx, path); err != nil {
				return err
			}
		}
		return nil
	}

	// Dedicated transports are added before sender_transport names them
	// and removed after it stops. master.cf is read only when an account
	// has or had one.
	wantTransports := parseTransportEntries(smtpTransports.String())
	appliedPath := filepath.Join(p.dataDir, smtpTransportsFile)
	applied, err := os.ReadFile(appliedPath) // #nosec G304 -- dataDir is the agent-managed aggregate directory
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("read %s: %w", appliedPath, err)
	}
	var masterTransports map[string][]string
	if len(wantTransports) > 0 || strings.TrimSpace(string(applied)) != "" {
		if masterTransports, err = p.masterTransports(ctx); err != nil {
			return false, err
		}
		// Record new services before postconf. Keep dropped services in
		// the record until their removal succeeds, even across a restart.
		managed := parseTransportEntries(string(applied))
		if err := recordTransportAdditions(appliedPath, managed, masterTransports, wantTransports); err != nil {
			return false, err
		}
		for name := range masterTransports {
			if managed[name] == nil {
				delete(masterTransports, name)
			}
		}
		added, err := p.addTransports(ctx, masterTransports, wantTransports)
		changed = changed || added
		if err != nil {
			return changed, err
		}
	}

	// The check_recipient_access, transport_maps and check_sasl_access tables
	// go live before anything else, so a pass that fails partway never
	// publishes a mailbox, row or forwarder whose suspension is not yet
	// enforced.
	if err := publish([]aggregateFile{
		{filepath.Join(p.dataDir, suspendedRecipientsMapFile), refusals, 0644, ""},
		{filepath.Join(p.dataDir, suspendedTransportMapFile), transports, 0644, ""},
		{filepath.Join(p.dataDir, suspendedLoginsMapFile), suspendedLogins.String(), 0644, ""},
	}, []string{suspendedRecipientsMapFile, suspendedTransportMapFile, suspendedLoginsMapFile}); err != nil {
		return changed, err
	}
	if err := publish([]aggregateFile{
		{filepath.Join(p.dataDir, "domains"), domains.String(), 0644, ""},
		{filepath.Join(p.dataDir, "mailboxes"), mailboxes.String(), 0644, ""},
		{filepath.Join(p.dataDir, "aliases"), aliasMap, 0644, ""},
		{filepath.Join(p.dataDir, "uid_map"), uidMap.String(), 0644, ""},
		{filepath.Join(p.dataDir, "gid_map"), gidMap.String(), 0644, ""},
		// Sender ownership maps. postdrop reads login_senders as the
		// submitting user, so both stay world-readable like the other maps.
		{filepath.Join(p.dataDir, senderLoginMapFile), senderMap, 0644, ""},
		{filepath.Join(p.dataDir, loginSenderMapFile), loginSenders.String(), 0644, ""},
		// SRS exclusions: a regexp table, read at Postfix reload, so it
		// is not compiled.
		{filepath.Join(p.dataDir, srsExcludeMapFile), renderSRSExclude(loginSenders.String()), 0644, ""},
		// passwd: 0640 root:dovecot. 0640 root:root — what we used to
		// write — looks tight but dovecot's auth user is gid `dovecot`
		// (not root), so it returned "Permission denied" with
		// "missing +r perm" and every login failed with temp_fail.
		{filepath.Join(p.dataDir, "passwd"), passwd.String(), 0640, "dovecot"},
		// MTA-STS policy manifest consumed by internal/host. Not a
		// postfix map, so it is not compiled.
		{filepath.Join(p.dataDir, mtaSTSFragmentFile), mtaSts.String(), 0644, ""},
		{filepath.Join(p.dataDir, senderTransportMapFile), senderTransports.String(), 0644, ""},
	}, []string{"domains", "mailboxes", "aliases", "uid_map", "gid_map", senderLoginMapFile, loginSenderMapFile, senderTransportMapFile}); err != nil {
		return changed, err
	}
	if masterTransports != nil {
		removed, err := p.removeTransports(ctx, masterTransports, wantTransports)
		changed = changed || removed
		if err != nil {
			return changed, err
		}
		// Not a Postfix map: the record of what master.cf now holds.
		if _, err := atomicWriteFile(appliedPath, []byte(smtpTransports.String()), 0644); err != nil {
			return changed, fmt.Errorf("aggregate %s: %w", appliedPath, err)
		}
	}
	rspamdRatelimitChanged, err := p.writeRspamdRatelimitConfig(ratelimits.String())
	if err != nil {
		return changed, err
	}
	changed = changed || rspamdRatelimitChanged
	rspamdSettingsChanged, err := p.writeRspamdSettingsConfig(spamSettings.String())
	if err != nil {
		return changed, err
	}
	return changed || rspamdSettingsChanged, nil
}

type tenantMailPlan struct {
	mailDomains         []string
	unverified          map[string]struct{}
	passwd              string
	aliases             string
	spamSettings        string
	senderLogins        string
	loginSenders        string
	suspendedRecipients string
	suspendedTransport  string
	suspendedLogins     string
	foreign             []foreignMailbox
	removals            map[string]struct{}
	senderTransport     string
	smtpTransport       string
	messages            []string
}

// planTenantMail validates the prospective fragments before changing any
// fragment or scheduling destructive cleanup. The caller holds reloadMu.
func (p *Provisioner) planTenantMail(td string, tenant *provisioner.TenantInfo) (*tenantMailPlan, error) {
	if err := platform.ValidateUsername(tenant.Username); err != nil {
		return nil, err
	}
	passwd, err := renderDovecotPasswd(tenant.Emails, tenant.UID, tenant.GID, tenant.HomeDir)
	if err != nil {
		return nil, err
	}
	provisioned, err := provisionedMailboxes(td)
	if err != nil {
		return nil, err
	}
	unverified := unverifiedMailDomains(tenant.Domains)
	foreign, err := p.checkRetainedMailboxes(tenant, unverified)
	if err != nil {
		return nil, err
	}
	aliases, err := renderVirtualAliasMap(tenant.Forwarders, tenant.Domains)
	if err != nil {
		return nil, fmt.Errorf("validate virtual_alias_maps: %w", err)
	}
	recipients := tenantRecipientAddresses(tenant, unverified)
	spamSettings, err := tenantSpamSettingsFragment(tenant, recipients)
	if err != nil {
		return nil, fmt.Errorf("validate spam settings: %w", err)
	}
	if err := p.checkMailClaims(tenant.Username, virtualAliasMapFile, aliases); err != nil {
		return nil, err
	}
	withdrawn := suspendedMailboxes(tenant.Emails, incomingSuspended)
	// Recipient and transport lookups also apply to remote recipients.
	for address := range withdrawn {
		_, domain, _, _ := splitAddress(address)
		if _, skip := unverified[domain]; skip {
			delete(withdrawn, address)
		}
	}
	suspendedRecipients := renderSuspendedRecipients(withdrawn)
	if err := p.checkMailClaims(tenant.Username, suspendedRecipientsMapFile, suspendedRecipients); err != nil {
		return nil, err
	}
	suspendedTransport := renderSuspendedTransport(withdrawn)
	if err := p.checkMailClaims(tenant.Username, suspendedTransportMapFile, suspendedTransport); err != nil {
		return nil, err
	}
	suspendedLogins := renderSuspendedLogins(tenant.Emails)
	if err := p.checkMailClaims(tenant.Username, suspendedLoginsMapFile, suspendedLogins); err != nil {
		return nil, err
	}
	var mailboxKeys strings.Builder
	for _, email := range tenant.Emails {
		address, _, _, _ := splitAddress(email.Address) // validated by renderDovecotPasswd
		fmt.Fprintln(&mailboxKeys, address)
	}
	if err := p.checkMailClaims(tenant.Username, virtualMailboxMapFile, mailboxKeys.String()); err != nil {
		return nil, err
	}
	senderLogins, loginSenders, err := renderSenderMaps(tenant, foreign, unverified)
	if err != nil {
		return nil, err
	}
	if err := p.checkMailClaims(tenant.Username, senderLoginMapFile, senderLogins); err != nil {
		return nil, err
	}
	if err := p.checkMailClaims(tenant.Username, loginSenderMapFile, loginSenders); err != nil {
		return nil, err
	}
	if err := p.checkMailboxRouting(tenant, loginSenders, unverified); err != nil {
		return nil, err
	}
	removals, err := planMailboxRemovals(td, tenant, provisioned)
	if err != nil {
		return nil, err
	}
	senderTransport, smtpTransport, messages, err := p.planDedicatedTransport(tenant, unverified)
	if err != nil {
		return nil, err
	}
	if err := p.checkMailClaims(tenant.Username, senderTransportMapFile, senderTransport); err != nil {
		return nil, err
	}
	return &tenantMailPlan{
		senderTransport:     senderTransport,
		smtpTransport:       smtpTransport,
		messages:            messages,
		mailDomains:         mailBearingDomains(recipients),
		unverified:          unverified,
		passwd:              passwd,
		aliases:             aliases,
		spamSettings:        spamSettings,
		senderLogins:        senderLogins,
		loginSenders:        loginSenders,
		suspendedRecipients: suspendedRecipients,
		suspendedTransport:  suspendedTransport,
		suspendedLogins:     suspendedLogins,
		foreign:             foreign,
		removals:            removals,
	}, nil
}

// writeTenantFragments publishes the already validated tenant contributions.
func writeTenantFragments(td string, tenant *provisioner.TenantInfo, plan *tenantMailPlan) (bool, error) {
	// Reserve sender domains first so a partial write cannot publish mail
	// resources without recording the claims checked by the next tenant.
	writes := []struct {
		what string
		fn   func() (bool, error)
	}{
		{"smtpd_sender_login_maps", func() (bool, error) {
			return atomicWriteFile(filepath.Join(td, senderLoginMapFile), []byte(plan.senderLogins), 0644)
		}},
		{"local_login_sender_maps", func() (bool, error) {
			return atomicWriteFile(filepath.Join(td, loginSenderMapFile), []byte(plan.loginSenders), 0644)
		}},
		// Refusals before the aliases and rows they accompany, so a partial
		// write never publishes a suspended mailbox's service.
		{"suspended_recipients", func() (bool, error) {
			return atomicWriteFile(filepath.Join(td, suspendedRecipientsMapFile), []byte(plan.suspendedRecipients), 0644)
		}},
		{"suspended_transport", func() (bool, error) {
			return atomicWriteFile(filepath.Join(td, suspendedTransportMapFile), []byte(plan.suspendedTransport), 0644)
		}},
		{"suspended_logins", func() (bool, error) {
			return atomicWriteFile(filepath.Join(td, suspendedLoginsMapFile), []byte(plan.suspendedLogins), 0644)
		}},
		{"virtual_alias_maps", func() (bool, error) {
			return atomicWriteFile(filepath.Join(td, virtualAliasMapFile), []byte(plan.aliases), 0644)
		}},
		{"dovecot-users", func() (bool, error) {
			return writeDovecotPasswdBody(td, plan.passwd)
		}},
		{"virtual_mailbox_maps", func() (bool, error) {
			return writeVirtualMailboxMap(td, tenant.Emails, tenant.Username)
		}},
		{"virtual_uid_map", func() (bool, error) { return writeVirtualUIDMap(td, tenant.Emails, tenant.UID) }},
		{"virtual_gid_map", func() (bool, error) { return writeVirtualGIDMap(td, tenant.Emails, tenant.GID) }},
		{"domains", func() (bool, error) { return writeDomainsList(td, tenant, plan.mailDomains) }},
		{"mta-sts", func() (bool, error) { return writeMTASTSFragment(td, tenant) }},
		{"ratelimits", func() (bool, error) { return writeTenantRatelimitFragment(td, tenant) }},
		{"spam settings", func() (bool, error) { return writeTenantSpamSettingsFragment(td, plan.spamSettings) }},
		{"smtp transport", func() (bool, error) {
			return atomicWriteFile(filepath.Join(td, smtpTransportsFile), []byte(plan.smtpTransport), 0644)
		}},
		{"sender_transport", func() (bool, error) {
			return atomicWriteFile(filepath.Join(td, senderTransportMapFile), []byte(plan.senderTransport), 0644)
		}},
	}
	changed := false
	for _, w := range writes {
		wrote, err := w.fn()
		if err != nil {
			return false, fmt.Errorf("write %s: %w", w.what, err)
		}
		changed = changed || wrote
	}
	return changed, nil
}

// provisionedMailboxes lists the addresses in the tenant's current fragment.
// A failed pass may have written it without publishing the aggregate yet.
func provisionedMailboxes(td string) (map[string]struct{}, error) {
	body, err := os.ReadFile(filepath.Join(td, virtualMailboxMapFile)) // #nosec G304 -- td is the agent-managed tenant fragment directory
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", virtualMailboxMapFile, err)
	}
	addresses := make(map[string]struct{})
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		address, _, _, ok := splitAddress(fields[0])
		if !ok || len(fields) != 2 {
			return nil, fmt.Errorf("invalid mailbox map in %s", td)
		}
		addresses[address] = struct{}{}
	}
	return addresses, nil
}

// publishedMailboxes authorizes legacy foreign-domain mailboxes only from
// the published aggregate, never from a candidate fragment left by a failure.
func (p *Provisioner) publishedMailboxes(username string) (map[string]struct{}, error) {
	body, err := os.ReadFile(filepath.Join(p.dataDir, "mailboxes")) // #nosec G304 -- dataDir is the agent-managed aggregate directory
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read published mailboxes: %w", err)
	}
	addresses := make(map[string]struct{})
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		address, domain, local, ok := splitAddress(fields[0])
		if !ok || len(fields) != 2 {
			return nil, fmt.Errorf("invalid published mailbox map")
		}
		if fields[1] == fmt.Sprintf("%s/Maildir/%s/%s/Maildir/", username, domain, local) {
			addresses[address] = struct{}{}
		}
	}
	return addresses, nil
}

// warnForeignMailboxes reports each mailbox kept on a domain the tenant no
// longer owns, once per agent run. The caller holds reloadMu.
func (p *Provisioner) warnForeignMailboxes(tenant *provisioner.TenantInfo, foreign []foreignMailbox) {
	for _, m := range foreign {
		key := tenant.Username + "\x00" + m.address
		if _, done := p.warned[key]; done {
			continue
		}
		if p.warned == nil {
			p.warned = make(map[string]struct{})
		}
		p.warned[key] = struct{}{}
		message := fmt.Sprintf("mailbox %s is on domain %s, which tenant %s no longer owns; it keeps working until it is deleted", m.address, m.domain, tenant.Username)
		slog.Warn("mail: mailbox on a domain the tenant does not own", "tenant", tenant.Username, "mailbox", m.address, "domain", m.domain)
		if p.events == nil {
			continue
		}
		p.events.EmitMailWarning(Warning{
			Type:     "mail_foreign_domain_mailbox",
			Message:  message,
			Metadata: map[string]string{"tenant_id": tenant.ID, "username": tenant.Username, "mailbox": m.address, "domain": m.domain},
		})
	}
}

func writeTenantRatelimitFragment(td string, tenant *provisioner.TenantInfo) (bool, error) {
	fragment, err := tenantRatelimitFragment(tenant)
	if err != nil {
		return false, err
	}
	return atomicWriteFile(filepath.Join(td, tenantRatelimitFile), []byte(fragment), 0644)
}

func writeTenantSpamSettingsFragment(td, fragment string) (bool, error) {
	return atomicWriteFile(filepath.Join(td, tenantSpamSettingsFile), []byte(fragment), 0644)
}

// reconcileAutoresponders writes each mailbox's managed sieve scripts
// and reports whether any of them differed.
func (p *Provisioner) reconcileAutoresponders(tenant *provisioner.TenantInfo, unverified map[string]struct{}) (bool, error) {
	changed := false
	for _, email := range tenant.Emails {
		_, domain, _, _ := splitAddress(email.Address)
		if _, skip := unverified[domain]; skip {
			// Pause managed replies and redirects without disabling the login.
			email.OutgoingSuspended = true
		}
		wrote, err := p.writeManagedSieveScript(tenant, email)
		if err != nil {
			return false, err
		}
		changed = changed || wrote
		wrote, err = p.writeManagedFilterSieveScript(tenant, email)
		if err != nil {
			return false, err
		}
		changed = changed || wrote
	}
	// A removed mailbox's scripts go with the rest of its storage at the end
	// of Provision.
	return changed, nil
}

func (p *Provisioner) writeManagedSieveScript(tenant *provisioner.TenantInfo, email provisioner.EmailInfo) (bool, error) {
	// A vacation reply is mail sent from the mailbox, so it pauses while
	// sending is suspended.
	if !email.AutoresponderEnabled || email.OutgoingSuspended {
		return p.removeManagedSieveScript(tenant, email.Address)
	}

	rendered, err := renderAutoresponderSieve(email.AutoresponderSubject, email.AutoresponderBody)
	if err != nil {
		return false, fmt.Errorf("autoresponder %s: %w", email.Address, err)
	}
	changed, err := writeMailboxHomeFile(tenant, email.Address, managedSieveFile, []byte(rendered))
	if err != nil {
		return false, fmt.Errorf("write autoresponder sieve for %s: %w", email.Address, err)
	}
	return changed, nil
}

func (p *Provisioner) removeManagedSieveScript(tenant *provisioner.TenantInfo, address string) (bool, error) {
	removed, err := removeMailboxHomeFile(tenant, address, managedSieveFile)
	if err != nil {
		return false, fmt.Errorf("remove autoresponder sieve for %s: %w", address, err)
	}
	return removed, nil
}

func (p *Provisioner) writeManagedFilterSieveScript(tenant *provisioner.TenantInfo, email provisioner.EmailInfo) (bool, error) {
	rendered, err := renderMailFiltersSieve(email.Filters, email.OutgoingSuspended)
	if err != nil {
		return false, fmt.Errorf("mail filters %s: %w", email.Address, err)
	}
	if rendered == "" {
		return p.removeManagedFilterSieveScript(tenant, email.Address)
	}
	changed, err := writeMailboxHomeFile(tenant, email.Address, managedFilterSieveFile, []byte(rendered))
	if err != nil {
		return false, fmt.Errorf("write mail filters sieve for %s: %w", email.Address, err)
	}
	return changed, nil
}

func (p *Provisioner) removeManagedFilterSieveScript(tenant *provisioner.TenantInfo, address string) (bool, error) {
	removed, err := removeMailboxHomeFile(tenant, address, managedFilterSieveFile)
	if err != nil {
		return false, fmt.Errorf("remove mail filters sieve for %s: %w", address, err)
	}
	return removed, nil
}

// writeMailboxHomeFile installs one agent-managed file in a mailbox's Dovecot
// home. The home and its parents below the tenant home are created as needed
// and handed to the tenant; a symlink anywhere on that path is refused.
func writeMailboxHomeFile(tenant *provisioner.TenantInfo, address, name string, data []byte) (bool, error) {
	home, path, err := tenantMailboxHome(tenant, address)
	if err != nil {
		return false, err
	}
	if tenant.UID <= 0 || tenant.GID <= 0 {
		return false, fmt.Errorf("tenant uid/gid must be positive (got uid=%d gid=%d)", tenant.UID, tenant.GID)
	}
	dir, err := ensureTenantPath(home, dovecotHomePerm, tenant.UID, tenant.GID, path...)
	if err != nil {
		return false, fmt.Errorf("create mailbox home: %w", err)
	}
	changed, writeErr := writeTenantFile(dir, name, data, managedSieveMode, tenant.UID, tenant.GID)
	if err := errors.Join(writeErr, dir.Close()); err != nil {
		return false, err
	}
	return changed, nil
}

// removeMailboxHomeFile removes one agent-managed file from a mailbox's
// Dovecot home and reports whether it existed. A missing home means there is
// nothing to remove; a symlink on the way is refused.
func removeMailboxHomeFile(tenant *provisioner.TenantInfo, address, name string) (bool, error) {
	home, path, err := tenantMailboxHome(tenant, address)
	if err != nil {
		return false, err
	}
	dir, ok, err := openTenantPath(home, path...)
	if err != nil || !ok {
		return false, err
	}
	removeErr := dir.Remove(name)
	closeErr := dir.Close()
	if errors.Is(removeErr, fs.ErrNotExist) {
		return false, closeErr
	}
	if err := errors.Join(removeErr, closeErr); err != nil {
		return false, err
	}
	return true, nil
}

func splitMailboxAddress(address string) (local, domain string, ok bool) {
	address = strings.ToLower(strings.TrimSpace(address))
	at := strings.LastIndex(address, "@")
	if at <= 0 || at == len(address)-1 {
		return "", "", false
	}
	local, domain = address[:at], address[at+1:]
	if !safeMailPathSegment(local) || !safeMailPathSegment(domain) {
		return "", "", false
	}
	return local, domain, true
}

func safeMailPathSegment(value string) bool {
	if value == "" || value == "." || value == ".." {
		return false
	}
	return !strings.ContainsAny(value, `/\`)
}

func renderAutoresponderSieve(subject, body string) (string, error) {
	subject = strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ").Replace(subject))
	body = normalizeSieveBody(body)
	if subject == "" {
		return "", fmt.Errorf("subject is required")
	}
	if strings.TrimSpace(body) == "" {
		return "", fmt.Errorf("body is required")
	}

	var sb strings.Builder
	sb.WriteString(`# Managed by phpanel-agent. Tenant autoresponder.
require ["vacation"];

vacation
  :days 1
  :subject "`)
	sb.WriteString(sieveQuotedString(subject))
	sb.WriteString(`"
text:
`)
	sb.WriteString(sieveMultilineText(body))
	sb.WriteString(`
.
;
`)
	return sb.String(), nil
}

// renderMailFiltersSieve renders the enabled filters. With pauseRedirects,
// redirect filters are validated but left out, as if disabled: a redirect
// sends mail from the mailbox.
func renderMailFiltersSieve(filters []provisioner.MailFilterInfo, pauseRedirects bool) (string, error) {
	enabled := make([]provisioner.MailFilterInfo, 0, len(filters))
	requires := map[string]bool{}
	for _, filter := range filters {
		if !filter.Enabled {
			continue
		}
		normalized, err := normalizeMailFilter(filter)
		if err != nil {
			return "", err
		}
		if pauseRedirects && normalized.Action == "redirect" {
			continue
		}
		if normalized.Field == "body" {
			requires["body"] = true
		}
		if normalized.Action == "fileinto" {
			requires["fileinto"] = true
		}
		enabled = append(enabled, normalized)
	}
	if len(enabled) == 0 {
		return "", nil
	}

	var sb strings.Builder
	sb.WriteString("# Managed by phpanel-agent. Tenant mailbox filters.\n")
	if len(requires) > 0 {
		sb.WriteString("require [")
		first := true
		for _, name := range []string{"body", "fileinto"} {
			if !requires[name] {
				continue
			}
			if !first {
				sb.WriteString(", ")
			}
			first = false
			sb.WriteString(`"`)
			sb.WriteString(name)
			sb.WriteString(`"`)
		}
		sb.WriteString("];\n")
	}
	sb.WriteString("\n")
	for _, filter := range enabled {
		sb.WriteString("if ")
		sb.WriteString(mailFilterSieveTest(filter))
		sb.WriteString(" {\n")
		sb.WriteString(mailFilterSieveAction(filter))
		sb.WriteString("}\n\n")
	}
	return sb.String(), nil
}

func normalizeMailFilter(filter provisioner.MailFilterInfo) (provisioner.MailFilterInfo, error) {
	filter.Field = strings.ToLower(strings.TrimSpace(filter.Field))
	filter.Operator = strings.ToLower(strings.TrimSpace(filter.Operator))
	filter.Value = strings.TrimSpace(filter.Value)
	filter.Action = strings.ToLower(strings.TrimSpace(filter.Action))
	filter.Destination = strings.TrimSpace(filter.Destination)
	if filter.Value == "" {
		return filter, fmt.Errorf("filter value is required")
	}
	if strings.ContainsAny(filter.Value, "\r\n") {
		return filter, fmt.Errorf("filter value cannot contain line breaks")
	}
	switch filter.Field {
	case "from", "to", "cc", "subject", "body":
	default:
		return filter, fmt.Errorf("unsupported filter field %q", filter.Field)
	}
	switch filter.Operator {
	case "contains", "is":
	default:
		return filter, fmt.Errorf("unsupported filter operator %q", filter.Operator)
	}
	switch filter.Action {
	case "keep", "discard":
		filter.Destination = ""
	case "redirect":
		if filter.Destination == "" || !strings.Contains(filter.Destination, "@") || strings.ContainsAny(filter.Destination, "\r\n") {
			return filter, fmt.Errorf("redirect destination is invalid")
		}
	case "fileinto":
		if filter.Destination == "" || strings.ContainsAny(filter.Destination, "\r\n") {
			return filter, fmt.Errorf("fileinto destination is invalid")
		}
	default:
		return filter, fmt.Errorf("unsupported filter action %q", filter.Action)
	}
	return filter, nil
}

func mailFilterSieveTest(filter provisioner.MailFilterInfo) string {
	match := ":" + filter.Operator
	value := sieveQuotedString(filter.Value)
	if filter.Field == "body" {
		return fmt.Sprintf(`body %s "%s"`, match, value)
	}
	header := map[string]string{
		"from":    "From",
		"to":      "To",
		"cc":      "Cc",
		"subject": "Subject",
	}[filter.Field]
	return fmt.Sprintf(`header %s "%s" "%s"`, match, header, value)
}

func mailFilterSieveAction(filter provisioner.MailFilterInfo) string {
	switch filter.Action {
	case "keep":
		return "  keep;\n  stop;\n"
	case "discard":
		return "  discard;\n  stop;\n"
	case "redirect":
		return fmt.Sprintf("  redirect \"%s\";\n  stop;\n", sieveQuotedString(filter.Destination))
	case "fileinto":
		return fmt.Sprintf("  fileinto \"%s\";\n  stop;\n", sieveQuotedString(filter.Destination))
	default:
		return ""
	}
}

func normalizeSieveBody(body string) string {
	body = strings.ReplaceAll(body, "\r\n", "\n")
	body = strings.ReplaceAll(body, "\r", "\n")
	return strings.TrimRight(body, "\n")
}

func sieveQuotedString(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	return value
}

func sieveMultilineText(value string) string {
	lines := strings.Split(value, "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, ".") {
			lines[i] = "." + line
		}
	}
	return strings.Join(lines, "\n")
}

func tenantRatelimitFragment(tenant *provisioner.TenantInfo) (string, error) {
	limit := tenant.Limits.OutboundMailPerHour
	if limit == 0 || len(tenant.Emails) == 0 {
		return "", nil
	}
	users := make([]string, 0, len(tenant.Emails))
	seen := map[string]struct{}{}
	for _, email := range tenant.Emails {
		address, _, _, err := parseMailboxAddress(email.Address)
		if err != nil {
			return "", fmt.Errorf("ratelimit user %q: %w", email.Address, err)
		}
		if _, ok := seen[address]; ok {
			continue
		}
		seen[address] = struct{}{}
		users = append(users, address)
	}
	sort.Strings(users)
	selector, err := rspamdUserSelector(users)
	if err != nil {
		return "", err
	}

	name := "phpanel_" + rspamdSafeRuleName(tenant.Username) + "_outbound"
	return fmt.Sprintf(`  %s = {
    selector = "%s";
    bucket = {
      burst = %d;
      rate = "%d / 1h";
      message = "Outbound rate limit exceeded for this tenant; try again later.";
    }
  }
`, name, selector, tenantOutboundBurst(limit), limit), nil
}

func (p *Provisioner) writeRspamdRatelimitConfig(tenantRules string) (bool, error) {
	if strings.TrimSpace(p.ratelimitPath) == "" {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(p.ratelimitPath), 0755); err != nil { // #nosec G301 -- rspamd config directories must be traversable by the rspamd service.
		return false, fmt.Errorf("create rspamd ratelimit dir: %w", err)
	}
	perHour := p.defaultOutboundPerHour
	if perHour <= 0 {
		perHour = defaultRspamdOutboundPerHour
	}
	burst := p.defaultOutboundBurst
	if burst <= 0 {
		burst = defaultRspamdOutboundBurst
	}
	body := fmt.Sprintf(`# Managed by phpanel-agent.
rates {
  authenticated_user = {
    selector = "user.lower";
    bucket = {
      burst = %d;
      rate = "%d / 1h";
      message = "Outbound rate limit exceeded; try again later.";
    }
  }
%s}
`, burst, perHour, tenantRules)
	return atomicWriteFile(p.ratelimitPath, []byte(body), 0644)
}

func tenantOutboundBurst(limit uint32) uint32 {
	if limit <= 1 {
		return limit
	}
	return limit * 2
}

func rspamdSafeRuleName(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r)
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	name := strings.Trim(b.String(), "_")
	if name == "" {
		return "tenant"
	}
	return name
}

type spamThresholds struct {
	greylist       float64
	addHeader      float64
	rewriteSubject float64
	reject         float64
}

func tenantSpamSettingsFragment(tenant *provisioner.TenantInfo, recipients []string) (string, error) {
	thresholds, ok := spamModeThresholds(tenant.SpamPolicy.Mode)
	if !ok {
		if spamPolicyIsEmpty(tenant.SpamPolicy) {
			return "", nil
		}
		return "", fmt.Errorf("unsupported spam policy mode %q", tenant.SpamPolicy.Mode)
	}
	if err := validateSpamScoreThreshold(tenant.SpamPolicy.ScoreThreshold); err != nil {
		return "", err
	}
	allow, err := normalizeSenderList("allowlist", tenant.SpamPolicy.Allowlist)
	if err != nil {
		return "", err
	}
	block, err := normalizeSenderList("blocklist", tenant.SpamPolicy.Blocklist)
	if err != nil {
		return "", err
	}
	if len(recipients) == 0 {
		return "", nil
	}
	subject := strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(tenant.SpamPolicy.SubjectPrefix)
	subject = strings.TrimSpace(rspamdUCLText(subject))
	if subject == "" {
		subject = "[SPAM]"
	}
	subject += " %s"

	// Anchor every action around the requested flag-as-spam threshold.
	// Moving only addHeader can invert the action ordering (for example,
	// rewrite-subject firing before add-header), so shift the other
	// thresholds by the same delta.
	if tenant.SpamPolicy.ScoreThreshold > 0 {
		delta := tenant.SpamPolicy.ScoreThreshold - thresholds.addHeader
		thresholds.greylist += delta
		thresholds.addHeader = tenant.SpamPolicy.ScoreThreshold
		thresholds.rewriteSubject += delta
		thresholds.reject += delta
	}

	safeName := rspamdSafeRuleName(tenant.Username)
	rcptList := strings.Join(quoteUCLStrings(recipients), ",")

	var b strings.Builder
	fmt.Fprintf(&b, `  phpanel_%s_spam_policy = {
    priority = medium;
    rcpt = [%s];
    apply {
      actions {
        greylist = %s;
        "add header" = %s;
        "rewrite subject" = %s;
        reject = %s;
      }
      subject = "%s";
    }
  }
`, safeName, rcptList, formatRspamdScore(thresholds.greylist), formatRspamdScore(thresholds.addHeader),
		formatRspamdScore(thresholds.rewriteSubject), formatRspamdScore(thresholds.reject), rspamdQuoteString(subject))

	// Allowlist: trusted senders bypass score-based spam actions for this
	// tenant's recipients. Higher priority than the score policy means the
	// sender match wins without weakening filtering for other tenants.
	if len(allow) > 0 {
		fmt.Fprintf(&b, `  phpanel_%s_allowlist = {
    priority = high;
    rcpt = [%s];
    from = [%s];
    apply {
      actions {
        reject = null;
        "rewrite subject" = null;
        "add header" = null;
        greylist = null;
      }
    }
  }
`, safeName, rcptList, strings.Join(quoteUCLStrings(allow), ","))
	}

	// Blocklist: insert a large positive symbol and set reject at zero so
	// rejection does not depend on the message's pre-existing score. Numeric
	// priority 4 outranks allowlist's "high" (3), making block win if an
	// entry appears in both lists.
	if len(block) > 0 {
		symbol := strings.ToUpper("PHPANEL_" + safeName + "_BLOCKLIST")
		fmt.Fprintf(&b, `  phpanel_%s_blocklist = {
    priority = 4;
    rcpt = [%s];
    from = [%s];
    apply {
      %s = %.1f;
      actions {
        reject = 0.0;
      }
    }
    symbols = ["%s"];
  }
`, safeName, rcptList, strings.Join(quoteUCLStrings(block), ","), symbol, blocklistSymbolScore, symbol)
	}

	return b.String(), nil
}

func spamPolicyIsEmpty(policy provisioner.MailSpamPolicy) bool {
	return strings.TrimSpace(policy.Mode) == "" && strings.TrimSpace(policy.SubjectPrefix) == "" &&
		len(policy.Allowlist) == 0 && len(policy.Blocklist) == 0 && policy.ScoreThreshold == 0
}

func validateSpamScoreThreshold(score float64) error {
	if math.IsNaN(score) || math.IsInf(score, 0) {
		return fmt.Errorf("spam score threshold must be finite")
	}
	if score < 0 || score > maxSpamScoreThreshold {
		return fmt.Errorf("spam score threshold must be between 0 and %.0f", maxSpamScoreThreshold)
	}
	return nil
}

func formatRspamdScore(score float64) string {
	// Threshold offsets are whole numbers, but floating-point arithmetic can
	// otherwise render an input such as 8.55 as 6.550000000000001. Keep nine
	// decimal places, which is well beyond useful rspamd score precision.
	const precision = 1_000_000_000.0
	score = math.Round(score*precision) / precision
	if score == 0 {
		score = 0 // Canonicalize negative zero.
	}
	value := strconv.FormatFloat(score, 'f', -1, 64)
	if !strings.Contains(value, ".") {
		value += ".0"
	}
	return value
}

// normalizeSenderList validates, lowercases, and de-duplicates sender
// addresses/domains for an allow/block list, preserving input order. Rspamd
// represents a whole-domain match as "@example.com", so bare domains are
// canonicalized to that form before rendering.
func normalizeSenderList(listName string, in []string) ([]string, error) {
	if len(in) > maxSpamSenderListEntries {
		return nil, fmt.Errorf("spam %s has %d entries; maximum is %d", listName, len(in), maxSpamSenderListEntries)
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for i, raw := range in {
		value, err := normalizeSenderMatcher(raw)
		if err != nil {
			return nil, fmt.Errorf("spam %s entry %d: %w", listName, i+1, err)
		}
		if _, dup := seen[value]; dup {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out, nil
}

func normalizeSenderMatcher(raw string) (string, error) {
	// Unlike a display prefix, a matcher must survive UCL rendering intact.
	// Dropping the local part of "$@example.org" would match the whole domain.
	if rspamdUCLText(raw) != raw {
		return "", fmt.Errorf("sender must not contain $ or control characters")
	}
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" {
		return "", fmt.Errorf("sender address or domain is required")
	}

	if strings.HasPrefix(value, "@") {
		domain := strings.TrimPrefix(value, "@")
		if !validSenderDomain(domain) {
			return "", fmt.Errorf("invalid sender domain")
		}
		return "@" + domain, nil
	}
	if !strings.Contains(value, "@") {
		if !validSenderDomain(value) {
			return "", fmt.Errorf("invalid sender domain")
		}
		return "@" + value, nil
	}

	parsed, err := stdmail.ParseAddress(value)
	if err != nil || parsed.Name != "" || strings.ToLower(parsed.Address) != value {
		return "", fmt.Errorf("invalid sender address")
	}
	address, domain, local, ok := splitAddress(value)
	if !ok || len(address) > 254 || len(local) > 64 || !validSenderDomain(domain) {
		return "", fmt.Errorf("invalid sender address")
	}
	return address, nil
}

func validSenderDomain(domain string) bool {
	if domain == "" || len(domain) > 253 || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			isLetter := r >= 'a' && r <= 'z'
			isDigit := r >= '0' && r <= '9'
			if !isLetter && !isDigit && r != '-' {
				return false
			}
		}
	}
	return true
}

func spamModeThresholds(mode string) (spamThresholds, bool) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case provisioner.MailSpamModeStrict:
		return spamThresholds{greylist: 3, addHeader: 4, rewriteSubject: 6, reject: 10}, true
	case provisioner.MailSpamModeRelaxed:
		return spamThresholds{greylist: 8, addHeader: 10, rewriteSubject: 15, reject: 25}, true
	case provisioner.MailSpamModeStandard:
		return spamThresholds{greylist: 4, addHeader: 6, rewriteSubject: 10, reject: 15}, true
	default:
		return spamThresholds{}, false
	}
}

func tenantRecipientAddresses(tenant *provisioner.TenantInfo, unverified map[string]struct{}) []string {
	seen := map[string]struct{}{}
	for _, email := range tenant.Emails {
		addRecipientAddress(seen, email.Address)
	}
	for _, fwd := range tenant.Forwarders {
		addRecipientAddress(seen, fwd.Source)
	}
	recipients := make([]string, 0, len(seen))
	for address := range seen {
		_, domain, _ := strings.Cut(address, "@")
		if _, skip := unverified[domain]; skip {
			continue
		}
		recipients = append(recipients, address)
	}
	sort.Strings(recipients)
	return recipients
}

func addRecipientAddress(seen map[string]struct{}, address string) {
	address = strings.ToLower(strings.TrimSpace(address))
	if address == "" {
		return
	}
	seen[address] = struct{}{}
}

func quoteUCLStrings(values []string) []string {
	quoted := make([]string, 0, len(values))
	for _, value := range values {
		quoted = append(quoted, `"`+rspamdQuoteString(value)+`"`)
	}
	return quoted
}

func (p *Provisioner) writeRspamdSettingsConfig(tenantSettings string) (bool, error) {
	if strings.TrimSpace(p.spamSettingsPath) == "" {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(p.spamSettingsPath), 0755); err != nil { // #nosec G301 -- rspamd config directories must be traversable by the rspamd service.
		return false, fmt.Errorf("create rspamd settings dir: %w", err)
	}
	body := fmt.Sprintf(`# Managed by phpanel-agent.
%s`, tenantSettings)
	return atomicWriteFile(p.spamSettingsPath, []byte(body), 0644)
}

// rspamdQuoteString renders raw for a UCL double-quoted string in the
// node-wide rspamd config.
func rspamdQuoteString(raw string) string {
	raw = strings.ReplaceAll(rspamdUCLText(raw), `\`, `\\`)
	raw = strings.ReplaceAll(raw, `"`, `\"`)
	return raw
}

// rspamdUCLText drops what a UCL quoted string cannot carry literally.
// libucl refuses control characters, which would stop rspamd for every
// tenant. "$" starts a variable reference, and libucl's "$$" escape only
// works in a string that also expands a variable.
func rspamdUCLText(raw string) string {
	return strings.Map(func(r rune) rune {
		if r == '$' || unicode.IsControl(r) {
			return -1
		}
		return r
	}, raw)
}

// writeDomainsList publishes only verified, locally routed mail domains.
func writeDomainsList(dir string, tenant *provisioner.TenantInfo, domains []string) (bool, error) {
	remote := make(map[string]struct{})
	for _, d := range tenant.Domains {
		if strings.EqualFold(strings.TrimSpace(d.MailRouting), provisioner.MailRoutingRemote) {
			remote[strings.ToLower(strings.TrimSpace(d.Name))] = struct{}{}
		}
	}
	var sb strings.Builder
	for _, n := range domains {
		if _, skip := remote[n]; skip {
			continue
		}
		// Postfix's virtual_mailbox_domains is a hash:lookup map;
		// the value just has to be non-empty. "OK" is the
		// idiomatic placeholder.
		fmt.Fprintf(&sb, "%s\tOK\n", n)
	}
	return atomicWriteFile(filepath.Join(dir, "domains"), []byte(sb.String()), 0644)
}

// appendFile reads `path` and appends its content to sb. Missing
// files are silently skipped — that's the steady state for a
// tenant that hasn't created any aliases yet.
func appendFile(sb *strings.Builder, path string) {
	body, err := os.ReadFile(path) // #nosec G304 -- path is composed inside aggregate() from agent-managed tenants/<name>/<map> entries
	if err != nil {
		return
	}
	if len(body) == 0 {
		return
	}
	sb.Write(body)
	if !strings.HasSuffix(string(body), "\n") {
		sb.WriteByte('\n')
	}
}

func appendUniquePostfixMap(sb *strings.Builder, path, mapName, tenantName string, seen map[string]string) error {
	body, err := os.ReadFile(path) // #nosec G304 -- path is composed inside aggregate() from agent-managed tenants/<name>/<map> entries
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read %s for tenant %q: %w", mapName, tenantName, err)
	}
	text := string(body)
	if err := checkPostfixMapKeys(text, mapName, tenantName, seen); err != nil {
		return err
	}
	sb.WriteString(text)
	if text != "" && !strings.HasSuffix(text, "\n") {
		sb.WriteByte('\n')
	}
	return nil
}

func checkPostfixMapKeys(text, mapName, tenantName string, seen map[string]string) error {
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		key := strings.ToLower(fields[0])
		if previousTenant, ok := seen[key]; ok {
			return fmt.Errorf("duplicate %s key %q in tenant %q; already emitted by tenant %q", mapName, key, tenantName, previousTenant)
		}
		seen[key] = tenantName
	}
	return nil
}

// checkMailClaims checks the prospective aggregate before the candidate
// fragment becomes visible to another tenant's rebuild. reloadMu is held.
func (p *Provisioner) checkMailClaims(username, mapName, candidate string) error {
	seen := make(map[string]string)
	if err := checkMailClaimKeys(candidate, mapName, username, seen); err != nil {
		return err
	}
	// A transport for a web alias or subdomain must not route mail
	// authorized by another tenant's local or SMTP login maps.
	senderClaim := mapName == loginSenderMapFile || mapName == senderTransportMapFile
	if senderClaim && len(seen) == 0 {
		return nil
	}
	claimMaps := []string{mapName}
	if senderClaim {
		claimMaps = []string{loginSenderMapFile, senderLoginMapFile, senderTransportMapFile}
	}
	root := filepath.Join(p.dataDir, "tenants")
	entries, err := os.ReadDir(root)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read tenant mail claims: %w", err)
	}
	for _, entry := range entries {
		if !entry.IsDir() || entry.Name() == username {
			continue
		}
		for _, claimMap := range claimMaps {
			path := filepath.Join(root, entry.Name(), claimMap)
			body, err := os.ReadFile(path) // #nosec G304 -- root and entry are from the agent-managed fragment directory
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return fmt.Errorf("read %s for tenant %q: %w", claimMap, entry.Name(), err)
			}
			if !senderClaim {
				if err := checkPostfixMapKeys(string(body), mapName, entry.Name(), seen); err != nil {
					return err
				}
				continue
			}
			claims := make(map[string]string)
			if err := checkMailClaimKeys(string(body), claimMap, entry.Name(), claims); err != nil {
				return err
			}
			for key := range claims {
				if _, conflict := seen[key]; conflict {
					return fmt.Errorf("duplicate %s key %q in tenant %q; already emitted by tenant %q", mapName, key, username, entry.Name())
				}
			}
		}
	}
	return nil
}

// postfixDatabaseCurrent reports whether postmap's compiled output exists as
// a regular file and is at least as new as its source. Merely checking for
// existence strands an older .db after postmap fails partway through a source
// update: the next reconcile sees unchanged source bytes and would otherwise
// skip the only step that can finish convergence.
func postfixDatabaseCurrent(sourcePath string) (bool, error) {
	sourceInfo, err := os.Stat(sourcePath)
	if err != nil {
		return false, fmt.Errorf("stat postfix map source %s: %w", sourcePath, err)
	}
	databasePath := sourcePath + ".db"
	databaseInfo, err := os.Lstat(databasePath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("stat postfix map database %s: %w", databasePath, err)
	}
	if !databaseInfo.Mode().IsRegular() {
		return false, nil
	}
	return !databaseInfo.ModTime().Before(sourceInfo.ModTime()), nil
}

// postmap invokes Postfix's hash-map builder on the given file. Kept
// as a method so Provision and Deprovision share the invocation
// wrapper (return-code check and error wrapping).
func (p *Provisioner) postmap(ctx context.Context, path string) error {
	res, err := p.exec.Run(ctx, "postmap", path)
	if err != nil {
		return fmt.Errorf("postmap %s: %w", path, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("postmap %s exited %d: %s", path, res.ExitCode, res.Stderr)
	}
	return nil
}

func (p *Provisioner) markReloadRequired() error {
	path := filepath.Join(p.dataDir, reloadRequiredFile)
	if _, err := atomicWriteFile(path, []byte("pending\n"), 0600); err != nil {
		return fmt.Errorf("persist mail reload requirement: %w", err)
	}
	return nil
}

// reloadPendingServices retries a reload left behind by an earlier failed
// Provision. The caller holds reloadMu across all file mutations and this
// method, so clearing the marker cannot erase a concurrent tenant's newer
// reload requirement.
func (p *Provisioner) reloadPendingServices(ctx context.Context) (bool, error) {
	path := filepath.Join(p.dataDir, reloadRequiredFile)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("stat mail reload requirement: %w", err)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("mail reload requirement %s is not a regular file", path)
	}
	if err := p.reloadServices(ctx); err != nil {
		return false, err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("clear mail reload requirement: %w", err)
	}
	return true, nil
}

// reloadServices reloads Postfix and Dovecot so they pick up config
// changes, and rspamd, which signs DKIM on every mail node, so key map,
// ratelimit and spam settings changes take effect without an agent
// restart. OpenDKIM only verifies and reads nothing the provisioner writes.
func (p *Provisioner) reloadServices(ctx context.Context) error {
	for _, svc := range []string{"postfix", "dovecot", "rspamd"} {
		res, err := p.exec.Run(ctx, "systemctl", "reload", svc)
		if err != nil {
			return fmt.Errorf("reload %s: %w", svc, err)
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("reload %s exited %d: %s", svc, res.ExitCode, res.Stderr)
		}
	}
	return nil
}
