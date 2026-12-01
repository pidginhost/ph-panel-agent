package knot

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
	"github.com/pidginhost/phpanel-server-agent/internal/knotctl"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

var (
	validZoneRe   = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,253}[a-zA-Z0-9])?$`)
	validKnotIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	validLabelRe  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

func validateZone(zone string) error {
	if !validZoneRe.MatchString(zone) {
		return fmt.Errorf("invalid zone name %q", zone)
	}
	return nil
}

// normalizeMNAME validates an SOA MNAME from the panel as a hostname and
// returns it absolute. Empty stays empty: keep the zone's current MNAME.
func normalizeMNAME(mname string) (string, error) {
	if mname == "" {
		return "", nil
	}
	name := strings.TrimSuffix(mname, ".")
	if len(name) > 253 {
		return "", fmt.Errorf("invalid SOA MNAME %q", mname)
	}
	for _, label := range strings.Split(name, ".") {
		if !validLabelRe.MatchString(label) {
			return "", fmt.Errorf("invalid SOA MNAME %q", mname)
		}
	}
	return name + ".", nil
}

func validateKnotID(field, value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s is required", field)
	}
	if value != strings.TrimSpace(value) || !validKnotIDRe.MatchString(value) {
		return fmt.Errorf("invalid %s %q", field, value)
	}
	return nil
}

func validatePrimaryZoneConfig(cfg PrimaryZoneConfig) error {
	if err := validateKnotID("acl", cfg.ACL); err != nil {
		return err
	}
	for _, remote := range cfg.NotifyRemotes {
		if err := validateKnotID("notify remote", remote); err != nil {
			return err
		}
	}
	return nil
}

// Provisioner manages DNS zones in Knot DNS via the knotc CLI.
type Provisioner struct {
	exec            platform.Executor
	ownership       OwnershipStore
	primaryTemplate func() (string, error)
	tenantZone      func(zone string) (bool, error)
	roles           ZoneRoles
}

// NewProvisioner returns a Knot DNS provisioner using the given executor.
func NewProvisioner(exec platform.Executor) *Provisioner {
	return &Provisioner{exec: exec}
}

func (p *Provisioner) Name() string { return "dns" }

// Provision creates zones for each domain in tenant.Domains, deletes zones
// for any domains in tenant.RemovedDomains, and syncs DNS records.
func (p *Provisioner) Provision(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	result := &provisioner.Result{}

	if err := p.deleteRemovedZones(ctx, tenant, result); err != nil {
		return nil, err
	}

	// Invalid SOA MNAME input and record-sync failures are collected per
	// zone rather than aborting the loop: the other domains should still be
	// provisioned. But a zone failure must not be reported as success — the
	// agent is a desired-state reconciler, so the failure is surfaced after
	// every domain has been attempted and an idempotent re-push converges
	// the affected zones.
	var zoneErrs []error
	for _, domain := range tenant.Domains {
		if _, err := normalizeMNAME(domain.SOAMName); err != nil {
			slog.Error("dns zone rejected", "zone", domain.Name, "tenant", tenant.Username, "error", err)
			result.Messages = append(result.Messages, fmt.Sprintf("zone rejected: %s: %v", domain.Name, err))
			zoneErrs = append(zoneErrs, fmt.Errorf("zone %s: %w", domain.Name, err))
			continue
		}
		created, err := p.ensureZone(ctx, domain.Name, domain.SOAMName)
		if errors.Is(err, dnscluster.ErrSecondaryZone) {
			// The cluster serves this domain from another primary: no local
			// zone or records, and the tenant's other domains still converge.
			slog.Warn("dns zone refused", "zone", domain.Name, "tenant", tenant.Username, "error", err)
			result.Messages = append(result.Messages, fmt.Sprintf("zone refused: %s: %v", domain.Name, err))
			zoneErrs = append(zoneErrs, err)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("create zone %s: %w", domain.Name, err)
		}
		// A zone that was already configured is not drift; counting it
		// made every reconcile pass look like a corrected change.
		if created {
			result.Changed++
			result.Messages = append(result.Messages, "zone created: "+domain.Name)
		}

		// Sync DNS records for every domain (empty desired = clear user records).
		recordsChanged, err := p.syncRecords(ctx, domain.Name, domain.DNSRecords)
		if err != nil {
			slog.Error("dns record sync failed", "zone", domain.Name, "tenant", tenant.Username, "error", err)
			result.Messages = append(result.Messages, fmt.Sprintf("record sync failed: %s: %v", domain.Name, err))
			zoneErrs = append(zoneErrs, fmt.Errorf("zone %s: record sync: %w", domain.Name, err))
		} else if recordsChanged {
			result.Changed++
			result.Messages = append(result.Messages, fmt.Sprintf("records synced: %s (%d records)", domain.Name, len(domain.DNSRecords)))
		}
	}

	if len(zoneErrs) > 0 {
		return nil, fmt.Errorf("dns provisioning failed for %d zone(s): %w", len(zoneErrs), errors.Join(zoneErrs...))
	}

	return result, nil
}

// Deprovision deletes zones for all domains belonging to the tenant.
func (p *Provisioner) Deprovision(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	result := &provisioner.Result{}

	for _, domain := range tenant.Domains {
		if err := p.deleteTenantZone(ctx, domain.Name, result); err != nil {
			return nil, err
		}
	}

	return result, nil
}

func (p *Provisioner) deleteRemovedZones(ctx context.Context, tenant *provisioner.TenantInfo, result *provisioner.Result) error {
	for _, removed := range tenant.RemovedDomains {
		if err := p.deleteTenantZone(ctx, removed.Name, result); err != nil {
			return err
		}
	}
	return nil
}

// deleteTenantZone removes the zone of a deleted tenant or removed domain.
// A secondary copy the DNS cluster owns is kept: it serves another node's
// primary and only a cluster apply removes it.
func (p *Provisioner) deleteTenantZone(ctx context.Context, zone string, result *provisioner.Result) error {
	if err := validateZone(zone); err != nil {
		return fmt.Errorf("delete zone %s: %w", zone, err)
	}
	kept := false
	err := p.withConfLock(ctx, func() error {
		var err error
		if kept, err = p.ownedSecondary(zone); err != nil || kept {
			return err
		}
		return p.deleteZoneLocked(ctx, zone)
	})
	if err != nil {
		return fmt.Errorf("delete zone %s: %w", zone, err)
	}
	if kept {
		result.Messages = append(result.Messages, "zone kept as a dns cluster secondary: "+zone)
		return nil
	}
	result.Changed++
	result.Messages = append(result.Messages, "zone deleted: "+zone)
	return nil
}

// Suspend leaves the tenant's zones active, but deletes the zones of domains
// it removed: no later pass sees that removal.
func (p *Provisioner) Suspend(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	result := &provisioner.Result{}
	if err := p.deleteRemovedZones(ctx, tenant, result); err != nil {
		return nil, err
	}
	return result, nil
}

// Resume deletes the zones of domains removed in the same change; suspension
// did not touch the others.
func (p *Provisioner) Resume(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	return p.Suspend(ctx, tenant)
}

// SyncRecords synchronizes DNS records in a zone — implemented in records.go.
func (p *Provisioner) SyncRecords(ctx context.Context, zone string, desired []provisioner.DNSRecord) error {
	_, err := p.syncRecords(ctx, zone, desired)
	return err
}

// parseZoneRole extracts the role token from `knotc zone-status`
// output. Knot 3.5+ (Ubuntu 26.04, Debian 13) prints `role: <role>`;
// earlier releases used `type: <role>`. Both keys are recognised.
// Returns "" when neither is present.
func parseZoneRole(s string) string {
	var legacyType string
	for _, line := range strings.Split(s, "\n") {
		for _, rawField := range strings.Split(line, "|") {
			field := strings.TrimSpace(rawField)
			if strings.HasPrefix(field, "[") {
				if closeBracket := strings.IndexByte(field, ']'); closeBracket >= 0 {
					field = strings.TrimSpace(field[closeBracket+1:])
				}
			}

			key, value, ok := strings.Cut(field, ":")
			if !ok {
				continue
			}
			values := strings.Fields(value)
			if len(values) == 0 {
				continue
			}
			switch strings.TrimSpace(key) {
			case "role":
				return values[0]
			case "type":
				legacyType = values[0]
			}
		}
	}
	return legacyType
}

// zoneRoleIsSecondary reports whether a role token denotes a secondary
// (replica) zone. Knot reports "slave"; some builds use "secondary".
func zoneRoleIsSecondary(role string) bool {
	return role == "slave" || role == "secondary"
}

// isZoneSecondary queries Knot zone-status to check whether a zone is a
// secondary (replica), so SyncRecords can skip zone edits Knot rejects
// on secondaries.
func (p *Provisioner) isZoneSecondary(ctx context.Context, zone string) (bool, error) {
	zoneWithDot := zone
	if !strings.HasSuffix(zoneWithDot, ".") {
		zoneWithDot += "."
	}
	res, err := p.exec.Run(ctx, "knotc", "zone-status", zoneWithDot)
	if err != nil {
		return false, fmt.Errorf("zone-status %s: %w", zone, err)
	}
	if res.ExitCode != 0 {
		return false, nil // zone may not exist yet — not secondary
	}
	return zoneRoleIsSecondary(parseZoneRole(res.Stdout)), nil
}

// IsSecondary is the exported version for use by tests.
func (p *Provisioner) IsSecondary(ctx context.Context, zone string) bool {
	secondary, _ := p.isZoneSecondary(ctx, zone)
	return secondary
}

// Validate checks that the knotc binary is reachable and Knot DNS is running.
func (p *Provisioner) Validate(ctx context.Context) error {
	res, err := p.exec.Run(ctx, "knotc", "status")
	if err != nil {
		return fmt.Errorf("knotc not available: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("knotc status failed (exit %d): %s", res.ExitCode, knotctl.Output(res))
	}
	return nil
}

// CreateZone adds a zone to Knot DNS configuration using a conf
// transaction. On error after conf-begin, conf-abort is called to
// roll back.
//
// Idempotent: if the zone is already in the static config (reconciler
// periodic re-Provision is the common case), the call avoids conf-set
// without re-running conf-set. Without this short-circuit, repeated
// conf-set on an existing zone produces version-dependent behaviour —
// Knot >=3.3 rejects it, aborting the reconciler's loop at the
// first zone.
//
// We use `conf-read zone[<name>]` (config-only, no transaction
// required, exit 0 means the section exists) rather than
// `zone-status` so the probe matches what conf-set actually mutates.
// CreateZone adds the zone to Knot when it is not configured yet, repairs a
// configured primary that is missing its bootstrap SOA, and reports whether it
// changed either state. The reconciler calls this on every pass, so the caller
// needs the changed/already-converged distinction to avoid false drift.
// It keeps the zone's current SOA MNAME.
func (p *Provisioner) CreateZone(ctx context.Context, zone string) (bool, error) {
	return p.ensureZone(ctx, zone, "")
}

// ensureZone is CreateZone that also converges an agent-managed primary SOA
// to mname (empty keeps the current one) and the current expire.
func (p *Provisioner) ensureZone(ctx context.Context, zone, mname string) (bool, error) {
	if err := validateZone(zone); err != nil {
		return false, err
	}
	mname, err := normalizeMNAME(mname)
	if err != nil {
		return false, err
	}
	// The role check, the existence probe and the creation share one hold
	// of the configuration lock, so a cluster apply cannot create the zone
	// as a secondary in between.
	var exists bool
	if err := p.withConfLock(ctx, func() error {
		if err := p.refuseSecondary(zone); err != nil {
			return err
		}
		var err error
		if exists, err = p.zoneConfExists(ctx, zone); err != nil {
			return fmt.Errorf("create zone idempotency check: %w", err)
		}
		if exists {
			return nil
		}
		_, err = p.confTxnLocked(ctx, func() error {
			if err := p.runKnotcInTxn(ctx, "conf-set", "zone["+zone+"]"); err != nil {
				return err
			}
			tmpl, err := p.tenantTemplate()
			if err != nil || tmpl == "" {
				return err
			}
			return p.runKnotcInTxn(ctx, "conf-set", "zone["+zone+"].template", tmpl)
		})
		return err
	}); err != nil {
		return false, err
	}
	if exists {
		secondary, err := p.zoneConfIsSecondary(ctx, zone)
		if err != nil {
			return false, fmt.Errorf("check role for configured zone %s: %w", zone, err)
		}
		if secondary {
			// A secondary can legitimately have no SOA while its initial transfer
			// is pending. Seeding local bootstrap records would conflict with the
			// primary data it is configured to receive.
			return false, nil
		}
		if err := p.bindPrimaryTemplate(ctx, zone); err != nil {
			return false, fmt.Errorf("bind template for %s: %w", zone, err)
		}
		soa, err := p.readZoneSOA(ctx, zone)
		if err != nil {
			return false, fmt.Errorf("check SOA for configured zone %s: %w", zone, err)
		}
		if soa == nil {
			if err := p.seedDefaultSOA(ctx, zone, mname); err != nil {
				return false, fmt.Errorf("repair missing SOA for %s: %w", zone, err)
			}
			return true, nil
		}
		if !soaNeedsUpdate(soa, zone, mname) {
			return false, nil
		}
		changed, err := p.reconcileSOA(ctx, zone, mname)
		if err != nil {
			return false, fmt.Errorf("update SOA for %s: %w", zone, err)
		}
		return changed, nil
	}

	// Knot rejects zone-commit on a zone with no SOA, so a freshly
	// registered zone is unwriteable until one is seeded. Set a
	// default SOA in a zone transaction; subsequent SyncRecords calls
	// will run zone-begin/commit on a zone that already has a valid
	// apex. The defaults are conservative — NS at the zone apex, a
	// hostmaster email derived from the zone name, and standard
	// timer values. Operators can override later by editing the zone directly.
	if err := p.seedDefaultSOA(ctx, zone, mname); err != nil {
		return false, fmt.Errorf("seed SOA for %s: %w", zone, err)
	}
	return true, nil
}

type soaRecord struct {
	ttl        uint32
	primary    string
	hostmaster string
	serial     uint32
	refresh    uint32
	retry      uint32
	expire     uint32
	minimum    uint32
}

func (p *Provisioner) readZoneSOA(ctx context.Context, zone string) (*soaRecord, error) {
	zoneWithDot := zone
	if !strings.HasSuffix(zoneWithDot, ".") {
		zoneWithDot += "."
	}
	res, err := p.exec.Run(ctx, "knotc", "zone-read", zoneWithDot, "@", "SOA")
	if err != nil {
		return nil, fmt.Errorf("zone-read %s @ SOA: %w", zoneWithDot, err)
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("zone-read %s @ SOA failed (exit %d): %s", zoneWithDot, res.ExitCode, knotctl.Output(res))
	}
	return parseSOARecord(res.Stdout, zoneWithDot)
}

func (p *Provisioner) getZoneSOA(ctx context.Context, zoneWithDot string) (*soaRecord, error) {
	res, err := p.exec.Run(ctx, "knotc", "zone-get", zoneWithDot, "@", "SOA")
	if err != nil {
		return nil, fmt.Errorf("zone-get %s @ SOA: %w", zoneWithDot, err)
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("zone-get %s @ SOA failed (exit %d): %s", zoneWithDot, res.ExitCode, knotctl.Output(res))
	}
	return parseSOARecord(res.Stdout, zoneWithDot)
}

func parseSOARecord(output, zoneWithDot string) (*soaRecord, error) {
	var recordLine string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if recordLine != "" {
			return nil, fmt.Errorf("multiple SOA records returned for %s", zoneWithDot)
		}
		recordLine = line
	}
	if recordLine == "" {
		// A configured zone left incomplete by an interrupted earlier pass has
		// no answer to this owner/type-filtered read and needs the idempotent seed.
		return nil, nil
	}

	if strings.HasPrefix(recordLine, "[") {
		if prefixEnd := strings.Index(recordLine, "] "); prefixEnd >= 0 {
			recordLine = recordLine[prefixEnd+2:]
		}
	}
	fields := strings.Fields(recordLine)
	if len(fields) != 10 || !strings.EqualFold(fields[0], zoneWithDot) || fields[2] != "SOA" {
		return nil, fmt.Errorf("malformed SOA record returned for %s", zoneWithDot)
	}

	parseUint32 := func(field, value string) (uint32, error) {
		parsed, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return 0, fmt.Errorf("invalid SOA %s for %s: %w", field, zoneWithDot, err)
		}
		return uint32(parsed), nil
	}

	ttl, err := parseUint32("TTL", fields[1])
	if err != nil {
		return nil, err
	}
	serial, err := parseUint32("serial", fields[5])
	if err != nil {
		return nil, err
	}
	refresh, err := parseUint32("refresh", fields[6])
	if err != nil {
		return nil, err
	}
	retry, err := parseUint32("retry", fields[7])
	if err != nil {
		return nil, err
	}
	expire, err := parseUint32("expire", fields[8])
	if err != nil {
		return nil, err
	}
	minimum, err := parseUint32("minimum", fields[9])
	if err != nil {
		return nil, err
	}

	return &soaRecord{
		ttl:        ttl,
		primary:    fields[3],
		hostmaster: fields[4],
		serial:     serial,
		refresh:    refresh,
		retry:      retry,
		expire:     expire,
		minimum:    minimum,
	}, nil
}

const (
	defaultSOATTLSeconds     = 3600
	defaultSOARefreshSeconds = 3600
	defaultSOARetrySeconds   = 600
	// Secondaries keep serving for 14 days without reaching their primary.
	defaultSOAExpireSeconds = 1209600
	legacySOAExpireSeconds  = 604800
	legacySOAMinimumSeconds = 3600
	soaNegativeTTLSeconds   = 60
)

func isLegacyBootstrapSOA(soa *soaRecord, zone string) bool {
	zoneWithDot := ensureTrailingDot(zone)
	return soa.ttl == defaultSOATTLSeconds &&
		strings.EqualFold(soa.primary, zoneWithDot) &&
		strings.EqualFold(soa.hostmaster, "hostmaster."+zoneWithDot) &&
		soa.refresh == defaultSOARefreshSeconds &&
		soa.retry == defaultSOARetrySeconds &&
		soa.expire == legacySOAExpireSeconds &&
		soa.minimum == legacySOAMinimumSeconds
}

// isAgentManagedSOA reports whether soa still has the timers and RNAME this
// agent seeds, with either expire it has used. Any other SOA is operator
// managed and outside desired state. The MNAME is the panel's to set.
func isAgentManagedSOA(soa *soaRecord, zone string) bool {
	return soa.ttl == defaultSOATTLSeconds &&
		strings.EqualFold(soa.hostmaster, "hostmaster."+ensureTrailingDot(zone)) &&
		soa.refresh == defaultSOARefreshSeconds &&
		soa.retry == defaultSOARetrySeconds &&
		(soa.expire == defaultSOAExpireSeconds || soa.expire == legacySOAExpireSeconds) &&
		soa.minimum == soaNegativeTTLSeconds
}

// soaNeedsUpdate reports whether an agent-managed SOA differs from the
// absolute mname (empty keeps the current one) or the current timers.
func soaNeedsUpdate(soa *soaRecord, zone, mname string) bool {
	return isLegacyBootstrapSOA(soa, zone) || isAgentManagedSOA(soa, zone) &&
		(soa.expire != defaultSOAExpireSeconds || (mname != "" && !strings.EqualFold(soa.primary, mname)))
}

// nextSOASerial is the RFC 1982 successor of serial, skipping 0, which some
// DNS tooling reads as an unset serial.
func nextSOASerial(serial uint32) uint32 {
	if serial == ^uint32(0) {
		return 1
	}
	return serial + 1
}

func (soa *soaRecord) data() string {
	return fmt.Sprintf("%s %s %d %d %d %d %d",
		soa.primary, soa.hostmaster, soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum)
}

// reconcileSOA sets an agent-managed SOA's MNAME to mname (empty keeps the
// current one) and converges its timers, including legacy bootstrap SOAs,
// with a new serial so secondaries transfer it.
func (p *Provisioner) reconcileSOA(ctx context.Context, zone, mname string) (bool, error) {
	return p.replaceSOA(ctx, zone, func(soa *soaRecord) *soaRecord {
		if !soaNeedsUpdate(soa, zone, mname) {
			return nil
		}
		next := *soa
		if mname != "" {
			next.primary = mname
		}
		next.serial = nextSOASerial(soa.serial)
		next.expire = defaultSOAExpireSeconds
		next.minimum = soaNegativeTTLSeconds
		return &next
	})
}

// replaceSOA replaces the zone's SOA with rewrite(current) in one zone
// transaction, or leaves it when rewrite returns nil. The in-transaction read
// closes the race between the caller's drift probe and replacement.
func (p *Provisioner) replaceSOA(ctx context.Context, zone string, rewrite func(*soaRecord) *soaRecord) (bool, error) {
	zoneWithDot := ensureTrailingDot(zone)
	release, err := knotctl.Transactions.Zone(ctx, zoneWithDot)
	if err != nil {
		return false, fmt.Errorf("wait for Knot zone %s: %w", zoneWithDot, err)
	}
	defer release()
	if err := p.zoneBegin(ctx, zoneWithDot); err != nil {
		return false, err
	}
	abortWith := func(cause error) error {
		if abortErr := knotctl.AbortZone(ctx, p.exec, zoneWithDot); abortErr != nil {
			return errors.Join(cause, fmt.Errorf("abort SOA update: %w", abortErr))
		}
		return cause
	}

	soa, err := p.getZoneSOA(ctx, zoneWithDot)
	if err != nil {
		return false, abortWith(err)
	}
	if soa == nil {
		return false, abortWith(fmt.Errorf("SOA disappeared during update"))
	}
	next := rewrite(soa)
	if next == nil {
		if err := knotctl.AbortZone(ctx, p.exec, zoneWithDot); err != nil {
			return false, fmt.Errorf("abort unchanged SOA update: %w", err)
		}
		return false, nil
	}

	res, err := p.exec.Run(ctx, "knotc", "zone-unset", zoneWithDot, zoneWithDot, "SOA")
	if err != nil {
		return false, abortWith(fmt.Errorf("zone-unset SOA: %w", err))
	}
	if res.ExitCode != 0 {
		return false, abortWith(fmt.Errorf("zone-unset SOA failed (exit %d): %s%s", res.ExitCode, res.Stdout, res.Stderr))
	}

	ttl := strconv.FormatUint(uint64(next.ttl), 10)
	res, err = p.exec.Run(ctx, "knotc", "zone-set", zoneWithDot, zoneWithDot, ttl, "SOA", next.data())
	if err != nil {
		return false, abortWith(fmt.Errorf("zone-set SOA: %w", err))
	}
	if res.ExitCode != 0 {
		return false, abortWith(fmt.Errorf("zone-set SOA failed (exit %d): %s%s", res.ExitCode, res.Stdout, res.Stderr))
	}

	if err := p.commitSOAReplacement(ctx, zoneWithDot); err != nil {
		return false, abortWith(err)
	}
	return true, nil
}

func (p *Provisioner) commitSOAReplacement(ctx context.Context, zoneWithDot string) error {
	res, err := p.exec.Run(ctx, "knotc", "zone-commit", zoneWithDot)
	if err != nil {
		return fmt.Errorf("zone-commit %s: %w", zoneWithDot, err)
	}
	if res.ExitCode != 0 {
		// Unlike idempotent seed transactions, an SOA replacement always
		// unsets and replaces different data. "No active transaction" therefore
		// means the required mutation was lost, not that desired state was reached.
		return fmt.Errorf("zone-commit %s failed (exit %d): %s", zoneWithDot, res.ExitCode, knotctl.Output(res))
	}
	return nil
}

// seedDefaultSOA creates the SOA record Knot requires for a freshly
// registered zone, naming the absolute mname as primary (the zone itself when
// empty). soaNegativeTTLSeconds bounds how long resolvers cache a negative
// answer for zones that carry transient ACME DNS-01 records.
func (p *Provisioner) seedDefaultSOA(ctx context.Context, zone, mname string) (err error) {
	zoneWithDot := ensureTrailingDot(zone)
	primaryNS := zoneWithDot
	soaPrimary := zoneWithDot
	if mname != "" {
		soaPrimary = mname
	}
	hostmaster := "hostmaster." + zoneWithDot
	// SOA fields: <primary> <hostmaster> <serial> <refresh> <retry> <expire> <minimum>
	//
	// The minimum is the negative-cache TTL (RFC 2308): resolvers remember
	// "this name does not exist" for min(SOA TTL, minimum). These zones
	// serve ACME DNS-01 challenges, where the challenge name is queried
	// before it exists and removed again straight after, so an hour here
	// meant one failed attempt poisoned the public resolvers the next
	// attempt checks -- reissue then failed for an hour regardless of the
	// record actually being present. A minute still absorbs a retry storm
	// without stranding issuance.
	soa := fmt.Sprintf("%s %s 1 %d %d %d %d", soaPrimary, hostmaster,
		defaultSOARefreshSeconds, defaultSOARetrySeconds, defaultSOAExpireSeconds, soaNegativeTTLSeconds)

	release, err := knotctl.Transactions.Zone(ctx, zoneWithDot)
	if err != nil {
		return fmt.Errorf("wait for Knot zone %s: %w", zoneWithDot, err)
	}
	defer release()
	if err := p.zoneBegin(ctx, zoneWithDot); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, knotctl.AbortZone(ctx, p.exec, zoneWithDot))
		}
	}()
	soaTTL := strconv.FormatUint(defaultSOATTLSeconds, 10)
	if res, err := p.exec.Run(ctx, "knotc", "zone-set", zoneWithDot, zoneWithDot, soaTTL, "SOA", soa); err != nil {
		return fmt.Errorf("zone-set SOA: %w", err)
	} else if res.ExitCode != 0 && !alreadyExistsErr(res) {
		return fmt.Errorf("zone-set SOA failed (exit %d): %s%s", res.ExitCode, res.Stdout, res.Stderr)
	}
	// Knot also requires at least one NS at the apex for the zone to
	// validate. Seed a bootstrap NS pointing at the zone itself just so
	// the zone is writeable; the first SyncRecords replaces it with the
	// panel's authoritative apex NS records (FilterProtected no longer
	// strips them, and DiffRecords syncs apex NS when the panel sends
	// any). Idempotent across re-creates: knotc returns "such record
	// already exists in zone" + exit 1 when the same NS is set twice.
	// That's fine, we wanted it set, the end state is reached.
	if res, err := p.exec.Run(ctx, "knotc", "zone-set", zoneWithDot, zoneWithDot, "3600", "NS", primaryNS); err != nil {
		return fmt.Errorf("zone-set apex NS: %w", err)
	} else if res.ExitCode != 0 && !alreadyExistsErr(res) {
		return fmt.Errorf("zone-set apex NS failed (exit %d): %s%s", res.ExitCode, res.Stdout, res.Stderr)
	}
	return p.zoneCommit(ctx, zoneWithDot)
}

// alreadyExistsErr returns true when knotc's exit-code 1 is the
// benign "such record already exists in zone" message — re-running
// the same SOA / NS / A set should be a no-op, not a failure. The
// match is on the message text since knotc doesn't expose a
// distinct exit code for this case.
func alreadyExistsErr(res platform.CmdResult) bool {
	out := res.Stderr + res.Stdout
	return strings.Contains(out, "such record already exists in zone")
}

// DeleteZone removes a zone from Knot DNS configuration using a conf
// transaction, on a manual request. It refuses a DNS cluster secondary copy
// and a tenant primary the cluster publishes: only tenant deletion removes
// that. On error after conf-begin, conf-abort is called to roll back.
func (p *Provisioner) DeleteZone(ctx context.Context, zone string) error {
	if err := validateZone(zone); err != nil {
		return err
	}
	// Hold the configuration lock before probing or destroying zone data.
	// Otherwise another configuration writer can change the zone between
	// the probe and conf-unset, or a canceled lock wait can leave it purged.
	return p.withConfLock(ctx, func() error {
		if err := p.refuseSecondary(zone); err != nil {
			return err
		}
		if err := p.refuseManaged(ctx, zone); err != nil {
			return err
		}
		return p.deleteZoneLocked(ctx, zone)
	})
}

// deleteZoneLocked purges and removes the zone; the caller holds the
// configuration lock.
func (p *Provisioner) deleteZoneLocked(ctx context.Context, zone string) error {
	_, err := p.confTxnLocked(ctx, func() error {
		exists, err := p.zoneConfExists(ctx, zone)
		if err != nil {
			return fmt.Errorf("delete zone check: %w", err)
		}
		if !exists {
			// A retry may follow a committed delete whose reply was lost.
			// Knot rejects conf-unset for an absent identifier.
			return nil
		}
		if err := p.purgeZone(ctx, zone); err != nil {
			return err
		}
		return p.runKnotcInTxn(ctx, "conf-unset", "zone["+zone+"]")
	})
	return err
}

// purgeZone removes the zone's data, file, journal and timers. conf-unset
// leaves them behind, and a re-added zone would load the old records. DNSSEC
// keys stay, so a re-add keeps the DS record at the parent valid, the way
// DKIM keys stay for a re-added mail domain. Knot can purge a zone file only
// while the zone is still configured. The zone is frozen so no zone event
// runs during the purge (knotc(8)), and thawed again even when the purge
// fails: a frozen zone that is re-added holds every later change.
func (p *Provisioner) purgeZone(ctx context.Context, zone string) (err error) {
	zoneWithDot := ensureTrailingDot(zone)
	defer func() {
		// Even a failed freeze can have reached Knot before its reply was
		// lost. Thaw independently of the caller's deadline or cancellation.
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if thawErr := p.runKnotc(cleanupCtx, "-b", "zone-thaw", zoneWithDot); thawErr != nil {
			err = errors.Join(err, fmt.Errorf("clean up frozen zone %s: %w", zone, thawErr))
		}
	}()
	if err := p.runKnotc(ctx, "-b", "zone-freeze", zoneWithDot); err != nil {
		return err
	}
	return p.runKnotc(ctx, "-f", "-b", "zone-purge", zoneWithDot, "+expire", "+zonefile", "+journal", "+timers")
}

func (p *Provisioner) confCommit(ctx context.Context) error {
	res, err := p.exec.Run(ctx, "knotc", "conf-commit")
	if err != nil {
		return fmt.Errorf("conf-commit: %w", err)
	}
	if res.ExitCode != 0 {
		// Knot validates the entire configuration here and may echo a TSIG
		// secret, including one not supplied by this transaction.
		return fmt.Errorf("conf-commit failed (exit %d)", res.ExitCode)
	}
	return nil
}

func (p *Provisioner) confAbort(ctx context.Context) error {
	res, err := p.exec.Run(ctx, "knotc", "conf-abort")
	if err != nil {
		return fmt.Errorf("conf-abort: %w", err)
	}
	if res.ExitCode != 0 {
		out := knotctl.Output(res)
		if strings.Contains(out, knotctl.ErrNoTransaction.Error()) {
			return fmt.Errorf("conf-abort failed (exit %d): %w", res.ExitCode, knotctl.ErrNoTransaction)
		}
		return fmt.Errorf("conf-abort failed (exit %d): %s", res.ExitCode, out)
	}
	return nil
}

// ZoneStatusInfo holds parsed zone-status output for a single zone.
type ZoneStatusInfo struct {
	Name   string
	Role   string // "master"/"primary", "slave"/"secondary", or "" for standalone
	Serial uint32
}

// zoneConfExists asks Knot whether the zone has a `zone[<name>]`
// section in the live config. Used by CreateZone to short-circuit
// when the reconciler re-runs Provision over an already-configured
// zone — `zone-status` would also work, but it depends on Knot
// having loaded the zone's data, which `conf-read` does not.
func (p *Provisioner) zoneConfExists(ctx context.Context, zone string) (bool, error) {
	res, err := p.exec.Run(ctx, "knotc", "conf-read", "zone["+zone+"]")
	if err != nil {
		return false, fmt.Errorf("conf-read zone[%s]: %w", zone, err)
	}
	if res.ExitCode == 0 {
		return true, nil
	}
	// Knot 3.5 reports a missing zone identifier on stdout. Recognize only
	// explicit absence; a socket, permission or daemon failure is unknown
	// state and must never allow deletion to skip the purge.
	output := strings.TrimSpace(res.Stdout + res.Stderr)
	if res.ExitCode == 1 {
		switch output {
		case "not found", "error: (item not found)", "error: (invalid identifier)",
			"error: (invalid identifier) zone[" + zone + "]",
			"error: (invalid identifier) zone[" + ensureTrailingDot(zone) + "]":
			return false, nil
		}
	}
	return false, fmt.Errorf("conf-read zone[%s] failed (exit %d): %s", zone, res.ExitCode, output)
}

// zoneConfIsSecondary checks the durable zone configuration rather than
// zone-status. A newly configured secondary may not have runtime status or an
// SOA until its initial transfer finishes, but its master setting is already
// authoritative and prevents CreateZone from seeding conflicting local data.
// The master can come from the zone or from its template, the way the
// agent's cluster secondaries carry it.
func (p *Provisioner) zoneConfIsSecondary(ctx context.Context, zone string) (bool, error) {
	master, err := p.confItem(ctx, "zone["+zone+"].master")
	if err != nil || master != "" {
		return master != "", err
	}
	tmpl, err := p.confItem(ctx, "zone["+zone+"].template")
	if err != nil {
		return false, err
	}
	if tmpl == "" {
		tmpl = "default"
	}
	master, err = p.confItem(ctx, "template["+tmpl+"].master")
	return master != "", err
}

// confItem returns the value conf-read prints for one item, or "" when the
// item or its identifier is not set. Any other failure is unknown state and
// an error: a secondary read as unset would be seeded with local data.
func (p *Provisioner) confItem(ctx context.Context, item string) (string, error) {
	res, err := p.exec.Run(ctx, "knotc", "conf-read", item)
	if err != nil {
		return "", fmt.Errorf("conf-read %s: %w", item, err)
	}
	if res.ExitCode != 0 {
		output := strings.TrimSpace(res.Stdout + res.Stderr)
		if res.ExitCode == 1 && (output == "not found" || strings.HasPrefix(output, "error: (item not found)") ||
			strings.HasPrefix(output, "error: (invalid identifier)")) {
			return "", nil
		}
		return "", fmt.Errorf("conf-read %s failed (exit %d): %s", item, res.ExitCode, output)
	}
	out := strings.TrimSpace(res.Stdout)
	if _, value, ok := strings.Cut(out, " = "); ok {
		return strings.TrimSpace(value), nil
	}
	return out, nil
}

// tenantTemplate returns the template new and existing tenant primaries
// bind to, or "" when none is configured.
func (p *Provisioner) tenantTemplate() (string, error) {
	if p.primaryTemplate == nil {
		return "", nil
	}
	tmpl, err := p.primaryTemplate()
	if err != nil {
		return "", fmt.Errorf("primary template: %w", err)
	}
	if tmpl != "" {
		if err := validateKnotID("primary template", tmpl); err != nil {
			return "", err
		}
	}
	return tmpl, nil
}

// bindPrimaryTemplate binds an existing primary on the default template to
// the tenant template. Zones on any other template are left to the cluster
// apply, which reports them.
func (p *Provisioner) bindPrimaryTemplate(ctx context.Context, zone string) error {
	if p.primaryTemplate == nil {
		return nil
	}
	return p.withConfLock(ctx, func() error {
		cur, err := p.confItem(ctx, "zone["+zone+"].template")
		if err != nil || (cur != "" && cur != "default") {
			return err
		}
		tmpl, err := p.tenantTemplate()
		if err != nil || tmpl == "" {
			return err
		}
		_, err = p.confTxnLocked(ctx, func() error {
			return p.runKnotcInTxn(ctx, "conf-set", "zone["+zone+"].template", tmpl)
		})
		return err
	})
}

// ZoneExists checks whether a zone is configured in Knot DNS.
func (p *Provisioner) ZoneExists(ctx context.Context, zone string) (bool, error) {
	if err := validateZone(zone); err != nil {
		return false, err
	}
	zoneWithDot := zone
	if !strings.HasSuffix(zoneWithDot, ".") {
		zoneWithDot += "."
	}
	res, err := p.exec.Run(ctx, "knotc", "zone-status", zoneWithDot)
	if err != nil {
		return false, fmt.Errorf("zone-status %s: %w", zone, err)
	}
	return res.ExitCode == 0, nil
}

// ListZones returns status info for all zones configured in Knot DNS.
func (p *Provisioner) ListZones(ctx context.Context) ([]ZoneStatusInfo, error) {
	res, err := p.exec.Run(ctx, "knotc", "zone-status")
	if err != nil {
		return nil, fmt.Errorf("zone-status: %w", err)
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("zone-status failed (exit %d): %s", res.ExitCode, knotctl.Output(res))
	}
	return ParseZoneStatus(res.Stdout), nil
}

// ParseZoneStatus parses multi-zone `knotc zone-status` output.
// Each line: [zone.] role: <role> | serial: <serial> | ...
// (Knot < 3.5 used `type:` in place of `role:`; both are accepted.)
func ParseZoneStatus(output string) []ZoneStatusInfo {
	var zones []ZoneStatusInfo
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "[") {
			continue
		}
		closeBracket := strings.Index(line, "]")
		if closeBracket < 2 {
			continue
		}
		name := strings.TrimRight(line[1:closeBracket], ".")

		info := ZoneStatusInfo{Name: name}

		// Parse "role: master" (Knot 3.5+) or "type: master" (older).
		info.Role = parseZoneRole(line)

		// Parse "serial: 1234"
		if idx := strings.Index(line, "serial: "); idx >= 0 {
			rest := line[idx+8:]
			if end := strings.IndexAny(rest, " |"); end > 0 {
				rest = rest[:end]
			}
			rest = strings.TrimSpace(rest)
			if n, err := strconv.ParseUint(rest, 10, 32); err == nil {
				info.Serial = uint32(n)
			}
		}

		zones = append(zones, info)
	}
	return zones
}
