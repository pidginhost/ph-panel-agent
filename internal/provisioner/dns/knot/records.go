package knot

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/knotctl"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// ZoneRecord is a parsed DNS record from knotc zone-read output.
type ZoneRecord struct {
	Name string // relative name: "@", "www", "mail"
	TTL  uint32
	Type string // "A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA"
	Data string // "192.168.1.1", "10 mail.example.com."
}

var validRecordTypes = map[string]bool{
	"A": true, "AAAA": true, "CNAME": true, "MX": true,
	"TXT": true, "NS": true, "SRV": true, "CAA": true,
}

// ParseZoneRead parses the output of `knotc zone-read <zone>` into records.
// SOA records and _acme-challenge TXT records are excluded.
// Names are normalized to relative form (FQDN -> relative to zone).
// CAA and TXT data come back in the form Knot prints them (caaRecord.String,
// canonicalTXT), the form DiffRecords compares desired records in, read from
// the raw line so blanks inside quoted strings survive.
func ParseZoneRead(output, zone string) ([]ZoneRecord, error) {
	var records []ZoneRecord
	zoneWithDot := zone
	if !strings.HasSuffix(zoneWithDot, ".") {
		zoneWithDot += "."
	}

	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Strip [zone] prefix
		if idx := strings.Index(line, "] "); idx >= 0 {
			line = line[idx+2:]
		}

		// Parse: <fqdn> <ttl> <type> <data...>
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}

		fqdn := fields[0]
		ttl, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			continue
		}
		rtype := fields[2]
		data := strings.Join(fields[3:], " ")

		// Skip SOA and unknown record types
		if rtype == "SOA" {
			continue
		}
		if !validRecordTypes[rtype] {
			continue
		}

		switch rtype {
		case "CAA":
			data = zoneReadRDATA(line)
			if canonical, ok := canonicalCAA(data); ok {
				data = canonical
			}
		case "TXT":
			data = zoneReadRDATA(line)
			if canonical, err := canonicalTXT(data); err == nil {
				data = canonical
			}
		}

		// Normalize FQDN to relative name
		name := fqdnToRelative(fqdn, zoneWithDot)

		// Skip _acme-challenge TXT records
		if rtype == "TXT" && (name == "_acme-challenge" || strings.HasPrefix(name, "_acme-challenge.")) {
			continue
		}

		records = append(records, ZoneRecord{
			Name: name,
			TTL:  uint32(ttl),
			Type: rtype,
			Data: data,
		})
	}
	return records, nil
}

// zoneReadRDATA returns the RDATA of a zone-read line ("<fqdn> <ttl> <type>
// <rdata>") as printed, so blanks inside a quoted value survive.
func zoneReadRDATA(line string) string {
	_, rest := cutField(line)
	_, rest = cutField(rest)
	_, rest = cutField(rest)
	return strings.TrimRight(rest, " \t")
}

// fqdnToRelative converts "www.example.com." to "www" relative to zone "example.com."
func fqdnToRelative(fqdn, zone string) string {
	if fqdn == zone {
		return "@"
	}
	// Strip zone suffix: "www.example.com." -> "www"
	rel := strings.TrimSuffix(fqdn, "."+zone)
	if rel == fqdn {
		// No match — return as-is
		return strings.TrimRight(fqdn, ".")
	}
	return rel
}

// UnsetEntry represents a (name, type) pair to remove via zone-unset.
type UnsetEntry struct {
	Name string
	Type string
}

// SetEntry represents a record to add via zone-set.
type SetEntry struct {
	Name string
	TTL  uint32
	Type string
	Data string
}

// groupKey is the (name, type) pair used to group records.
type groupKey struct {
	Name string
	Type string
}

// recordVal is a (data, TTL) tuple used for group comparison.
type recordVal struct {
	Data string
	TTL  uint32
}

// DiffRecords compares current zone records against desired records and produces
// unset/set lists for a zone transaction. Protected records (NS at apex) are
// never removed. Records are grouped by (name, type); if any record in a group
// differs, the entire group is unset and re-set.
func DiffRecords(current []ZoneRecord, desired []provisioner.DNSRecord) (toUnset []UnsetEntry, toSet []SetEntry) {
	// Build current groups: (name, type) -> set of data+ttl
	currentGroups := make(map[groupKey][]recordVal)
	currentOrder := []groupKey{}
	for _, r := range current {
		k := groupKey{r.Name, r.Type}
		if _, exists := currentGroups[k]; !exists {
			currentOrder = append(currentOrder, k)
		}
		currentGroups[k] = append(currentGroups[k], recordVal{r.Data, r.TTL})
	}

	// Build desired groups
	desiredGroups := make(map[groupKey][]recordVal)
	desiredOrder := []groupKey{}
	for _, r := range desired {
		k := groupKey{r.Name, r.Type}
		if _, exists := desiredGroups[k]; !exists {
			desiredOrder = append(desiredOrder, k)
		}
		ttl := r.TTL
		if ttl == 0 {
			ttl = 3600 // zone default
		}
		// Compare and write CAA and TXT in Knot's own form, so a record
		// the panel spells differently is not rewritten on every sync.
		data := r.Data
		switch r.Type {
		case "CAA":
			if canonical, ok := canonicalCAA(data); ok {
				data = canonical
			}
		case "TXT":
			if canonical, err := canonicalTXT(data); err == nil {
				data = canonical
			}
		}
		desiredGroups[k] = append(desiredGroups[k], recordVal{data, ttl})
	}

	// Collapse identical records within each group. Knot's zone-set rejects an
	// exact duplicate ("such record already exists in zone"), so a desired
	// group arriving with the same record twice (e.g. the panel persisted a
	// duplicate) would abort the whole zone transaction. Deduping both sides
	// also lets identical-after-dedup groups compare equal and be skipped.
	for k := range currentGroups {
		currentGroups[k] = dedupeRecordVals(currentGroups[k])
	}
	for k := range desiredGroups {
		desiredGroups[k] = dedupeRecordVals(desiredGroups[k])
	}

	// Find groups to remove (in current but not in desired)
	for _, k := range currentOrder {
		if isProtected(k, desiredGroups) {
			continue
		}
		if _, inDesired := desiredGroups[k]; !inDesired {
			toUnset = append(toUnset, UnsetEntry(k))
		}
	}

	// Find groups to add or update
	for _, k := range desiredOrder {
		if isProtected(k, desiredGroups) {
			continue // never modify protected groups, even if desired differs
		}
		cur, exists := currentGroups[k]
		des := desiredGroups[k]
		if exists && groupsEqual(cur, des) {
			continue // no change
		}
		// Group changed or new — unset existing (if any), then set all desired
		if exists {
			toUnset = append(toUnset, UnsetEntry(k))
		}
		for _, r := range des {
			toSet = append(toSet, SetEntry{Name: k.Name, TTL: r.TTL, Type: k.Type, Data: r.Data})
		}
	}

	return toUnset, toSet
}

// isProtected reports whether a (name, type) group must be left untouched by
// the diff. The apex NS group is protected ONLY when the desired set carries
// no replacement: knot requires at least one apex NS, so the last one is never
// stripped. When the panel DOES send apex NS records they sync normally, so
// the authoritative nameservers replace the placeholder seedDefaultSOA wrote
// (the zone name itself).
func isProtected(k groupKey, desiredGroups map[groupKey][]recordVal) bool {
	if k.Name == "@" && k.Type == "NS" {
		_, desiredHasApexNS := desiredGroups[k]
		return !desiredHasApexNS
	}
	return false
}

// dedupeRecordVals removes exact-duplicate (data, ttl) entries, preserving
// order. recordVal is comparable, so it can key the seen-set directly.
func dedupeRecordVals(vals []recordVal) []recordVal {
	if len(vals) < 2 {
		return vals
	}
	seen := make(map[recordVal]struct{}, len(vals))
	out := vals[:0]
	for _, v := range vals {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func groupsEqual(a, b []recordVal) bool {
	if len(a) != len(b) {
		return false
	}
	// Build set from a
	set := make(map[recordVal]int, len(a))
	for _, v := range a {
		set[v]++
	}
	for _, v := range b {
		set[v]--
		if set[v] < 0 {
			return false
		}
	}
	for _, count := range set {
		if count != 0 {
			return false
		}
	}
	return true
}

// ValidateRecords checks that all desired records have valid types and non-empty
// name/data. Returns an error on the first invalid record — no partial application.
func ValidateRecords(desired []provisioner.DNSRecord) error {
	for _, r := range desired {
		if r.Name == "" {
			return fmt.Errorf("invalid record: name must be non-empty")
		}
		if r.Data == "" {
			return fmt.Errorf("invalid record: data must be non-empty for %s/%s", r.Name, r.Type)
		}
		if !validRecordTypes[r.Type] {
			return fmt.Errorf("invalid record type %q for %s (must be one of A, AAAA, CNAME, MX, TXT, NS, SRV, CAA)", r.Type, r.Name)
		}
		switch r.Type {
		case "CAA":
			if _, err := parseCAA(r.Data); err != nil {
				return fmt.Errorf("invalid CAA record for %s: %w", r.Name, err)
			}
		case "TXT":
			if _, err := canonicalTXT(r.Data); err != nil {
				return fmt.Errorf("invalid TXT record for %s: %w", r.Name, err)
			}
		}
	}
	return nil
}

// FilterProtected removes records the agent manages independently and core
// must not drive through the normal record sync:
//   - _acme-challenge TXT records — owned by the ACME DNS-01 solver
//
// Apex NS records are intentionally NOT filtered: the panel is authoritative
// for a zone's nameservers, so they sync through and replace the bootstrap
// apex NS that seedDefaultSOA seeds (the zone name itself, which is wrong).
// DiffRecords still guarantees the zone never loses its last apex NS when the
// panel sends none — see isProtected.
//
// Filtered records are logged as warnings so operators can fix the core config.
func FilterProtected(desired []provisioner.DNSRecord) []provisioner.DNSRecord {
	var filtered []provisioner.DNSRecord
	for _, r := range desired {
		if r.Type == "TXT" && (r.Name == "_acme-challenge" || strings.HasPrefix(r.Name, "_acme-challenge.")) {
			slog.Warn("ignoring protected ACME record from core", "name", r.Name)
			continue
		}
		filtered = append(filtered, r)
	}
	return filtered
}

// relativeToFQDN converts a relative record name to its FQDN form.
// "@" maps to the zone FQDN itself (e.g. "example.com.").
// Any other name (e.g. "www") is prepended to the zone FQDN (e.g. "www.example.com.").
// zone must already have a trailing dot.
func relativeToFQDN(name, zone string) string {
	if name == "@" {
		return zone
	}
	return name + "." + zone
}

// syncRecords is the private implementation of SyncRecords.
func (p *Provisioner) syncRecords(ctx context.Context, zone string, desired []provisioner.DNSRecord) (_ bool, err error) {
	zoneWithDot := zone
	if !strings.HasSuffix(zoneWithDot, ".") {
		zoneWithDot += "."
	}

	// Hold the zone's transaction slot from the role check and read through
	// commit, so a DNS-01 challenge record cannot change the zone between
	// the diff and the write, no configuration transaction blocks
	// zone-begin, and no cluster apply turns the zone into a secondary.
	release, err := knotctl.Transactions.Zone(ctx, zoneWithDot)
	if err != nil {
		return false, fmt.Errorf("wait for Knot zone %s: %w", zoneWithDot, err)
	}
	defer release()
	if err := p.refuseSecondary(zone); err != nil {
		return false, err
	}

	// Check if zone is secondary by querying Knot directly. This is durable
	// across restarts — no in-memory state needed.
	if secondary, err := p.isZoneSecondary(ctx, zone); err != nil {
		slog.Warn("could not determine zone type, proceeding with sync", "zone", zone, "error", err)
	} else if secondary {
		slog.Info("skipping record sync for secondary zone — records come via AXFR", "zone", zone)
		return false, nil
	}

	desired = FilterProtected(desired)
	if err := ValidateRecords(desired); err != nil {
		return false, err
	}

	res, err := p.exec.Run(ctx, "knotc", "zone-read", zoneWithDot)
	if err != nil {
		return false, fmt.Errorf("zone-read %s: %w", zoneWithDot, err)
	}
	if res.ExitCode != 0 {
		return false, fmt.Errorf("zone-read %s failed (exit %d): %s", zoneWithDot, res.ExitCode, knotctl.Output(res))
	}

	current, err := ParseZoneRead(res.Stdout, zone)
	if err != nil {
		return false, fmt.Errorf("parse zone-read output: %w", err)
	}

	toUnset, toSet := DiffRecords(current, desired)
	if len(toUnset) == 0 && len(toSet) == 0 {
		return false, nil
	}

	if err := p.zoneBegin(ctx, zoneWithDot); err != nil {
		return false, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, knotctl.AbortZone(ctx, p.exec, zoneWithDot))
		}
	}()

	for _, u := range toUnset {
		fqdn := relativeToFQDN(u.Name, zoneWithDot)
		r, runErr := p.exec.Run(ctx, "knotc", "zone-unset", zoneWithDot, fqdn, u.Type)
		if runErr != nil {
			return false, fmt.Errorf("zone-unset %s %s: %w", fqdn, u.Type, runErr)
		}
		if r.ExitCode != 0 {
			return false, fmt.Errorf("zone-unset %s %s failed (exit %d): %s", fqdn, u.Type, r.ExitCode, knotctl.Output(r))
		}
	}

	for _, s := range toSet {
		fqdn := relativeToFQDN(s.Name, zoneWithDot)
		ttl := strconv.FormatUint(uint64(s.TTL), 10)
		r, runErr := p.exec.Run(ctx, "knotc", "zone-set", zoneWithDot, fqdn, ttl, s.Type, s.Data)
		if runErr != nil {
			return false, fmt.Errorf("zone-set %s %s: %w", fqdn, s.Type, runErr)
		}
		if r.ExitCode != 0 {
			return false, fmt.Errorf("zone-set %s %s failed (exit %d): %s", fqdn, s.Type, r.ExitCode, knotctl.Output(r))
		}
	}

	if err := p.zoneCommit(ctx, zoneWithDot); err != nil {
		return false, err
	}
	return true, nil
}

// zoneBegin opens a zone transaction through knotctl.BeginZone, which may
// abort a stale transaction on a zone the agent manages.
func (p *Provisioner) zoneBegin(ctx context.Context, zone string) error {
	return knotctl.BeginZone(ctx, p.exec, zone, p.agentZone)
}

func (p *Provisioner) zoneCommit(ctx context.Context, zone string) error {
	res, err := p.exec.Run(ctx, "knotc", "zone-commit", zone)
	if err != nil {
		return fmt.Errorf("zone-commit %s: %w", zone, err)
	}
	if res.ExitCode != 0 {
		// "no active transaction" is the benign case where every
		// zone-set inside the transaction was a no-op (record was
		// already present with the same value), so Knot auto-closed
		// the transaction without retaining changes. End state is
		// reached either way — treat as success.
		if strings.Contains(res.Stderr+res.Stdout, "no active transaction") {
			return nil
		}
		return fmt.Errorf("zone-commit %s failed (exit %d): %s", zone, res.ExitCode, knotctl.Output(res))
	}
	return nil
}
