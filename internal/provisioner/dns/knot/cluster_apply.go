package knot

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/ph-panel-agent/internal/dnscluster"
	"github.com/pidginhost/ph-panel-agent/internal/dnstemplate"
	"github.com/pidginhost/ph-panel-agent/internal/knotctl"
)

// Agent-owned Knot names. Every agent object id starts with clusterPrefix.
const (
	clusterPrefix       = "phc-"
	primaryTemplate     = dnscluster.PrimaryTemplate
	secondaryTmplPrefix = "phc-sec-"
	transferPort        = "853"
	// Knot measures uncompressed records and budgets journal space per zone.
	secondaryMaxBytes = 64 << 20
)

var (
	// ErrOwnershipChanged means the caller's ownership inventory is not the
	// durable one; the caller reloads it and retries.
	ErrOwnershipChanged = errors.New("dns cluster ownership changed since it was read")
	// ErrUnownedObject means Knot holds an object with the agent's prefix
	// that the agent never recorded creating. Nothing is changed.
	ErrUnownedObject = dnscluster.ErrUnownedObject
	// ErrNotOwnedSecondary refuses a purge of a zone the agent does not
	// hold as a secondary.
	ErrNotOwnedSecondary = errors.New("zone is not an agent-owned secondary")
	// ErrNoOwnershipStore means WithOwnershipStore was not called.
	ErrNoOwnershipStore = errors.New("dns cluster ownership store is not configured")
)

// clusterSections are the configuration sections the cluster apply reads,
// in the order objects must exist before others reference them.
var clusterSections = []string{"key", "remote", "acl", "template"}

// referenceSections can hold operator references to agent objects. They are
// read only so a cleanup never commits a dangling reference: Knot 3.4 leaves
// such a failed commit's transaction open until knotd restarts.
var referenceSections = []string{"remotes", "submission", "policy"}

// OwnershipStore is the durable inventory of agent-owned Knot objects;
// *dnscluster.Store implements it.
type OwnershipStore interface {
	Owned() (dnscluster.OwnedObjects, error)
	SetOwned(dnscluster.OwnedObjects) error
}

// WithOwnershipStore sets the store ApplyCluster, FinalizeCluster and
// PurgeSecondary record ownership in. Call it before first use.
func (p *Provisioner) WithOwnershipStore(st OwnershipStore) *Provisioner {
	p.ownership = st
	return p
}

// WithPrimaryTemplate sets the callback naming the template new and
// existing tenant primaries bind to ("" for none). It runs while the Knot
// configuration lock is held and must not call the provisioner. Call it
// before first use.
func (p *Provisioner) WithPrimaryTemplate(fn func() (string, error)) *Provisioner {
	p.primaryTemplate = fn
	return p
}

// WithTenantZones sets the check PurgeSecondary uses to refuse purging a
// zone a local tenant holds; stale zone transactions are aborted only on
// such zones and owned cluster zones. It runs while the Knot configuration
// lock or a zone slot is held and must not call the provisioner. Call it
// before first use.
func (p *Provisioner) WithTenantZones(isTenantZone func(zone string) (bool, error)) *Provisioner {
	p.tenantZone = isTenantZone
	return p
}

// confEntity is one configuration identifier and its items.
type confEntity map[string][]string

// confState is what conf-read returned for the cluster sections and zones,
// keyed by section then normalized id.
type confState map[string]map[string]confEntity

func (c confState) has(section, id string) bool {
	_, ok := c[section][id]
	return ok
}

func (c confState) item(section, id, item string) []string {
	return c[section][id][item]
}

// normalizeID strips the trailing dot Knot prints on dname identifiers
// (zones, keys) and their references.
func normalizeID(id string) string {
	return strings.ToLower(strings.TrimSuffix(id, "."))
}

// parseConfRead parses `knotc conf-read <section>` output:
//
//	remote.id = backup
//	remote[backup].address = 192.0.2.1@53 192.0.2.2@53
//	zone.domain = example.com.
func parseConfRead(section, out string) (map[string]confEntity, error) {
	entities := map[string]confEntity{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lhs, rhs, ok := strings.Cut(line, " = ")
		if !ok {
			lhs, ok = strings.CutSuffix(line, " =")
			if !ok {
				return nil, fmt.Errorf("conf-read %s: unrecognized line", section)
			}
		}
		if lhs == section+".id" || lhs == section+".domain" {
			id := normalizeID(strings.TrimSpace(rhs))
			if entities[id] == nil {
				entities[id] = confEntity{}
			}
			continue
		}
		rest, ok := strings.CutPrefix(lhs, section+"[")
		if !ok {
			return nil, fmt.Errorf("conf-read %s: unexpected item", section)
		}
		rawID, item, ok := strings.Cut(rest, "].")
		if !ok || item == "" {
			return nil, fmt.Errorf("conf-read %s: malformed item", section)
		}
		id := normalizeID(rawID)
		if entities[id] == nil {
			entities[id] = confEntity{}
		}
		values := strings.Fields(rhs)
		if item == "key" {
			for i, v := range values {
				values[i] = normalizeID(v)
			}
		}
		entities[id][item] = values
	}
	return entities, nil
}

// readClusterConf reads the cluster sections, zones, sections that can
// reference agent objects and the server items. The key section carries
// TSIG secrets, so its output never reaches an error.
// shortcut: values are split on spaces, so an operator storage path with a
// space would be copied wrongly; parse Knot's quoting if one ever appears.
func (p *Provisioner) readClusterConf(ctx context.Context) (confState, error) {
	state := confState{}
	for _, section := range slices.Concat(clusterSections, referenceSections, []string{"zone", "server"}) {
		res, err := p.exec.Run(ctx, "knotc", "conf-read", section)
		if err != nil {
			return nil, fmt.Errorf("conf-read %s: %w", section, err)
		}
		if res.ExitCode != 0 {
			if section == "key" {
				return nil, fmt.Errorf("conf-read key failed (exit %d)", res.ExitCode)
			}
			return nil, fmt.Errorf("conf-read %s failed (exit %d): %s", section, res.ExitCode, knotctl.Output(res))
		}
		if section == "server" {
			state[section] = map[string]confEntity{"": serverItems(res.Stdout)}
			continue
		}
		parsed, err := parseConfRead(section, res.Stdout)
		if err != nil {
			return nil, err
		}
		state[section] = parsed
	}
	return state, nil
}

// serverItems parses `server.<item> = <values>` lines.
func serverItems(out string) confEntity {
	items := confEntity{}
	for _, line := range strings.Split(out, "\n") {
		lhs, rhs, _ := strings.Cut(strings.TrimSpace(line), " =")
		if item, ok := strings.CutPrefix(lhs, "server."); ok && item != "id" {
			items[item] = strings.Fields(rhs)
		}
	}
	return items
}

// object is a rendered agent-owned configuration identifier.
type object struct {
	section, id string
	items       confEntity
}

func (o object) name() string { return o.section + "[" + o.id + "]" }

func nodeHex(id string) string { return strings.ReplaceAll(id, "-", "") }

var secondaryLimitItems = []string{"zone-max-size", "journal-max-usage"}

func withSecondaryLimits(items confEntity) confEntity {
	for _, item := range secondaryLimitItems {
		items[item] = []string{strconv.Itoa(secondaryMaxBytes)}
	}
	return items
}

// Explicit zone settings take precedence over the template. Keep operator
// settings intact, but only accept limits we can verify are at least as strict.
func secondaryLimitsOverridden(zone confEntity) bool {
	for _, item := range secondaryLimitItems {
		values, ok := zone[item]
		if !ok {
			continue
		}
		if len(values) != 1 {
			return true
		}
		// Knot SIZE accepts bytes or a binary multiplier. Scale the bound
		// down instead of multiplying an operator value that could overflow.
		value := values[0]
		maxValue := uint64(secondaryMaxBytes)
		if n := len(value); n > 0 {
			if unit := strings.IndexByte("BKMG", value[n-1]); unit >= 0 {
				maxValue >>= 10 * unit
				value = value[:n-1]
			}
		}
		size, err := strconv.ParseUint(value, 10, 64)
		if err != nil || size == 0 || size > maxValue {
			return true
		}
	}
	return false
}

// renderObjects returns the agent-owned objects the snapshot needs, keys
// first and templates last. Templates copy the common settings from
// template[default] in cur, falling back to dnstemplate.Common.
func renderObjects(s *dnscluster.Snapshot, cur confState) ([]object, error) {
	var keys, remotes, acls, templates []object
	common := confEntity{}
	for _, c := range dnstemplate.Common {
		if v := cur.item("template", "default", c.Item); len(v) > 0 {
			common[c.Item] = v
		} else {
			common[c.Item] = []string{c.Value}
		}
	}
	addKey := func(name string) {
		for _, k := range keys {
			if k.id == name {
				return
			}
		}
		keys = append(keys, object{"key", name, confEntity{
			"algorithm": {"hmac-sha256"},
			"secret":    {base64.StdEncoding.EncodeToString(s.Keys[name])},
		}})
	}
	transport := func(peer dnscluster.Peer, key string) (confEntity, error) {
		via := map[bool]string{}
		for _, a := range s.LocalAddrs {
			if _, ok := via[a.Is4()]; !ok {
				via[a.Is4()] = a.String()
			}
		}
		e := confEntity{"key": {key}}
		for _, a := range peer.Addrs {
			if _, ok := via[a.Is4()]; ok {
				e["address"] = append(e["address"], a.String()+"@"+transferPort)
			}
		}
		if len(e["address"]) == 0 {
			return nil, fmt.Errorf("peer %s has no address in a family this node has a local address for", peer.NodeID)
		}
		for _, is4 := range []bool{true, false} {
			if v, ok := via[is4]; ok {
				e["via"] = append(e["via"], v)
			}
		}
		for _, pin := range peer.Pins {
			e["cert-key"] = append(e["cert-key"], base64.StdEncoding.EncodeToString(pin))
		}
		return e, nil
	}
	acl := func(peer dnscluster.Peer, key, action string) confEntity {
		e := confEntity{"key": {key}, "protocol": {"tls"}, "action": {action}}
		for _, a := range peer.Addrs {
			e["address"] = append(e["address"], a.String())
		}
		for _, pin := range peer.Pins {
			e["cert-key"] = append(e["cert-key"], base64.StdEncoding.EncodeToString(pin))
		}
		return e
	}
	withCommon := func(e confEntity) confEntity {
		maps.Copy(e, common)
		return e
	}

	if pr := s.Primary; pr != nil {
		addKey(pr.Key)
		tmpl := withCommon(confEntity{"serial-policy": {"unixtime"}})
		for _, id := range pr.Publishers {
			hex := nodeHex(id)
			remote, err := transport(s.Peers[id], pr.Key)
			if err != nil {
				return nil, err
			}
			remote["tls"] = []string{"on"}
			remotes = append(remotes, object{"remote", "phc-notify-" + hex, remote})
			acls = append(acls, object{"acl", "phc-xfr-" + hex, acl(s.Peers[id], pr.Key, "transfer")})
			tmpl["notify"] = append(tmpl["notify"], "phc-notify-"+hex)
			tmpl["acl"] = append(tmpl["acl"], "phc-xfr-"+hex)
		}
		templates = append(templates, object{"template", primaryTemplate, tmpl})
	}
	for _, id := range slices.Sorted(maps.Keys(s.Upstreams)) {
		key, hex := s.Upstreams[id], nodeHex(id)
		addKey(key)
		remote, err := transport(s.Peers[id], key)
		if err != nil {
			return nil, err
		}
		remote["tls"] = []string{"on"}
		remotes = append(remotes, object{"remote", "phc-master-" + hex, remote})
		acls = append(acls, object{"acl", "phc-notify-" + hex, acl(s.Peers[id], key, "notify")})
		tmpl := withCommon(confEntity{
			"master": {"phc-master-" + hex},
			"acl":    {"phc-notify-" + hex},
		})
		templates = append(templates, object{"template", secondaryTmplPrefix + hex, withSecondaryLimits(tmpl)})
	}
	return slices.Concat(keys, remotes, acls, templates), nil
}

// sameValues compares item values as sets; Knot keeps list order, which
// carries no meaning for these items.
func sameValues(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// clusterPlan is the diff of one apply.
type clusterPlan struct {
	cmds    [][]string
	pending dnscluster.ObjectSet // created by cmds
	owned   dnscluster.OwnedObjects
	result  dnscluster.ClusterKnotResult
}

// recoverPending turns pending creation intent that exists in cur into
// ownership and drops the rest; owned objects missing from Knot are
// forgotten. Zones stay owned until PurgeSecondary or the unbind finishes.
func recoverPending(owned dnscluster.OwnedObjects, cur confState) dnscluster.OwnedObjects {
	out := dnscluster.OwnedObjects{Purging: slices.Clone(owned.Purging), Listen: slices.Clone(owned.Listen), ListenRestart: owned.ListenRestart}
	exists := func(name string) bool {
		section, id, _ := strings.Cut(strings.TrimSuffix(name, "]"), "[")
		return cur.has(section, id)
	}
	for _, name := range slices.Concat(owned.Objects, owned.Pending.Objects) {
		if exists(name) {
			out.Objects = append(out.Objects, name)
		}
	}
	out.PrimaryZones = slices.Clone(owned.PrimaryZones)
	for _, z := range owned.Pending.PrimaryZones {
		if slices.Equal(cur.item("zone", z, "template"), []string{primaryTemplate}) {
			out.PrimaryZones = append(out.PrimaryZones, z)
		}
	}
	out.SecondaryZones = slices.Clone(owned.SecondaryZones)
	for _, z := range owned.Pending.SecondaryZones {
		if cur.has("zone", z) {
			out.SecondaryZones = append(out.SecondaryZones, z)
		}
	}
	return normalizeOwned(out)
}

func normalizeOwned(o dnscluster.OwnedObjects) dnscluster.OwnedObjects {
	norm := func(l []string) []string {
		if len(l) == 0 {
			return nil
		}
		return slices.Compact(slices.Sorted(slices.Values(l)))
	}
	for _, set := range []*dnscluster.ObjectSet{&o.ObjectSet, &o.Pending} {
		set.Objects, set.PrimaryZones, set.SecondaryZones = norm(set.Objects), norm(set.PrimaryZones), norm(set.SecondaryZones)
	}
	o.Purging = norm(o.Purging)
	o.Listen = norm(o.Listen)
	return o
}

func sameOwned(a, b dnscluster.OwnedObjects) bool {
	a, b = normalizeOwned(a), normalizeOwned(b)
	return slices.Equal(a.Objects, b.Objects) && slices.Equal(a.PrimaryZones, b.PrimaryZones) &&
		slices.Equal(a.SecondaryZones, b.SecondaryZones) && slices.Equal(a.Pending.Objects, b.Pending.Objects) &&
		slices.Equal(a.Pending.PrimaryZones, b.Pending.PrimaryZones) &&
		slices.Equal(a.Pending.SecondaryZones, b.Pending.SecondaryZones) && slices.Equal(a.Purging, b.Purging) &&
		slices.Equal(a.Listen, b.Listen) && a.ListenRestart == b.ListenRestart
}

// checkDefaultTemplate refuses a primary role while template[default]
// carries items phc-primary does not copy: tenant zones rebound to it would
// silently lose them, DNSSEC signing included. The agent's own global rate
// limit reaches every zone whatever its template, so it is not lost.
func checkDefaultTemplate(cur confState) error {
	var extra []string
	for _, item := range slices.Sorted(maps.Keys(cur["template"]["default"])) {
		if item == "global-module" && slices.Equal(cur.item("template", "default", item), []string{dnstemplate.RateLimitModule}) {
			continue
		}
		if !slices.ContainsFunc(dnstemplate.Common, func(c dnstemplate.Setting) bool { return c.Item == item }) {
			extra = append(extra, item)
		}
	}
	if len(extra) > 0 {
		return fmt.Errorf("%w: %s", dnscluster.ErrDefaultTemplate, strings.Join(extra, ", "))
	}
	return nil
}

// checkCollisions rejects agent-prefixed objects the agent does not own.
func checkCollisions(cur confState, owned dnscluster.OwnedObjects) error {
	for _, section := range clusterSections {
		for _, id := range slices.Sorted(maps.Keys(cur[section])) {
			name := section + "[" + id + "]"
			if strings.HasPrefix(id, clusterPrefix) && !slices.Contains(owned.Objects, name) {
				return fmt.Errorf("%w: %s", ErrUnownedObject, name)
			}
		}
	}
	return nil
}

// planCluster diffs the agent-owned configuration against the snapshot.
// owned has no pending entries (see recoverPending).
func planCluster(cur confState, s *dnscluster.Snapshot, managed []string, owned dnscluster.OwnedObjects) (clusterPlan, error) {
	if err := checkCollisions(cur, owned); err != nil {
		return clusterPlan{}, err
	}
	if s.Primary != nil {
		if err := checkDefaultTemplate(cur); err != nil {
			return clusterPlan{}, err
		}
	}
	objects, err := renderObjects(s, cur)
	if err != nil {
		return clusterPlan{}, err
	}
	zoneTemplate := func(z string) string {
		if t := cur.item("zone", z, "template"); len(t) == 1 {
			return t[0]
		}
		return ""
	}
	// Any zone reference, including an operator's, keeps a retired
	// template in use. Repair only its limits and leave the zone alone.
	// FinalizeCluster can delete it once the last reference is gone.
	rendered := map[string]bool{}
	for _, o := range objects {
		if o.section == "template" {
			rendered[o.id] = true
		}
	}
	zones := slices.Sorted(maps.Keys(cur["zone"]))
	for _, z := range zones {
		id := zoneTemplate(z)
		if !strings.HasPrefix(id, secondaryTmplPrefix) || rendered[id] {
			continue
		}
		// checkCollisions verified ownership of every existing phc- template.
		if items, exists := cur["template"][id]; exists {
			objects = append(objects, object{"template", id, withSecondaryLimits(maps.Clone(items))})
			rendered[id] = true
		}
	}
	pl := clusterPlan{owned: owned}
	pl.owned.Objects = slices.Clone(owned.Objects)
	ownedObj := func(name string) bool { return slices.Contains(owned.Objects, name) }
	set := func(args ...string) { pl.cmds = append(pl.cmds, append([]string{"conf-set"}, args...)) }
	unset := func(args ...string) { pl.cmds = append(pl.cmds, append([]string{"conf-unset"}, args...)) }

	for _, o := range objects {
		curItems, exists := cur[o.section][o.id]
		if !exists {
			set(o.name())
			pl.pending.Objects = append(pl.pending.Objects, o.name())
			pl.owned.Objects = append(pl.owned.Objects, o.name())
		}
		for _, item := range slices.Sorted(maps.Keys(o.items)) {
			if exists && sameValues(curItems[item], o.items[item]) {
				continue
			}
			if len(curItems[item]) > 0 {
				unset(o.name() + "." + item)
			}
			set(append([]string{o.name() + "." + item}, o.items[item]...)...)
		}
		for _, item := range slices.Sorted(maps.Keys(curItems)) {
			if _, keep := o.items[item]; !keep {
				unset(o.name() + "." + item)
			}
		}
	}
	if (s.Primary != nil || len(s.Upstreams) > 0) && !slices.Equal(cur.item("server", "", "automatic-acl"), []string{"off"}) {
		set("server.automatic-acl", "off")
	}

	isManaged := map[string]bool{}
	for _, z := range managed {
		isManaged[z] = true
	}
	conflict := func(zone, reason string) {
		pl.result.Conflicts = append(pl.result.Conflicts, dnscluster.Conflict{Zone: zone, Reason: reason})
	}
	// overrides returns the unset commands for agent-owned zone-level
	// transfer overrides, or false when an operator override remains.
	overrides := func(z string) ([][]string, bool) {
		var cmds [][]string
		for item, section := range map[string]string{"acl": "acl", "notify": "remote", "master": "remote"} {
			values := cur.item("zone", z, item)
			if len(values) == 0 {
				continue
			}
			for _, v := range values {
				if !ownedObj(section + "[" + normalizeID(v) + "]") {
					return nil, false
				}
			}
			cmds = append(cmds, []string{"conf-unset", "zone[" + z + "]." + item})
		}
		slices.SortFunc(cmds, slices.Compare)
		return cmds, true
	}
	ownedSecTemplate := func(t string) bool {
		return strings.HasPrefix(t, secondaryTmplPrefix) && ownedObj("template["+t+"]")
	}

	keepPrimary := map[string]bool{}
	if s.Primary != nil {
		for _, z := range slices.Sorted(slices.Values(managed)) {
			if !cur.has("zone", z) {
				continue // ensureZone binds it when the zone is created
			}
			t := zoneTemplate(z)
			keepPrimary[z] = t == primaryTemplate // a conflict keeps the current binding
			switch {
			case t == primaryTemplate || t == "" || t == "default":
			case ownedSecTemplate(t):
				conflict(z, dnscluster.ConflictLocalPrimary)
				continue
			default:
				conflict(z, dnscluster.ConflictOperatorTemplate)
				continue
			}
			cmds, ok := overrides(z)
			if !ok {
				conflict(z, dnscluster.ConflictOperatorTemplate)
				continue
			}
			pl.cmds = append(pl.cmds, cmds...)
			if t != primaryTemplate {
				set("zone["+z+"].template", primaryTemplate)
				pl.pending.PrimaryZones = append(pl.pending.PrimaryZones, z)
			}
			keepPrimary[z] = true
		}
	}

	for _, z := range slices.Sorted(maps.Keys(s.Secondaries)) {
		want := secondaryTmplPrefix + nodeHex(s.Secondaries[z])
		switch {
		case isManaged[z]:
			conflict(z, dnscluster.ConflictLocalPrimary)
			if zoneTemplate(z) == primaryTemplate {
				keepPrimary[z] = true // stays primary with the keys and ACLs it uses
			}
			continue
		case !cur.has("zone", z):
			set("zone[" + z + "]")
			set("zone["+z+"].template", want)
			pl.pending.SecondaryZones = append(pl.pending.SecondaryZones, z)
			pl.owned.SecondaryZones = append(pl.owned.SecondaryZones, z)
			pl.result.Added = append(pl.result.Added, z)
			continue
		case !slices.Contains(owned.SecondaryZones, z):
			conflict(z, dnscluster.ConflictUnmanagedZone)
			continue
		}
		t := zoneTemplate(z)
		if t != want && !ownedSecTemplate(t) {
			conflict(z, dnscluster.ConflictOperatorTemplate)
			continue
		}
		if secondaryLimitsOverridden(cur["zone"][z]) {
			conflict(z, dnscluster.ConflictSecondaryLimit)
			continue
		}
		cmds, ok := overrides(z)
		if !ok {
			conflict(z, dnscluster.ConflictOperatorTemplate)
			continue
		}
		pl.cmds = append(pl.cmds, cmds...)
		if t != want {
			set("zone["+z+"].template", want) // the retained copy serves until refresh
		}
	}
	for _, z := range owned.SecondaryZones {
		if _, ok := s.Secondaries[z]; !ok && !isManaged[z] {
			pl.result.Removed = append(pl.result.Removed, z)
		}
	}

	// Zones leaving cluster management get back the default template, only
	// where the agent bound its own phc-primary: recorded bindings, and once
	// the primary role ends also the ones ensureZone made for new tenant
	// zones. While the role lasts, such a zone may be newer than managed.
	for _, z := range zones {
		if !keepPrimary[z] && zoneTemplate(z) == primaryTemplate && (slices.Contains(owned.PrimaryZones, z) ||
			s.Primary == nil && ownedObj("template["+primaryTemplate+"]")) {
			unset("zone[" + z + "].template")
		}
	}
	pl.owned.PrimaryZones = nil
	for z, keep := range keepPrimary {
		if keep {
			pl.owned.PrimaryZones = append(pl.owned.PrimaryZones, z)
		}
	}
	pl.owned = normalizeOwned(pl.owned)
	return pl, nil
}

// ApplyCluster converges the agent-owned Knot objects and zone bindings on
// snapshot s in one configuration transaction, and reports conflicts for
// zones it cannot take. managedPrimaries names this node's tenant primary
// zones: bound to phc-primary while the node has a primary role, and never
// turned into secondaries. owned must equal the durable inventory. Removed
// peers lose transfer and NOTIFY access here; their objects and removed
// secondaries stay until FinalizeCluster and PurgeSecondary. Refresh is the
// caller's to schedule. The listener is not touched.
func (p *Provisioner) ApplyCluster(ctx context.Context, s *dnscluster.Snapshot, managedPrimaries []string, owned dnscluster.OwnedObjects) (dnscluster.ClusterKnotResult, dnscluster.OwnedObjects, error) {
	if s == nil {
		return dnscluster.ClusterKnotResult{}, owned, errors.New("apply dns cluster: no snapshot")
	}
	managed := make([]string, 0, len(managedPrimaries))
	for _, z := range managedPrimaries {
		z = strings.ToLower(strings.TrimSuffix(z, "."))
		if err := validateZone(z); err != nil {
			return dnscluster.ClusterKnotResult{}, owned, fmt.Errorf("apply dns cluster: managed primary: %w", err)
		}
		managed = append(managed, z)
	}
	var result dnscluster.ClusterKnotResult
	out := owned
	err := p.withConfLock(ctx, func() error {
		cur, recovered, err := p.lockedClusterState(ctx, owned)
		if err != nil {
			return err
		}
		pl, err := planCluster(cur, s, managed, recovered)
		if err != nil {
			return err
		}
		result = pl.result
		if len(pl.cmds) == 0 {
			// Nothing to create, so the plan's ownership has no pending
			// entries; it still adopts bindings ensureZone made.
			if !sameOwned(pl.owned, owned) {
				if err := p.ownership.SetOwned(pl.owned); err != nil {
					return fmt.Errorf("record dns cluster ownership: %w", err)
				}
			}
			out = pl.owned
			return nil
		}
		intent := recovered
		intent.Pending = pl.pending
		intent = normalizeOwned(intent)
		if err := p.ownership.SetOwned(intent); err != nil {
			return fmt.Errorf("record dns cluster creation intent: %w", err)
		}
		clean, err := p.confTxnLocked(ctx, func() error {
			for _, args := range pl.cmds {
				if err := p.runKnotcInTxn(ctx, args...); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			if clean {
				err = errors.Join(err, p.ownership.SetOwned(recovered))
			}
			return err
		}
		result.Changed = true
		// A committed change stays committed even when the reload behind it
		// failed: compare what Knot now holds with the rendered state.
		after, err := p.readClusterConf(ctx)
		if err != nil {
			return fmt.Errorf("read back dns cluster configuration: %w", err)
		}
		check, err := planCluster(after, s, managed, pl.owned)
		if err != nil {
			return fmt.Errorf("read back dns cluster configuration: %w", err)
		}
		if len(check.cmds) > 0 {
			return fmt.Errorf("knot configuration differs from the applied cluster state after commit (%d changes left)", len(check.cmds))
		}
		// An operator override can change the effective limits without
		// leaving any commands to run. Retry with the new conflicts.
		if !slices.Equal(check.result.Conflicts, result.Conflicts) {
			return errors.New("knot zone conflicts changed during cluster apply")
		}
		if err := p.ownership.SetOwned(pl.owned); err != nil {
			return fmt.Errorf("record dns cluster ownership: %w", err)
		}
		out = pl.owned
		return nil
	})
	if err != nil {
		return result, owned, fmt.Errorf("apply dns cluster: %w", err)
	}
	return result, out, nil
}

// ClusterPolicyApplied reports whether Knot's effective configuration
// already matches snapshot s for the agent-owned objects and zone bindings.
// It only reads, under the configuration lock, so it is safe after a failed
// commit or reload: neither proves what Knot now enforces.
func (p *Provisioner) ClusterPolicyApplied(ctx context.Context, s *dnscluster.Snapshot, managedPrimaries []string) (bool, error) {
	if s == nil {
		return false, errors.New("check dns cluster policy: no snapshot")
	}
	managed := make([]string, 0, len(managedPrimaries))
	for _, z := range managedPrimaries {
		z = strings.ToLower(strings.TrimSuffix(z, "."))
		if err := validateZone(z); err != nil {
			return false, fmt.Errorf("check dns cluster policy: managed primary: %w", err)
		}
		managed = append(managed, z)
	}
	applied := false
	err := p.withConfLock(ctx, func() error {
		if p.ownership == nil {
			return ErrNoOwnershipStore
		}
		durable, err := p.ownership.Owned()
		if err != nil {
			return fmt.Errorf("read dns cluster ownership: %w", err)
		}
		cur, err := p.readClusterConf(ctx)
		if err != nil {
			return err
		}
		pl, err := planCluster(cur, s, managed, recoverPending(durable, cur))
		if err != nil {
			return err
		}
		applied = len(pl.cmds) == 0 && !slices.ContainsFunc(pl.result.Conflicts, func(c dnscluster.Conflict) bool {
			return c.Reason == dnscluster.ConflictSecondaryLimit
		})
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("check dns cluster policy: %w", err)
	}
	return applied, nil
}

// lockedClusterState checks owned against the durable inventory, reads Knot
// and recovers pending creation intent. The caller holds the conf lock.
func (p *Provisioner) lockedClusterState(ctx context.Context, owned dnscluster.OwnedObjects) (confState, dnscluster.OwnedObjects, error) {
	if p.ownership == nil {
		return nil, owned, ErrNoOwnershipStore
	}
	durable, err := p.ownership.Owned()
	if err != nil {
		return nil, owned, fmt.Errorf("read dns cluster ownership: %w", err)
	}
	if !sameOwned(durable, owned) {
		return nil, owned, ErrOwnershipChanged
	}
	cur, err := p.readClusterConf(ctx)
	if err != nil {
		return nil, owned, err
	}
	return cur, recoverPending(owned, cur), nil
}

// FinalizeCluster removes agent-owned objects the snapshot no longer needs,
// once the caller has verified the firewall no longer admits the removed
// peers. Objects still referenced by any zone or remaining object, such as
// those of a conflicting primary or a secondary awaiting purge, stay.
func (p *Provisioner) FinalizeCluster(ctx context.Context, s *dnscluster.Snapshot, owned dnscluster.OwnedObjects) error {
	if s == nil {
		return errors.New("finalize dns cluster: no snapshot")
	}
	err := p.withConfLock(ctx, func() error {
		cur, recovered, err := p.lockedClusterState(ctx, owned)
		if err != nil {
			return err
		}
		if err := checkCollisions(cur, recovered); err != nil {
			return err
		}
		objects, err := renderObjects(s, cur)
		if err != nil {
			return err
		}
		obsolete := map[string]bool{}
		for _, name := range recovered.Objects {
			obsolete[name] = !slices.ContainsFunc(objects, func(o object) bool { return o.name() == name })
		}
		keepReferenced(cur, obsolete)
		var drop []string
		for _, name := range slices.Sorted(maps.Keys(obsolete)) {
			if obsolete[name] {
				drop = append(drop, name)
			}
		}
		if len(drop) == 0 {
			if !sameOwned(recovered, owned) {
				return p.ownership.SetOwned(recovered)
			}
			return nil
		}
		if _, err := p.confTxnLocked(ctx, func() error {
			for _, name := range drop {
				if err := p.runKnotcInTxn(ctx, "conf-unset", name); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		after, err := p.readClusterConf(ctx)
		if err != nil {
			return fmt.Errorf("read back dns cluster configuration: %w", err)
		}
		final := recoverPending(recovered, after)
		for _, name := range drop {
			if slices.Contains(final.Objects, name) {
				return fmt.Errorf("knot still holds %s after commit", name)
			}
		}
		return p.ownership.SetOwned(final)
	})
	if err != nil {
		return fmt.Errorf("finalize dns cluster: %w", err)
	}
	return nil
}

// keepReferenced clears obsolete[name] for every object some live zone or
// object references, directly or through other kept objects. A value is
// treated as a reference to every section's identifier of that name.
func keepReferenced(cur confState, obsolete map[string]bool) {
	for changed := true; changed; {
		changed = false
		for section, entities := range cur {
			for id, items := range entities {
				if obsolete[section+"["+id+"]"] {
					continue
				}
				for _, values := range items {
					for _, v := range values {
						for _, target := range clusterSections {
							name := target + "[" + normalizeID(v) + "]"
							if obsolete[name] {
								obsolete[name] = false
								changed = true
							}
						}
					}
				}
			}
		}
	}
}

// PurgeSecondary removes an agent-owned secondary zone and its zone file,
// journal and timers. Ownership and the zone's binding are rechecked under
// the configuration lock, which is held from the purge through conf-unset;
// a zone bound to anything but an agent-owned secondary template, such as
// an adopted primary, is never purged. A configuration removed by an
// earlier attempt was purged first, so the retry only drops ownership.
func (p *Provisioner) PurgeSecondary(ctx context.Context, zone string, owned dnscluster.OwnedObjects) error {
	if err := validateZone(zone); err != nil {
		return err
	}
	zone = strings.ToLower(zone)
	err := p.withConfLock(ctx, func() error {
		cur, recovered, err := p.lockedClusterState(ctx, owned)
		if err != nil {
			return err
		}
		if !slices.Contains(recovered.SecondaryZones, zone) {
			return fmt.Errorf("%w: %s", ErrNotOwnedSecondary, zone)
		}
		done := recovered
		done.SecondaryZones = slices.DeleteFunc(slices.Clone(done.SecondaryZones), func(z string) bool { return z == zone })
		done.Purging = slices.DeleteFunc(slices.Clone(done.Purging), func(z string) bool { return z == zone })
		if !cur.has("zone", zone) {
			return p.ownership.SetOwned(done)
		}
		if p.tenantZone == nil {
			return errors.New("tenant zone check is not configured")
		}
		if tenant, err := p.tenantZone(zone); err != nil || tenant {
			return errors.Join(fmt.Errorf("%w: %s is a tenant zone", ErrNotOwnedSecondary, zone), err)
		}
		if t := cur.item("zone", zone, "template"); len(t) != 1 || !strings.HasPrefix(t[0], secondaryTmplPrefix) ||
			!slices.Contains(recovered.Objects, "template["+t[0]+"]") || len(cur.item("zone", zone, "master")) > 0 {
			return fmt.Errorf("%w: %s is not bound to an agent secondary template", ErrNotOwnedSecondary, zone)
		}
		purging := recovered
		purging.Purging = append(slices.Clone(purging.Purging), zone)
		if err := p.ownership.SetOwned(purging); err != nil {
			return fmt.Errorf("record dns cluster purge intent: %w", err)
		}
		if err := p.purgeAndRemoveLocked(ctx, zone); err != nil {
			return err
		}
		return p.ownership.SetOwned(done)
	})
	if err != nil {
		return fmt.Errorf("purge secondary %s: %w", zone, err)
	}
	return nil
}

// purgeAndRemoveLocked purges a secondary's data, zone file, journal and
// timers and removes its configuration while the zone stays frozen. A
// thawed secondary would refresh from its primary and write the zone file
// again before the removal commits. The zone is thawed only when it may
// still be configured; a removed zone has nothing to thaw.
func (p *Provisioner) purgeAndRemoveLocked(ctx context.Context, zone string) error {
	zoneWithDot := ensureTrailingDot(zone)
	_, err := p.confTxnLocked(ctx, func() error {
		if err := p.runKnotc(ctx, "-b", "zone-freeze", zoneWithDot); err != nil {
			return err
		}
		if err := p.runKnotc(ctx, "-f", "-b", "zone-purge", zoneWithDot, "+expire", "+zonefile", "+journal", "+timers"); err != nil {
			return err
		}
		return p.runKnotcInTxn(ctx, "conf-unset", "zone["+zone+"]")
	})
	if err != nil {
		// Even a failed freeze can have reached Knot before its reply was lost.
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if thawErr := p.runKnotc(cleanupCtx, "-b", "zone-thaw", zoneWithDot); thawErr != nil {
			err = errors.Join(err, fmt.Errorf("clean up frozen zone %s: %w", zone, thawErr))
		}
	}
	return err
}

// RefreshZone asks Knot to refresh a secondary zone from its primary now.
func (p *Provisioner) RefreshZone(ctx context.Context, zone string) error {
	if err := validateZone(zone); err != nil {
		return err
	}
	return p.runKnotc(ctx, "zone-refresh", ensureTrailingDot(zone))
}
