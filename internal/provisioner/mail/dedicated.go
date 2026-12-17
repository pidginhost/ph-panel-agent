package mail

import (
	"context"
	"encoding/hex"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// An account with a dedicated address sends mail from it. Each such account
// gets an smtp transport in master.cf bound to its addresses and announcing
// the address's PTR name, and sender_transport (Postfix's
// sender_dependent_default_transport_maps) routes mail from the account's
// domains to it. Inbound mail and mail to local mailboxes are unaffected.
const (
	senderTransportMapFile = "sender_transport"
	// smtpTransportsFile holds the master.cf entry of the account's
	// transport. The aggregate tracks services pending or applied.
	smtpTransportsFile    = "smtp_transports"
	dedicatedTransportPfx = "ph_ip_"
)

// WithHostAddresses replaces the lookup of the host's interface addresses.
func WithHostAddresses(fn func() []netip.Addr) Option {
	return func(p *Provisioner) { p.hostAddrs = fn }
}

// planDedicatedTransport returns the account's sender_transport rows, its
// master.cf entry and, when mail stays on the shared address, why. Postfix
// binding a missing address would defer every message, and a HELO name
// without a matching PTR gets mail refused, so both are required.
func (p *Provisioner) planDedicatedTransport(tenant *provisioner.TenantInfo, unverified map[string]struct{}) (senderRows, entry string, messages []string, err error) {
	a := tenant.Addresses
	if a == nil || len(a.IPs) == 0 {
		return "", "", nil, nil
	}
	names, err := dedicatedSenderNames(tenant, unverified)
	if err != nil {
		return "", "", nil, err
	}
	if len(names) == 0 {
		return "", "", nil, nil
	}
	if a.HELOName == "" {
		return "", "", []string{fmt.Sprintf("mail of %s leaves from the shared address: its dedicated address has no reverse DNS name", tenant.Username)}, nil
	}
	lookup := p.hostAddrs
	if lookup == nil {
		lookup = platform.HostAddresses
	}
	local := lookup()
	var bind []netip.Addr
	for _, ip := range a.IPs {
		if slices.Contains(local, ip) {
			bind = append(bind, ip)
		} else {
			messages = append(messages, fmt.Sprintf("mail of %s does not leave from %s: the address is not on this host", tenant.Username, ip))
		}
	}
	if len(bind) == 0 {
		return "", "", messages, nil
	}
	fields := transportFields(bind, a.HELOName)
	name := fields[0]
	sorted := slices.Sorted(maps.Keys(names))
	var rows strings.Builder
	for _, n := range sorted {
		fmt.Fprintf(&rows, "@%s\t%s:\n", n, name)
	}
	return rows.String(), strings.Join(fields, " ") + "\n", messages, nil
}

// A sender row claims the whole domain. Resolve duplicate spellings before
// considering aliases, which cannot override a domain's verification state.
func dedicatedSenderNames(tenant *provisioner.TenantInfo, unverified map[string]struct{}) (map[string]struct{}, error) {
	canonical := func(name string) string {
		return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	}
	blocked := maps.Clone(unverified)
	names := make(map[string]struct{})
	var aliases []string
	for _, d := range tenant.Domains {
		name := canonical(d.Name)
		if _, skip := unverified[name]; skip {
			for _, alias := range d.Aliases {
				blocked[canonical(alias)] = struct{}{}
			}
			continue
		}
		if !provisioner.IsDNSName(strings.TrimSuffix(d.Name, ".")) {
			return nil, fmt.Errorf("sender transport: invalid domain %q", d.Name)
		}
		names[name] = struct{}{}
		aliases = append(aliases, d.Aliases...)
	}

	// Walk DNS labels from the closest match. An independent domain can
	// own a subtree even when a more distant ancestor is unverified.
	add := func(raw string, requireParent bool) error {
		if !provisioner.IsDNSName(strings.TrimSuffix(raw, ".")) {
			return fmt.Errorf("sender transport: invalid domain %q", raw)
		}
		name := canonical(raw)
		for parent := name; parent != ""; {
			if _, ok := names[parent]; ok {
				names[name] = struct{}{}
				return nil
			}
			if _, skip := blocked[parent]; skip {
				return nil
			}
			_, parent, _ = strings.Cut(parent, ".")
		}
		if !requireParent {
			names[name] = struct{}{}
		}
		return nil
	}
	// An alias belongs to its verified domain. A subdomain needs a
	// matching parent, which may have left before its own delete event.
	for _, alias := range aliases {
		if err := add(alias, false); err != nil {
			return nil, err
		}
	}
	for _, sub := range tenant.Subdomains {
		if err := add(sub.Name, true); err != nil {
			return nil, err
		}
	}
	return names, nil
}

func transportFields(bind []netip.Addr, helo string) []string {
	name := dedicatedTransportPfx + hex.EncodeToString(bind[0].AsSlice())
	fields := []string{name, "unix", "-", "-", "n", "-", "-", "smtp"}
	v4, v6 := false, false
	for _, ip := range bind {
		if ip.Is4() {
			v4 = true
			fields = append(fields, "-o", "smtp_bind_address="+ip.String())
		} else {
			v6 = true
			fields = append(fields, "-o", "smtp_bind_address6="+ip.String())
		}
	}
	// Prefer the bound family so mail does not leave from the shared
	// address of the other one when the destination has both.
	switch {
	case v4 && !v6:
		fields = append(fields, "-o", "smtp_address_preference=ipv4")
	case v6 && !v4:
		fields = append(fields, "-o", "smtp_address_preference=ipv6")
	}
	fields = append(fields, "-o", "smtp_helo_name="+helo)

	return fields
}

// A tenant writes the two fragments separately. A failure between them
// must not let a neighbour publish rows for an absent or different service.
func validateTransportPair(rows, service string) error {
	if service == "" && rows == "" {
		return nil
	}
	var ips []string
	var helo string
	fields := strings.Fields(service)
	for _, field := range fields {
		key, value, _ := strings.Cut(field, "=")
		switch key {
		case "smtp_bind_address", "smtp_bind_address6":
			ips = append(ips, value)
		case "smtp_helo_name":
			helo = value
		}
	}
	a, err := provisioner.ParseTenantAddresses(ips, helo, "")
	if err != nil || len(ips) == 0 || helo == "" || service != strings.Join(transportFields(a.IPs, helo), " ")+"\n" {
		return fmt.Errorf("invalid smtp transport")
	}
	if strings.TrimSpace(rows) == "" {
		return fmt.Errorf("missing sender transport rows")
	}
	for line := range strings.SplitSeq(strings.TrimSuffix(rows, "\n"), "\n") {
		if line == "" {
			continue
		}
		domain, target, ok := strings.Cut(line, "\t")
		if !ok || !strings.HasPrefix(domain, "@") || !provisioner.IsDNSName(domain[1:]) || target != fields[0]+":" {
			return fmt.Errorf("sender transport does not match smtp service")
		}
	}
	return nil
}

func recordTransportAdditions(path string, managed, current, want map[string][]string) error {
	var added bool
	for name, fields := range want {
		if managed[name] == nil {
			if existing, ok := current[name]; ok && !slices.Equal(existing, fields) {
				return fmt.Errorf("unmanaged Postfix service %s already exists", name)
			}
			managed[name] = fields
			added = true
		}
	}
	if !added {
		return nil
	}
	var entries strings.Builder
	for _, name := range slices.Sorted(maps.Keys(managed)) {
		entries.WriteString(strings.Join(managed[name], " ") + "\n")
	}
	if _, err := atomicWriteFile(path, []byte(entries.String()), 0644); err != nil {
		return fmt.Errorf("record smtp transports: %w", err)
	}
	return nil
}

// masterTransports reads the agent's transports from master.cf, keyed by
// service name, with their entries split into fields.
func (p *Provisioner) masterTransports(ctx context.Context) (map[string][]string, error) {
	res, err := p.exec.Run(ctx, "postconf", "-M")
	if err != nil {
		return nil, fmt.Errorf("postconf -M: %w", err)
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("postconf -M exited %d", res.ExitCode)
	}
	out := map[string][]string{}
	for _, line := range strings.Split(res.Stdout, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == "unix" && strings.HasPrefix(fields[0], dedicatedTransportPfx) {
			out[fields[0]] = fields
		}
	}
	return out, nil
}

// parseTransportEntries reads the aggregate of master.cf entries.
func parseTransportEntries(text string) map[string][]string {
	out := map[string][]string{}
	for _, line := range strings.Split(text, "\n") {
		if fields := strings.Fields(line); len(fields) > 0 {
			out[fields[0]] = fields
		}
	}
	return out
}

// addTransports writes each wanted transport master.cf lacks or holds in
// another form. It runs before sender_transport is published, so the map
// never names a transport Postfix does not have.
func (p *Provisioner) addTransports(ctx context.Context, current, want map[string][]string) (bool, error) {
	changed := false
	for _, n := range slices.Sorted(maps.Keys(want)) {
		if slices.Equal(current[n], want[n]) {
			continue
		}
		if err := p.postconf(ctx, "-M", n+"/unix="+strings.Join(want[n], " ")); err != nil {
			return changed, err
		}
		changed = true
	}
	return changed, nil
}

// removeTransports deletes the agent's transports no account uses. It runs
// after sender_transport stops naming them.
func (p *Provisioner) removeTransports(ctx context.Context, current, want map[string][]string) (bool, error) {
	changed := false
	for _, n := range slices.Sorted(maps.Keys(current)) {
		if _, keep := want[n]; keep {
			continue
		}
		if err := p.postconf(ctx, "-MX", n+"/unix"); err != nil {
			return changed, err
		}
		changed = true
	}
	return changed, nil
}

func (p *Provisioner) postconf(ctx context.Context, args ...string) error {
	// A failed command may still have replaced master.cf.
	if err := p.markReloadRequired(); err != nil {
		return err
	}
	res, err := p.exec.Run(ctx, "postconf", args...)
	if err != nil {
		return fmt.Errorf("postconf %s: %w", args[0], err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("postconf %s exited %d", args[0], res.ExitCode)
	}
	return nil
}
