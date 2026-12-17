package mail

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"sort"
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
	// transport; the aggregate records the entries last applied.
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
func (p *Provisioner) planDedicatedTransport(tenant *provisioner.TenantInfo) (senderRows, entry string, messages []string, err error) {
	a := tenant.Addresses
	if a == nil || len(a.IPs) == 0 {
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
	fields = append(fields, "-o", "smtp_helo_name="+a.HELOName)

	names := map[string]struct{}{}
	add := func(n string) error {
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		if !provisioner.IsDNSName(n) {
			return fmt.Errorf("sender transport: invalid domain %q", n)
		}
		names[n] = struct{}{}
		return nil
	}
	for _, d := range tenant.Domains {
		for _, n := range append([]string{d.Name}, d.Aliases...) {
			if err := add(n); err != nil {
				return "", "", nil, err
			}
		}
	}
	for _, s := range tenant.Subdomains {
		if err := add(s.Name); err != nil {
			return "", "", nil, err
		}
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	var rows strings.Builder
	for _, n := range sorted {
		fmt.Fprintf(&rows, "@%s\t%s:\n", n, name)
	}
	return rows.String(), strings.Join(fields, " ") + "\n", messages, nil
}

// masterTransports reads the agent's transports from master.cf, keyed by
// service name, with their entries split into fields.
func (p *Provisioner) masterTransports(ctx context.Context) (map[string][]string, error) {
	res, err := p.exec.Run(ctx, "postconf", "-M")
	if err != nil {
		return nil, fmt.Errorf("postconf -M: %w", err)
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("postconf -M exited %d: %s", res.ExitCode, res.Stderr)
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
	names := make([]string, 0, len(want))
	for n := range want {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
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
	names := make([]string, 0, len(current))
	for n := range current {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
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
	res, err := p.exec.Run(ctx, "postconf", args...)
	if err != nil {
		return fmt.Errorf("postconf %s: %w", args[0], err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("postconf %s exited %d: %s", args[0], res.ExitCode, res.Stderr)
	}
	return nil
}
