package host

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/pidginhost/ph-panel-agent/internal/acme"
	"github.com/pidginhost/ph-panel-agent/internal/acme/solver"
	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
)

// hostCertWebroot is the directory the agent's nginx default vhost
// serves /.well-known/acme-challenge/ from. Distinct from the
// per-tenant webroots used for tenant-domain ACME so a tenant's
// docroot can never be tricked into validating an issuance for the
// host's own hostname.
const hostCertWebroot = "/var/lib/phpanel/host-acme"

// hostNginxConf is the nginx vhost we drop in /etc/nginx/sites-
// enabled/ to route HTTP traffic for the agent's hostname to the
// challenge dir. Any request that isn't /.well-known/... gets a
// 444 (no response, drop) so the host's hostname doesn't
// accidentally serve a tenant's content.
const hostNginxConfPath = "/etc/nginx/sites-enabled/zz-phpanel-host.conf"

const (
	hostCertDNSPreflightTimeout = 10 * time.Second
	hostCertDNSPreflightWorkers = 8
	hostCertDNSQueryTimeout     = 3 * time.Second

	systemdResolvedUpstreamPath = "/run/systemd/resolve/resolv.conf"
	systemResolverConfigPath    = "/etc/resolv.conf"
)

// renderHostNginxConf produces the vhost text for the agent's
// hostname plus every `mail.<tenant-domain>` we issue an LE cert
// for. All names share a single server block — nginx evaluates
// `server_name` as a list and the location blocks below apply
// uniformly. Listens on :80; tenant vhosts also listen on :80 with
// `server_name <tenant_domain>` so nginx routes by Host header.
// Catch-all default served by tenants when their domains match;
// our explicit `server_name` list is a more-specific match,
// which nginx prefers.
func renderHostNginxConf(hostname string, mailNames []string) string {
	names := []string{hostname}
	names = append(names, mailNames...)
	return fmt.Sprintf(`# Managed by phpanel-agent. Re-applied on every agent start.
server {
    listen 80;
    listen [::]:80;
    server_name %s;

    location /.well-known/acme-challenge/ {
        root %s;
        try_files $uri =404;
    }

    location / {
        return 444;
    }
}
`, strings.Join(names, " "), hostCertWebroot)
}

// hostCertPreconditions reports whether issuance can even be attempted.
//
// The gate is the ACME client's email, not cfg.SSL.ACME.Email. The panel
// can supply the ACME account address over SetFleetConfig, in which case
// the config field stays empty on disk while the client reads the pushed
// address. Reading the config field here skipped issuance on every
// fleet-configured node, logged "ssl.acme.email is empty", and left
// Postfix and Dovecot on the self-signed pair until the next six-hourly
// tick.
func hostCertPreconditions(cfg *config.Config, acmeClient *acme.Client) error {
	if cfg == nil {
		return errors.New("host cert: no config")
	}
	if acmeClient == nil {
		return errors.New("host cert: ACME not configured (no ACME client)")
	}
	if !acmeClient.Ready() {
		return errors.New("host cert: no ACME email configured (set ssl.acme.email or push it with SetFleetConfig)")
	}
	return nil
}

// EnsureHostCert issues (or renews) the agent's external TLS cert
// using ACME and lays it down at /etc/phpanel/certs/host.{crt,key}
// — where postfix and dovecot already look. It covers the hostname and
// the DAV name. Each local mail domain gets its own certificate for
// mail.<domain> and mta-sts.<domain> in the same pass (mail_certs.go),
// which the services select by SNI. Idempotent: a certificate that
// already covers its names with more than 14 days left is kept.
//
// The dance:
//
//  1. Resolve the hostname (cfg.Bootstrap.HostHostname or
//     os.Hostname) and verify its A record points at one of our
//     local IPs, together with every tenant name that needs an order.
//     If the public DNS is wrong, ACME will fail with a much less
//     helpful error inside lego — bail early with a clear message.
//  2. Drop the host-vhost nginx config so the challenge URL is
//     reachable for every name, reload nginx.
//  3. Call acme.Client.Issue with an HTTP-01 webroot solver
//     pointing at hostCertWebroot, for the host and for each domain.
//  4. Atomically rotate the pairs.
//  5. Reload postfix + dovecot so they pick up the new chains.
//
// Failure at ACME stage: cert files left untouched (the existing
// self-signed pair stays in place); the renewer retries on the
// next tick. The SNI configuration is published on every pass, even
// when issuance cannot run.
func EnsureHostCert(ctx context.Context, cfg *config.Config, plat platform.Platform, acmeClient *acme.Client) error {
	if err := recoverManagedCerts(); err != nil {
		return err
	}
	path := filepath.Join(mailDataDir, "domains")
	domains, enabled, err := readMailCertDomains(path)
	if err != nil {
		return err
	}
	issueErr := issueHostAndMailCerts(ctx, cfg, plat, acmeClient, domains, enabled)
	// A batch of orders can outlive a change to the mail maps.
	domains, _, err = readMailCertDomains(path)
	if err != nil {
		return errors.Join(issueErr, err)
	}
	return errors.Join(issueErr, syncMailSNI(ctx, domains, mailSNIServicesFor(cfg)))
}

func recoverManagedCerts() error {
	unlock := nginx.LockConfigMutation()
	defer unlock()
	if _, err := os.Lstat(hostCertPath + ".pending"); err == nil {
		if err := markMailSNIPending(mailCerts.certDir); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("host cert: check pending installation: %w", err)
	}
	if err := recoverHostCert(hostCertPath, hostKeyPath, func() {}); err != nil {
		return fmt.Errorf("host cert: finish pending installation: %w", err)
	}
	if err := recoverMailCerts(mailCerts.certDir); err != nil {
		return fmt.Errorf("mail certs: finish pending installation: %w", err)
	}
	return nil
}

func issueHostAndMailCerts(ctx context.Context, cfg *config.Config, plat platform.Platform, acmeClient *acme.Client, domains []string, mtaSTS map[string]bool) error {
	if err := hostCertPreconditions(cfg, acmeClient); err != nil {
		return err
	}
	hostname := strings.TrimSpace(hostnameFor(cfg))
	if hostname == "" {
		return errors.New("host cert: hostname is empty (set HOSTNAME or os.Hostname)")
	}
	if !strings.Contains(hostname, ".") {
		return fmt.Errorf("host cert: hostname %q is not fully qualified", hostname)
	}

	// The DAV listener shares the host cert; add its public hostname as a
	// SAN so webmail can verify it. Validation happens here, while the
	// shared DNS preflight below resolves it alongside every other name
	// exactly once.
	hostSANs, davExcluded := hostCertSANList(cfg, hostname)
	if davExcluded != nil {
		slog.Warn("host cert: dav acme_hostname excluded from cert",
			"dav", cfg.DAV.ACMEHostname, "error", davExcluded)
	}
	mailNames := mailCertPreflightNames(domains, mtaSTS, mailCerts.certDir)

	dnsResolver, err := newHostCertDNSResolver()
	if err != nil {
		return fmt.Errorf("host cert: configure DNS preflight: %w", err)
	}

	// Drop the tenant names that cannot answer a challenge yet, so one
	// undelegated domain cannot fail an order. All names, including DAV
	// and the primary hostname, share one bounded ten-second preflight
	// instead of serially consuming ten seconds each.
	kept, sanDropped, err := partitionResolvableSANs(ctx, hostname, slices.Concat(hostSANs[1:], mailNames), dnsResolver.verify)
	if err != nil {
		return fmt.Errorf("host cert: %w (set the A record before retrying)", err)
	}
	resolvable := make(map[string]bool, len(kept))
	for _, name := range kept {
		resolvable[name] = true
	}
	var davName string
	if DAVUsesManagedHostCert(cfg) {
		davName, _ = normalizeHostCertDNSName(cfg.DAV.ACMEHostname)
	}
	for name, err := range sanDropped {
		if name == davName {
			slog.Warn("host cert: dav acme_hostname excluded from cert",
				"dav", name, "error", err)
			continue
		}
		slog.Warn("host cert: SAN excluded until its DNS points here",
			"san", name, "error", err)
	}

	hostNames := []string{kept[0]}
	for _, name := range hostSANs[1:] {
		if n, ok := normalizeHostCertDNSName(name); ok && resolvable[n] {
			hostNames = append(hostNames, n)
		}
	}
	hostDue := !certCoversAllSANs(hostCertPath, hostKeyPath, hostNames, 14)
	jobs := planMailCertOrders(domains, mtaSTS, resolvable, mailCerts.certDir, mailCertOrdersPerPass)
	if !hostDue && len(jobs) == 0 {
		slog.Info("host cert: existing certs are recent and cover all names, skipping",
			"hostname", hostname, "mail_domains", len(domains), "excluded_sans", len(sanDropped))
		return nil
	}

	if err := os.MkdirAll(hostCertWebroot, 0755); err != nil { // #nosec G301 -- ACME http-01 webroot, must be readable by nginx
		return fmt.Errorf("host cert: mkdir webroot: %w", err)
	}
	// Every name after the hostname (DAV, mail.<domain> and
	// mta-sts.<domain>) must appear in the :80 server_name list so the
	// HTTP-01 challenge for each name routes to the shared webroot.
	if err := atomicWrite(hostNginxConfPath, []byte(renderHostNginxConf(kept[0], hostChallengeNames(hostNames, domains, mtaSTS))), 0644); err != nil {
		return fmt.Errorf("host cert: write nginx config: %w", err)
	}
	if plat != nil {
		if err := reloadNginx(ctx, plat); err != nil {
			return fmt.Errorf("host cert: reload nginx: %w", err)
		}
	}

	// HTTP-01 webroot is the same dir for every name — nginx serves any
	// of them out of /var/lib/phpanel/host-acme. The webroot is
	// agent-owned, so it is its own anchor.
	issue := func(ctx context.Context, names []string) ([]byte, []byte, error) {
		webroots := make(map[string]solver.Webroot, len(names))
		for _, n := range names {
			webroots[n] = solver.Webroot{Base: hostCertWebroot, Dir: hostCertWebroot}
		}
		return acmeClient.Issue(ctx, names, "http-01", solver.NewHTTP01(webroots))
	}
	var errs []error
	if hostDue {
		if err := issueHostCert(ctx, hostNames, issue); err != nil {
			errs = append(errs, err)
		} else {
			slog.Info("host cert: issued + installed", "hostname", hostname)
		}
	}
	errs = append(errs, ensureMailDomainCerts(ctx, jobs, issue))
	return errors.Join(errs...)
}

func issueHostCert(ctx context.Context, names []string, issue mailCertIssuer) error {
	certPEM, keyPEM, err := issue(ctx, names)
	if err != nil {
		return fmt.Errorf("host cert: ACME issue (%d SANs): %w", len(names), err)
	}
	if err := validateIssuedPair(certPEM, keyPEM, names); err != nil {
		return fmt.Errorf("host cert: %w", err)
	}
	// Share activation with the mail batch. One durable marker covers
	// both the default and SNI certificates until the reloads succeed.
	if err := markMailSNIPending(mailCerts.certDir); err != nil {
		return err
	}
	unlock := nginx.LockConfigMutation()
	defer unlock()
	if err := installHostCert(hostCertPath, hostKeyPath, certPEM, keyPEM, func() {}); err != nil {
		return fmt.Errorf("host cert: install issued pair: %w", err)
	}
	return nil
}

func reloadHostMailServices(ctx context.Context) {
	// Reload mail services so they pick up the rotated chain.
	// Using systemctl directly because the platform abstraction
	// doesn't carry a "reload-without-failing-if-unit-missing"
	// helper and we want the renewer to succeed even when the
	// operator has disabled mail on this node.
	for _, svc := range []string{"postfix", "dovecot"} {
		// #nosec G204 -- svc iterates the literal slice above
		if err := exec.CommandContext(ctx, "systemctl", "reload", svc).Run(); err != nil {
			slog.Warn("host cert: service reload failed", "service", svc, "error", err)
		}
	}
}

// DAVUsesManagedHostCert reports whether the DAV listener is configured to
// present the host certificate managed by EnsureHostCert. Custom DAV cert/key
// paths are operator-managed and must not pull dav.acme_hostname into the
// shared Postfix/Dovecot certificate.
func DAVUsesManagedHostCert(cfg *config.Config) bool {
	if cfg == nil || !cfg.DAV.Enabled {
		return false
	}
	return strings.TrimSpace(cfg.DAV.CertFile) == hostCertPath &&
		strings.TrimSpace(cfg.DAV.KeyFile) == hostKeyPath
}

func mergeDAVHostCertSANs(base []string, cfg *config.Config, hostname string) (sans []string, davExcluded error) {
	if !DAVUsesManagedHostCert(cfg) {
		return base, nil
	}
	return mergeHostCertSANs(base, cfg.DAV.ACMEHostname, hostname)
}

// mergeHostCertSANs adds the DAV ACME hostname to the host cert SAN list when
// it is configured, a valid DNS hostname, distinct from the primary hostname,
// and not already present. Invalid names are returned as davExcluded. Valid
// names are appended for the same bounded DNS preflight as every mail and
// MTA-STS name, avoiding a second, potentially inconsistent DAV lookup.
func mergeHostCertSANs(base []string, davHostname, hostname string) (sans []string, davExcluded error) {
	rawDAV := strings.TrimSpace(davHostname)
	if rawDAV == "" {
		return base, nil
	}
	dav, ok := normalizeHostCertDNSName(rawDAV)
	if !ok {
		return base, fmt.Errorf("invalid dav.acme_hostname %q", davHostname)
	}
	if host, ok := normalizeHostCertDNSName(hostname); ok && dav == host {
		return base, nil
	}
	for _, s := range base {
		existing, ok := normalizeHostCertDNSName(s)
		if (ok && existing == dav) || strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(s), "."), dav) {
			return base, nil
		}
	}
	return append(base, dav), nil
}

func normalizeHostCertDNSName(name string) (string, bool) {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if name == "" || len(name) > 253 || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
		return "", false
	}
	if strings.ContainsAny(name, "/\\\x00:") || strings.Contains(name, "..") {
		return "", false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", false
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return "", false
		}
	}
	return name, true
}

// hostnameFor returns the FQDN we ask ACME to issue for. Prefers
// the explicit hostname stored on the agent's bootstrap config (a
// future schema field — for now falls back to os.Hostname).
func hostnameFor(_ *config.Config) string {
	h, _ := os.Hostname()
	return h
}

type hostCertDNSResolver struct {
	servers []string
	local   map[string]struct{}
}

func newHostCertDNSResolver() (*hostCertDNSResolver, error) {
	servers, err := loadHostCertDNSServers([]string{
		systemdResolvedUpstreamPath,
		systemResolverConfigPath,
	})
	if err != nil {
		return nil, err
	}
	return &hostCertDNSResolver{servers: servers, local: localIPs()}, nil
}

// verify checks DNS directly instead of using LookupHost. LookupHost
// consults /etc/hosts first, where hostnamectl commonly maps the machine's
// FQDN to 127.0.1.1; the systemd upstream resolver file bypasses that local
// synthesis so it cannot conceal a conflicting A or AAAA response.
func (r *hostCertDNSResolver) verify(ctx context.Context, hostname string) error {
	addrs, err := lookupDNSHost(ctx, hostname, r.servers)
	if err != nil {
		return fmt.Errorf("DNS lookup %s: %w", hostname, err)
	}
	return evaluateHostResolution(hostname, addrs, r.local)
}

// UpstreamDNSServers returns the host's upstream resolvers in host:port
// form, read from systemd-resolved's upstream file with /etc/resolv.conf
// as a fallback.
//
// Callers use it to keep DNS lookups off the local stub and off
// /etc/hosts, where hostnamectl maps the machine's own FQDN to 127.0.1.1.
// The ACME DNS-01 pre-check needs this: a zone whose apex NS RRset names
// the host itself otherwise resolves its own nameserver to loopback and
// every propagation check fails against a port nothing listens on.
func UpstreamDNSServers() ([]string, error) {
	return loadHostCertDNSServers([]string{
		systemdResolvedUpstreamPath,
		systemResolverConfigPath,
	})
}

func loadHostCertDNSServers(paths []string) ([]string, error) {
	var loadErrors []error
	for _, path := range paths {
		cfg, err := dns.ClientConfigFromFile(path)
		if err != nil {
			loadErrors = append(loadErrors, fmt.Errorf("read %s: %w", path, err))
			continue
		}

		port := strings.TrimSpace(cfg.Port)
		if port == "" {
			port = "53"
		}
		servers := make([]string, 0, len(cfg.Servers))
		for _, server := range cfg.Servers {
			server = strings.TrimSpace(server)
			addr, err := netip.ParseAddr(server)
			if err != nil {
				loadErrors = append(loadErrors, fmt.Errorf("invalid DNS server %q in %s", server, path))
				continue
			}
			if isSystemdResolverStub(addr) {
				loadErrors = append(loadErrors, fmt.Errorf("ignore systemd-resolved stub %s in %s", server, path))
				continue
			}
			servers = append(servers, net.JoinHostPort(server, port))
		}
		if len(servers) > 0 {
			return servers, nil
		}
		loadErrors = append(loadErrors, fmt.Errorf("no DNS servers in %s", path))
	}
	if len(loadErrors) == 0 {
		return nil, errors.New("no DNS resolver configuration paths")
	}
	return nil, errors.Join(loadErrors...)
}

func isSystemdResolverStub(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr == netip.AddrFrom4([4]byte{127, 0, 0, 53}) ||
		addr == netip.AddrFrom4([4]byte{127, 0, 0, 54})
}

func lookupDNSHost(ctx context.Context, hostname string, servers []string) ([]string, error) {
	if len(servers) == 0 {
		return nil, errors.New("no DNS servers configured")
	}

	var lookupErrors []error
	for _, server := range servers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		addrs, err := lookupDNSHostAt(ctx, hostname, server)
		if err == nil {
			return addrs, nil
		}
		lookupErrors = append(lookupErrors, fmt.Errorf("server %s: %w", server, err))
	}
	return nil, errors.Join(lookupErrors...)
}

func lookupDNSHostAt(ctx context.Context, hostname, server string) ([]string, error) {
	types := [...]uint16{dns.TypeA, dns.TypeAAAA}
	type queryResult struct {
		index int
		msg   *dns.Msg
		err   error
	}
	results := make(chan queryResult, len(types))
	for index, queryType := range types {
		go func() {
			query := new(dns.Msg)
			query.SetQuestion(dns.Fqdn(hostname), queryType)
			client := &dns.Client{Timeout: hostCertDNSQueryTimeout}
			response, _, err := client.ExchangeContext(ctx, query, server)
			if err == nil && response == nil {
				err = errors.New("empty DNS response")
			}
			if err == nil && response.Rcode != dns.RcodeSuccess {
				err = fmt.Errorf("DNS response code %s", dns.RcodeToString[response.Rcode])
			}
			results <- queryResult{index: index, msg: response, err: err}
		}()
	}

	ordered := make([]queryResult, len(types))
	for range types {
		result := <-results
		ordered[result.index] = result
	}
	var queryErrors []error
	var addrs []string
	for _, result := range ordered {
		if result.err != nil {
			queryErrors = append(queryErrors, result.err)
			continue
		}
		addrs = append(addrs, dnsResponseAddresses(result.msg)...)
	}
	if len(queryErrors) > 0 {
		return nil, errors.Join(queryErrors...)
	}
	return addrs, nil
}

func dnsResponseAddresses(msg *dns.Msg) []string {
	if msg == nil {
		return nil
	}
	var addrs []string
	for _, answer := range msg.Answer {
		switch record := answer.(type) {
		case *dns.A:
			addrs = append(addrs, record.A.String())
		case *dns.AAAA:
			addrs = append(addrs, record.AAAA.String())
		}
	}
	return addrs
}

// evaluateHostResolution requires every public DNS address to belong to a
// local interface. A single wrong A or AAAA record can be selected by the CA,
// so accepting a partial match can still waste an authorization and its rate
// limit budget.
func evaluateHostResolution(hostname string, addrs []string, local map[string]struct{}) error {
	if len(addrs) == 0 {
		return fmt.Errorf("hostname %s resolved to no addresses", hostname)
	}

	localAddrs := make(map[netip.Addr]struct{}, len(local))
	for value := range local {
		addr, err := netip.ParseAddr(value)
		if err == nil {
			localAddrs[addr.Unmap()] = struct{}{}
		}
	}
	var mismatched []string
	for _, a := range addrs {
		addr, err := netip.ParseAddr(a)
		if err != nil {
			mismatched = append(mismatched, a)
			continue
		}
		if _, ok := localAddrs[addr.Unmap()]; !ok {
			mismatched = append(mismatched, a)
		}
	}
	if len(mismatched) > 0 {
		return fmt.Errorf("hostname %s resolves to %v; non-local addresses %v (local IPs %v)", hostname, addrs, mismatched, mapKeys(local))
	}
	return nil
}

// partitionResolvableSANs keeps the SAN list to names this host can
// actually answer an HTTP-01 challenge for.
//
// Let's Encrypt fails an order as a whole: one tenant domain that is not
// delegated yet takes down the agent's own hostname with it, so Postfix
// and Dovecot stay on the self-signed pair and every client that
// verifies TLS — webmail included — cannot connect. Dropping the names
// that cannot validate lets the rest of the certificate issue, and the
// six-hourly renewal picks up each tenant as its delegation lands.
//
// The primary hostname participates in the same bounded lookup batch, but a
// failure aborts issuance rather than silently dropping it. resolves must
// return promptly when ctx is canceled.
func partitionResolvableSANs(
	ctx context.Context,
	primary string,
	extra []string,
	resolves func(context.Context, string) error,
) (kept []string, dropped map[string]error, primaryErr error) {
	dropped = make(map[string]error)
	if resolves == nil {
		return nil, dropped, errors.New("nil DNS resolver")
	}
	primary, ok := normalizeHostCertDNSName(primary)
	if !ok {
		return nil, dropped, fmt.Errorf("invalid primary hostname %q", primary)
	}

	names := []string{primary}
	seen := map[string]struct{}{primary: {}}
	for _, name := range extra {
		normalized, valid := normalizeHostCertDNSName(name)
		if !valid {
			dropped[name] = fmt.Errorf("invalid DNS hostname %q", name)
			continue
		}
		if _, duplicate := seen[normalized]; duplicate {
			continue
		}
		seen[normalized] = struct{}{}
		names = append(names, normalized)
	}

	preflightCtx, cancel := context.WithTimeout(ctx, hostCertDNSPreflightTimeout)
	defer cancel()
	type resolution struct {
		name string
		err  error
	}
	jobs := make(chan string, len(names))
	results := make(chan resolution, len(names))
	for _, name := range names {
		jobs <- name
	}
	close(jobs)

	workerCount := min(hostCertDNSPreflightWorkers, len(names))
	var workers sync.WaitGroup
	workers.Add(workerCount)
	for range workerCount {
		go func() {
			defer workers.Done()
			for name := range jobs {
				err := preflightCtx.Err()
				if err == nil {
					err = resolves(preflightCtx, name)
				}
				results <- resolution{name: name, err: err}
			}
		}()
	}
	workers.Wait()
	close(results)

	resolved := make(map[string]error, len(names))
	for result := range results {
		resolved[result.name] = result.err
	}
	if err := resolved[primary]; err != nil {
		return nil, dropped, fmt.Errorf("hostname %s does not resolve to this host: %w", primary, err)
	}
	for _, name := range names {
		if err := resolved[name]; err != nil {
			dropped[name] = err
			continue
		}
		kept = append(kept, name)
	}
	return kept, dropped, nil
}

func localIPs() map[string]struct{} {
	out := map[string]struct{}{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipnet.IP
		// Never treat loopback or link-local addresses as externally
		// reachable certificate endpoints.
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			continue
		}
		out[ip.String()] = struct{}{}
	}
	return out
}

func mapKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// certCoversAllSANs checks the installed pair. For renewal, minDays also
// requires an issued certificate with enough validity left.
func certCoversAllSANs(certPath, keyPath string, wanted []string, minDays int) bool {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return false
	}
	return pairCoversNames(pair, wanted, minDays)
}

func pairCoversNames(pair tls.Certificate, wanted []string, minDays int) bool {
	cert := pair.Leaf
	if cert == nil {
		var err error
		cert, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return false
		}
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || !now.Add(time.Duration(minDays)*24*time.Hour).Before(cert.NotAfter) {
		return false
	}
	if minDays > 0 && cert.Issuer.CommonName == cert.Subject.CommonName {
		return false
	}
	for _, name := range wanted {
		if !slices.ContainsFunc(cert.DNSNames, func(san string) bool { return strings.EqualFold(name, san) }) {
			return false
		}
	}
	return true
}
