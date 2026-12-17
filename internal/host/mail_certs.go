package host

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
)

// Each local mail domain gets its own certificate for mail.<domain>, plus
// mta-sts.<domain> when MTA-STS is on. Postfix, Dovecot, the MTA-STS
// policy hosts and DAV select it by SNI; the host certificate stays the
// default for clients that send no SNI. One shared certificate for every
// tenant stopped issuing past Let's Encrypt's 100-name limit and showed
// every co-hosted domain to anyone who connected.
type mailCertLayout struct {
	mtaConf    string // nginx policy hosts
	certDir    string // <domain>.crt and <domain>.key
	sniMap     string // Postfix tls_server_sni_maps source
	dovecotSNI string // Dovecot local_name blocks
}

// The Dovecot file must sort after 99-phpanel.conf under both byte and
// locale order. Dovecot 2.3 warns when a global ssl_cert follows a
// local_name filter that sets it.

var mailCerts = mailCertLayout{
	mtaConf:    mtaSTSNginxConfPath,
	certDir:    "/etc/phpanel/certs/mail",
	sniMap:     filepath.Join(mailDataDir, "sni_map"),
	dovecotSNI: filepath.Join(dovecotConfDir, "99-phpanel_sni.conf"),
}

// mailCertOrdersPerPass bounds new orders per host certificate pass, so a
// node that gains hundreds of domains at once spreads them over passes.
const mailCertOrdersPerPass = 20

// mailCertFailures records the last failed order per domain. Failed
// domains go to the back of the next pass, so a few broken domains cannot
// use up every order slot. Only the host certificate loop uses it.
var mailCertFailures = map[string]time.Time{}

// mailSNIDovecotV24 reports whether Dovecot needs the 2.4 syntax.
var mailSNIDovecotV24 = detectDovecotV24

type mailCertPair struct {
	domain, cert, key string
}

type mailCertJob struct {
	domain  string
	names   []string
	renewal bool
}

type mailSNIServices struct {
	postfix, dovecot bool
}

func mailSNIServicesFor(cfg *config.Config) mailSNIServices {
	if cfg == nil {
		return mailSNIServices{}
	}
	return mailSNIServices{
		postfix: strings.EqualFold(strings.TrimSpace(cfg.Provisioners.Mail.SMTP), "postfix"),
		dovecot: strings.EqualFold(strings.TrimSpace(cfg.Provisioners.Mail.IMAP), "dovecot"),
	}
}

func mailCertPaths(dir, domain string) (cert, key string) {
	return filepath.Join(dir, domain+".crt"), filepath.Join(dir, domain+".key")
}

// readMailDomains reads the Postfix virtual_mailbox_domains source: one
// domain per line, optionally followed by a status word. Names that are
// not plain DNS names are skipped, since they end up in file names and in
// nginx, Postfix and Dovecot configuration.
func readMailDomains(path string) ([]string, error) {
	body, err := os.ReadFile(path) // #nosec G304 -- agent-managed file path, not operator input
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read mail domains: %w", err)
	}
	seen := map[string]struct{}{}
	var out []string
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		domain, ok := normalizeMTASTSDomain(fields[0])
		if !ok {
			continue
		}
		if _, dup := seen[domain]; dup {
			continue
		}
		seen[domain] = struct{}{}
		out = append(out, domain)
	}
	return out, nil
}

// The Postfix table contains domains with mailboxes or forwarders. Local
// policy hosts can exist before either, so take the union for every reader.
func readMailCertDomains(path string) ([]string, map[string]bool, error) {
	domains, err := readMailDomains(path)
	if err != nil {
		return nil, nil, err
	}
	entries, err := readMTASTSManifest(filepath.Join(filepath.Dir(path), mtaSTSManifestFile))
	if err != nil {
		return nil, nil, err
	}
	enabled := make(map[string]bool, len(entries))
	for _, domain := range domains {
		enabled[domain] = false
	}
	for _, e := range entries {
		if _, ok := enabled[e.Domain]; !ok {
			domains = append(domains, e.Domain)
		}
		enabled[e.Domain] = true
	}
	return domains, enabled, nil
}

// mailCertNames lists the names a domain's certificate should cover.
func mailCertNames(domain string, mtaSTS bool) []string {
	names := []string{"mail." + domain}
	if mtaSTS {
		names = append(names, mtaSTSHostPrefix+domain)
	}
	return names
}

// hostCertSANList returns the host certificate names: the hostname and
// the DAV name when DAV presents the host certificate. davExcluded
// reports a configured DAV name that is not valid.
func hostCertSANList(cfg *config.Config, hostname string) (sans []string, davExcluded error) {
	return mergeDAVHostCertSANs([]string{hostname}, cfg, hostname)
}

// hostChallengeNames is the :80 server_name list after the hostname. It
// keeps every tenant mail name so HTTP-01 for the per-domain orders
// reaches the shared webroot.
func hostChallengeNames(hostSANs, domains []string, mtaSTS map[string]bool) []string {
	seen := map[string]struct{}{}
	var out []string
	add := func(name string) {
		if _, dup := seen[name]; !dup {
			seen[name] = struct{}{}
			out = append(out, name)
		}
	}
	if len(hostSANs) > 0 {
		seen[hostSANs[0]] = struct{}{}
		for _, name := range hostSANs[1:] {
			add(name)
		}
	}
	for _, domain := range domains {
		for _, name := range mailCertNames(domain, mtaSTS[domain]) {
			add(name)
		}
	}
	return out
}

// mailCertPreflightNames lists the names of every domain whose pair does
// not already cover them with time to spare. Only those need DNS checks.
func mailCertPreflightNames(domains []string, mtaSTS map[string]bool, dir string) []string {
	var out []string
	for _, domain := range domains {
		names := mailCertNames(domain, mtaSTS[domain])
		cert, key := mailCertPaths(dir, domain)
		if !certCoversAllSANs(cert, key, names, 14) {
			out = append(out, names...)
		}
	}
	return out
}

// planMailCertOrders picks the domains to order this pass. A domain whose
// mail name does not resolve here is skipped; one whose policy host alone
// does not resolve is ordered without it. Recent failures go last, then
// renewals before new domains.
func planMailCertOrders(domains []string, mtaSTS, resolvable map[string]bool, dir string, limit int) []mailCertJob {
	var jobs []mailCertJob
	for _, domain := range domains {
		names := mailCertNames(domain, mtaSTS[domain])
		if !resolvable[names[0]] {
			continue
		}
		if len(names) > 1 && !resolvable[names[1]] {
			names = names[:1]
		}
		cert, key := mailCertPaths(dir, domain)
		if certCoversAllSANs(cert, key, names, 14) {
			continue
		}
		_, err := os.Lstat(cert)
		jobs = append(jobs, mailCertJob{domain: domain, names: names, renewal: err == nil})
	}
	sort.SliceStable(jobs, func(i, j int) bool {
		fi, fj := mailCertFailures[jobs[i].domain], mailCertFailures[jobs[j].domain]
		if !fi.Equal(fj) {
			return fi.Before(fj)
		}
		if jobs[i].renewal != jobs[j].renewal {
			return jobs[i].renewal
		}
		return jobs[i].domain < jobs[j].domain
	})
	if len(jobs) > limit {
		jobs = jobs[:limit]
	}
	return jobs
}

type mailCertIssuer func(ctx context.Context, names []string) (certPEM, keyPEM []byte, err error)

// issueMailCerts orders and installs each job's pair. The pending marker
// goes down before the first install, so the SNI reload still happens if
// the agent stops before syncMailSNI.
func issueMailCerts(ctx context.Context, jobs []mailCertJob, dir string, issue mailCertIssuer) (int, error) {
	if len(jobs) == 0 {
		return 0, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, fmt.Errorf("mail certs: mkdir %s: %w", dir, err)
	}
	installed := 0
	marked := false
	var errs []error
	for _, job := range jobs {
		if err := ctx.Err(); err != nil {
			return installed, errors.Join(append(errs, err)...)
		}
		certPEM, keyPEM, err := issue(ctx, job.names)
		if err == nil {
			err = validateIssuedPair(certPEM, keyPEM, job.names)
		}
		if err == nil && !marked {
			err = markMailSNIPending(dir)
			marked = err == nil
		}
		if err == nil {
			cert, key := mailCertPaths(dir, job.domain)
			unlock := nginx.LockConfigMutation()
			err = installHostCert(cert, key, certPEM, keyPEM, func() {})
			unlock()
		}
		if err != nil {
			mailCertFailures[job.domain] = time.Now()
			errs = append(errs, fmt.Errorf("%s: %w", job.domain, err))
			continue
		}
		delete(mailCertFailures, job.domain)
		installed++
	}
	return installed, errors.Join(errs...)
}

func validateIssuedPair(cert, key []byte, names []string) error {
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil || !pairCoversNames(pair, names, 0) {
		return errors.New("issued pair is invalid or does not cover the requested names")
	}
	return nil
}

// recoverMailCerts finishes installations an earlier pass left pending.
func recoverMailCerts(dir string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("list pending mail certificates: %w", err)
	}
	var errs []error
	for _, entry := range entries {
		domain, pending := strings.CutSuffix(entry.Name(), ".crt.pending")
		if !pending {
			continue
		}
		cert, key := mailCertPaths(dir, domain)
		if err := markMailSNIPending(dir); err != nil {
			return err
		}
		if err := recoverHostCert(cert, key, func() {}); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", filepath.Base(cert), err))
		}
	}
	return errors.Join(errs...)
}

func mailSNIPendingMarker(dir string) string {
	return filepath.Join(dir, ".reload-pending")
}

func markMailSNIPending(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mail certs: create directory: %w", err)
	}
	return atomicWrite(mailSNIPendingMarker(dir), []byte("pending\n"), 0o600)
}

// installedMailCertPairs returns the domains whose pair loads and covers
// mail.<domain>. Only those may appear in the SNI configuration: Dovecot
// refuses to start on a missing file.
func installedMailCertPairs(dir string, domains []string) []mailCertPair {
	var pairs []mailCertPair
	for _, domain := range domains {
		cert, key := mailCertPaths(dir, domain)
		if certCoversAllSANs(cert, key, []string{"mail." + domain}, 0) {
			pairs = append(pairs, mailCertPair{domain: domain, cert: cert, key: key})
		}
	}
	return pairs
}

// renderPostfixSNIMap lists the key before its chain, the order
// `postmap -F` expects for tls_server_sni_maps.
func renderPostfixSNIMap(pairs []mailCertPair) string {
	var b strings.Builder
	b.WriteString("# Managed by phpanel-agent.\n")
	for _, p := range pairs {
		fmt.Fprintf(&b, "mail.%s %s %s\n", p.domain, p.key, p.cert)
	}
	return b.String()
}

func renderDovecotSNIConf(pairs []mailCertPair, useV24 bool) string {
	var b strings.Builder
	b.WriteString("# Managed by phpanel-agent. Re-applied on every certificate pass.\n")
	for _, p := range pairs {
		if useV24 {
			fmt.Fprintf(&b, "local_name mail.%s {\n  ssl_server_cert_file = %s\n  ssl_server_key_file = %s\n}\n", p.domain, p.cert, p.key)
		} else {
			fmt.Fprintf(&b, "local_name mail.%s {\n  ssl_cert = <%s\n  ssl_key = <%s\n}\n", p.domain, p.cert, p.key)
		}
	}
	return b.String()
}

// syncMailSNI publishes the installed pairs to Postfix and Dovecot,
// reloads them once when anything changed, and then removes the pairs of
// domains that left this node.
func syncMailSNI(ctx context.Context, domains []string, services mailSNIServices) error {
	dir := mailCerts.certDir
	pending, err := mailSNIIsPending(dir)
	if err != nil {
		return err
	}
	pairs := installedMailCertPairs(dir, domains)

	if services.postfix {
		changed, err := syncPostfixSNI(ctx, pairs, pending)
		if err != nil {
			return err
		}
		if changed {
			if err := reloadMailService(ctx, "postfix"); err != nil {
				return err
			}
		}
	}
	if services.dovecot {
		if err := syncDovecotSNI(ctx, pairs, mailSNIDovecotV24(ctx), pending, true); err != nil {
			return err
		}
	}
	if err := os.Remove(mailSNIPendingMarker(dir)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("mail certs: clear pending reload: %w", err)
	}
	return pruneMailCerts(dir, domains)
}

func reloadMailService(ctx context.Context, service string) error {
	if _, err := hostCommandOutput(ctx, "systemctl", "try-reload-or-restart", service); err != nil {
		return fmt.Errorf("mail certs: reload %s: %w", service, err)
	}
	return nil
}

func mailSNIIsPending(dir string) (bool, error) {
	_, err := os.Lstat(mailSNIPendingMarker(dir))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("mail certs: check pending reload: %w", err)
	}
	return true, nil
}

// syncPostfixSNI rebuilds the map when its text changed, its database is
// missing, or a pair was replaced: `postmap -F` copies the files into the
// database, so a renewal needs a rebuild even when the text is the same.
func syncPostfixSNI(ctx context.Context, pairs []mailCertPair, pending bool) (bool, error) {
	path := mailCerts.sniMap
	source := renderPostfixSNIMap(pairs)
	previous, err := os.ReadFile(path) // #nosec G304 -- managed Postfix map source
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("read Postfix SNI map: %w", err)
	}
	if !pending && string(previous) == source {
		src, srcErr := os.Lstat(path)
		db, dbErr := os.Lstat(path + ".db")
		if srcErr == nil && dbErr == nil && src.Mode().IsRegular() && db.Mode().IsRegular() &&
			src.Mode().Perm() == 0o600 && db.Mode().Perm() == 0o600 && !db.ModTime().Before(src.ModTime()) {
			return false, nil
		}
	}
	// Record work before changing the source. A failed build can leave
	// an older database beside a source that already matches.
	if err := markMailSNIPending(mailCerts.certDir); err != nil {
		return false, err
	}
	if err := atomicWrite(path, []byte(source), 0o600); err != nil {
		return false, fmt.Errorf("write Postfix SNI map: %w", err)
	}
	if _, err := hostCommandOutput(ctx, "postmap", "-F", "hash:"+path); err != nil {
		return false, fmt.Errorf("mail certs: postmap -F %s: %w", path, err)
	}
	if err := os.Chmod(path+".db", 0o600); err != nil {
		return false, fmt.Errorf("mail certs: chmod %s.db: %w", path, err)
	}
	return true, syncDir(filepath.Dir(path))
}

// Check pending publications even when the previous pass wrote the
// complete snippet. It may have stopped before validation or activation.
func syncDovecotSNI(ctx context.Context, pairs []mailCertPair, useV24, pending, reload bool) error {
	path := mailCerts.dovecotSNI
	conf := renderDovecotSNIConf(pairs, useV24)
	previous, err := os.ReadFile(path) // #nosec G304 -- agent-managed Dovecot snippet
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("mail certs: read %s: %w", path, err)
	}
	changed := !exists || string(previous) != conf
	if !changed && !pending {
		return nil
	}
	restore := func() error {
		if !changed {
			return nil
		}
		if exists {
			return atomicWrite(path, previous, 0o644)
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return syncDir(filepath.Dir(path))
	}
	if changed {
		if err := markMailSNIPending(mailCerts.certDir); err != nil {
			return err
		}
		if err := atomicWrite(path, []byte(conf), 0o644); err != nil {
			return errors.Join(fmt.Errorf("mail certs: write %s: %w", path, err), restore())
		}
	}
	// Command diagnostics can contain configuration values.
	if _, err := hostCommandOutput(ctx, "doveconf", "-n"); err != nil {
		return errors.Join(fmt.Errorf("mail certs: doveconf rejected %s: %w", path, err), restore())
	}
	if reload {
		if err := reloadMailService(ctx, "dovecot"); err != nil {
			return errors.Join(err, restore())
		}
	}
	return nil
}

// pruneMailCerts removes the pairs of domains that are no longer hosted
// here. It runs only after the services stopped referencing them.
func pruneMailCerts(dir string, domains []string) error {
	keep := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		keep[d] = struct{}{}
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("mail certs: read %s: %w", dir, err)
	}
	// The host loop calls mail and nginx reconciliation separately. Either
	// can fail or be interrupted, and an unmanaged service may still have
	// a snippet on disk. Keep every referenced pair until both are done.
	for _, marker := range []string{mailSNIPendingMarker(dir), mtaSTSReloadMarker(mailCerts.mtaConf)} {
		if _, err := os.Lstat(marker); err == nil {
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("check pending reload: %w", err)
		}
	}
	for _, path := range []string{mailCerts.mtaConf, mailCerts.dovecotSNI, mailCerts.sniMap} {
		body, err := os.ReadFile(path) // #nosec G304 -- managed service configuration paths
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("check mail certificate references: %w", err)
		}
		for field := range strings.FieldsSeq(string(body)) {
			path := strings.Trim(field, "<;")
			if filepath.Dir(path) == dir && strings.HasSuffix(path, ".crt") {
				keep[strings.TrimSuffix(filepath.Base(path), ".crt")] = struct{}{}
			}
		}
	}
	for domain := range mailCertFailures {
		if _, ok := keep[domain]; !ok {
			delete(mailCertFailures, domain)
		}
	}
	removed := false
	var errs []error
	for _, e := range entries {
		name := e.Name()
		var domain string
		for _, suffix := range []string{".crt.pending", ".crt", ".key"} {
			if strings.HasSuffix(name, suffix) {
				domain = strings.TrimSuffix(name, suffix)
				break
			}
		}
		if domain == "" || strings.HasPrefix(name, ".") {
			continue
		}
		if _, ok := keep[domain]; ok {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
			continue
		}
		removed = true
	}
	if removed {
		errs = append(errs, syncDir(dir))
	}
	return errors.Join(errs...)
}

// ensureMailDomainCerts orders the per-domain pairs planned for this pass
// and logs the outcome.
func ensureMailDomainCerts(ctx context.Context, jobs []mailCertJob, issue mailCertIssuer) error {
	if len(jobs) == 0 {
		return nil
	}
	installed, err := issueMailCerts(ctx, jobs, mailCerts.certDir, issue)
	slog.Info("mail certs: pass finished", "ordered", len(jobs), "installed", installed)
	if err != nil {
		return fmt.Errorf("mail certs: %w", err)
	}
	return nil
}

// prepareMailSNI publishes the installed pairs during bootstrap, before
// main.cf names the Postfix map and before the services restart. It does
// not reload anything: bootstrap restarts the services afterwards.
func prepareMailSNI(ctx context.Context, domainsFile string, services mailSNIServices, useV24 bool) error {
	// Bootstrap runs before the certificate loop. Finish interrupted
	// installations before either service reads the new configuration.
	if err := recoverMailCerts(mailCerts.certDir); err != nil {
		return fmt.Errorf("recover mail certificates: %w", err)
	}
	pending, err := mailSNIIsPending(mailCerts.certDir)
	if err != nil {
		return err
	}
	domains, _, err := readMailCertDomains(domainsFile)
	if err != nil {
		return err
	}
	pairs := installedMailCertPairs(mailCerts.certDir, domains)
	if services.postfix {
		if _, err := syncPostfixSNI(ctx, pairs, pending); err != nil {
			return err
		}
	}
	if services.dovecot {
		return syncDovecotSNI(ctx, pairs, useV24, pending, false)
	}
	return nil
}
