package host

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
)

const (
	// hostCertPath / hostKeyPath are where EnsureHostCert installs the
	// host TLS chain. Older host certificates also carry mta-sts.<domain>
	// names; a policy host uses one until its domain has its own.
	hostCertPath = "/etc/phpanel/certs/host.crt"
	hostKeyPath  = "/etc/phpanel/certs/host.key"

	// mtaSTSNginxConfPath is the dedicated server-block file for the
	// policy host. Separate from the :80 host-challenge conf so it can
	// be written only once the host cert exists and removed cleanly
	// when no domain has MTA-STS enabled.
	mtaSTSNginxConfPath = "/etc/nginx/sites-enabled/zz-phpanel-mta-sts.conf"
)

// mtaSTSHost is a policy host and the certificate nginx presents for it.
type mtaSTSHost struct {
	Domain, Cert, Key string
	fingerprint       [sha256.Size]byte
}

// mtaSTSServedHosts picks a certificate for each enabled policy host: the
// domain's own pair when it covers mta-sts.<domain>, else the host
// certificate when it still does. A host neither covers is left out, so
// nginx never presents a certificate senders cannot validate.
func mtaSTSServedHosts(entries []mtaStsEntry, mailCertDir, hostCert, hostKey string) []mtaSTSHost {
	var out []mtaSTSHost
	for _, e := range entries {
		domain, ok := normalizeMTASTSDomain(e.Domain)
		if !ok {
			continue
		}
		name := []string{mtaSTSHostPrefix + domain}
		cert, key := mailCertPaths(mailCertDir, domain)
		for _, candidate := range []mtaSTSHost{{Domain: domain, Cert: cert, Key: key}, {Domain: domain, Cert: hostCert, Key: hostKey}} {
			pair, err := tls.LoadX509KeyPair(candidate.Cert, candidate.Key)
			if err != nil || !pairCoversNames(pair, name, 0) {
				continue
			}
			// A renewal replaces the chain without changing either path.
			hash := sha256.New()
			for _, der := range pair.Certificate {
				hash.Write(der)
			}
			hash.Sum(candidate.fingerprint[:0])
			out = append(out, candidate)
			break
		}
	}
	return out
}

// renderMTASTSNginxConf produces one TLS server block per served policy
// host. Each serves only /.well-known/mta-sts.txt from the domain's
// policy dir and 404s everything else, so the policy host can never
// leak other content. legacyHTTP2 selects the HTTP/2 form the host's
// nginx accepts (nginx.TLSListen). Returns "" when there are no hosts;
// the caller then removes the conf file.
func renderMTASTSNginxConf(hosts []mtaSTSHost, legacyHTTP2 bool) string {
	if len(hosts) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("# Managed by phpanel-agent. Re-applied on every agent start.\n")
	for _, h := range hosts {
		fmt.Fprintf(&b, "# Certificate chain SHA256 %x\n", h.fingerprint)
		fmt.Fprintf(&b, `server {
%[5]s
    server_name mta-sts.%[1]s;

    ssl_certificate %[2]s;
    ssl_certificate_key %[3]s;

    root %[4]s/%[1]s;

    location = /.well-known/mta-sts.txt {
        default_type text/plain;
        try_files /.well-known/mta-sts.txt =404;
    }

    location / {
        return 404;
    }
}
`, h.Domain, h.Cert, h.Key, mtaSTSPolicyDir, nginx.TLSListen(legacyHTTP2, "443", "[::]:443"))
	}
	return b.String()
}

// writeMTASTSPolicies writes each enabled domain's policy file at
// <policyDir>/<domain>/.well-known/mta-sts.txt and prunes policy dirs
// for domains no longer enabled. Idempotent: re-running with the same
// entries rewrites identical content.
func writeMTASTSPolicies(policyDir string, entries []mtaStsEntry) error {
	wanted := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		domain, ok := normalizeMTASTSDomain(e.Domain)
		if !ok {
			return fmt.Errorf("invalid mta-sts domain %q", e.Domain)
		}
		wanted[domain] = struct{}{}
		body := renderMTASTSPolicy(domain, e.Mode)
		if body == "" {
			continue
		}
		wk := filepath.Join(policyDir, domain, ".well-known")
		if err := os.MkdirAll(wk, 0o755); err != nil { // #nosec G301 -- served by nginx, must be readable
			return fmt.Errorf("mkdir policy dir %s: %w", wk, err)
		}
		if err := atomicWrite(filepath.Join(wk, "mta-sts.txt"), []byte(body), 0o644); err != nil {
			return fmt.Errorf("write policy %s: %w", domain, err)
		}
	}
	return pruneMTASTSPolicies(policyDir, wanted)
}

// pruneMTASTSPolicies removes policy dirs under policyDir whose domain
// is not in wanted. A missing policyDir is not an error.
func pruneMTASTSPolicies(policyDir string, wanted map[string]struct{}) error {
	ents, err := os.ReadDir(policyDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read policy dir: %w", err)
	}
	for _, ent := range ents {
		if !ent.IsDir() {
			continue
		}
		if _, keep := wanted[ent.Name()]; keep {
			continue
		}
		if err := os.RemoveAll(filepath.Join(policyDir, ent.Name())); err != nil {
			return fmt.Errorf("prune policy %s: %w", ent.Name(), err)
		}
	}
	return nil
}

// EnsureMTASTSServing reconciles the policy files and the :443 server
// block from the manifest the mail provisioner writes. It is safe to
// call on every agent start / renewal tick and after a reconcile.
//
// Each :443 server block presents a certificate that covers its policy
// host (EnsureHostCert runs first); a host without one is left out until
// its certificate is issued. When no domain has MTA-STS enabled the
// conf file and policy tree are removed. A pending reload is retried even
// when the configuration already matches.
func EnsureMTASTSServing(ctx context.Context, plat platform.Platform) error {
	entries, err := readMTASTSManifest(filepath.Join(mailDataDir, mtaSTSManifestFile))
	if err != nil {
		return fmt.Errorf("mta-sts manifest: %w", err)
	}

	if err := writeMTASTSPolicies(mtaSTSPolicyDir, entries); err != nil {
		return fmt.Errorf("mta-sts policies: %w", err)
	}

	unlock := nginx.LockConfigMutation()
	defer unlock()
	hosts := mtaSTSServedHosts(entries, mailCerts.certDir, hostCertPath, hostKeyPath)
	conf := renderMTASTSNginxConf(hosts, nginx.LegacyHTTP2())
	changed, err := reconcileMTASTSConfAt(conf, mailCerts.mtaConf)
	if err != nil {
		return err
	}
	if changed && plat != nil {
		if err := reloadNginxLocked(ctx, plat); err != nil {
			return fmt.Errorf("mta-sts: reload nginx: %w", err)
		}
		if err := completeMTASTSReload(mailCerts.mtaConf); err != nil {
			return err
		}
		// Mail reconciliation left any pair named by the previous nginx
		// configuration in place. It is now safe to retire those pairs.
		domains, _, err := readMailCertDomains(filepath.Join(mailDataDir, "domains"))
		if err != nil {
			return err
		}
		return pruneMailCerts(mailCerts.certDir, domains)
	}
	return nil
}

// reconcileMTASTSConfAt writes (or removes, when conf is empty) the
// :443 server-block file and reports whether nginx needs to reload.
func reconcileMTASTSConfAt(conf, confPath string) (bool, error) {
	existing, exists, err := readMTASTSConf(confPath)
	if err != nil {
		return false, err
	}

	wantFile := conf != ""
	if exists == wantFile && string(existing) == conf {
		_, err := os.Lstat(mtaSTSReloadMarker(confPath))
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("mta-sts: check pending reload: %w", err)
		}
		// A previous rename or removal may still need its directory sync.
		return true, syncDir(filepath.Dir(confPath))
	}
	if err := atomicWrite(mtaSTSReloadMarker(confPath), []byte("pending\n"), 0o600); err != nil {
		return false, fmt.Errorf("mta-sts: record pending reload: %w", err)
	}
	if conf == "" {
		if err := os.Remove(confPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("mta-sts: remove conf: %w", err)
		}
		return true, syncDir(filepath.Dir(confPath))
	}
	if err := atomicWrite(confPath, []byte(conf), 0o644); err != nil {
		return false, fmt.Errorf("mta-sts: write conf: %w", err)
	}
	return true, nil
}

func mtaSTSReloadMarker(confPath string) string {
	// nginx includes sites-enabled/*. A leading dot keeps the marker out.
	return filepath.Join(filepath.Dir(confPath), "."+filepath.Base(confPath)+".pending")
}

func completeMTASTSReload(confPath string) error {
	if err := os.Remove(mtaSTSReloadMarker(confPath)); err != nil {
		return fmt.Errorf("mta-sts: clear pending reload: %w", err)
	}
	return syncDir(filepath.Dir(confPath))
}

func readMTASTSConf(path string) ([]byte, bool, error) {
	existing, err := os.ReadFile(path) // #nosec G304 -- agent-managed conf path
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("mta-sts: read existing conf: %w", err)
	}
	return existing, true, nil
}
