package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
)

const (
	// hostCertPath / hostKeyPath are where EnsureHostCert installs the
	// host TLS chain; the MTA-STS :443 server presents the same cert
	// (it carries the mta-sts.<domain> SANs).
	hostCertPath = "/etc/phpanel/certs/host.crt"
	hostKeyPath  = "/etc/phpanel/certs/host.key"

	// mtaSTSNginxConfPath is the dedicated server-block file for the
	// policy host. Separate from the :80 host-challenge conf so it can
	// be written only once the host cert exists and removed cleanly
	// when no domain has MTA-STS enabled.
	mtaSTSNginxConfPath = "/etc/nginx/sites-enabled/zz-phpanel-mta-sts.conf"
)

// renderMTASTSNginxConf produces one TLS server block per enabled
// domain. Each serves only /.well-known/mta-sts.txt from the domain's
// policy dir and 404s everything else, so the policy host can never
// leak other content. legacyHTTP2 selects the HTTP/2 form the host's
// nginx accepts (nginx.TLSListen). Returns "" when there are no enabled
// domains; the caller then removes the conf file.
func renderMTASTSNginxConf(entries []mtaStsEntry, legacyHTTP2 bool) string {
	if len(entries) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("# Managed by phpanel-agent. Re-applied on every agent start.\n")
	for _, e := range entries {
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
`, e.Domain, hostCertPath, hostKeyPath, mtaSTSPolicyDir, nginx.TLSListen(legacyHTTP2, "443", "[::]:443"))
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
// The :443 conf references the host cert, so it is only written once
// the cert exists and covers the enabled mta-sts.<domain> SANs
// (EnsureHostCert runs first). When no domain has MTA-STS enabled the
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

	conf := renderMTASTSNginxConf(entries, nginx.LegacyHTTP2())
	changed, err := reconcileMTASTSConf(conf, entries)
	if err != nil {
		return err
	}
	if changed && plat != nil {
		if err := plat.ServiceReload(ctx, "nginx"); err != nil {
			return fmt.Errorf("mta-sts: reload nginx: %w", err)
		}
		return completeMTASTSReload(mtaSTSNginxConfPath)
	}
	return nil
}

// reconcileMTASTSConf writes (or removes, when conf is empty) the
// :443 server-block file and reports whether nginx needs to reload. Only when a server block is wanted does it require the host
// cert to cover every policy host; without that, nginx would expose an
// MTA-STS endpoint senders cannot validate.
func reconcileMTASTSConf(conf string, entries []mtaStsEntry) (bool, error) {
	return reconcileMTASTSConfAt(conf, entries, mtaSTSNginxConfPath, hostCertPath, hostKeyPath)
}

func reconcileMTASTSConfAt(conf string, entries []mtaStsEntry, confPath, certPath, keyPath string) (bool, error) {
	existing, exists, err := readMTASTSConf(confPath)
	if err != nil {
		return false, err
	}

	if conf != "" && !certCoversMTASTSEntries(certPath, keyPath, entries) {
		conf = ""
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

func certCoversMTASTSEntries(certPath, keyPath string, entries []mtaStsEntry) bool {
	if len(entries) == 0 {
		return true
	}
	return certCoversAllSANs(certPath, keyPath, mtaStsCertSANs(entries), 0)
}
