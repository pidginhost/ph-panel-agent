package mail

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// mtaSTSFragmentFile is the per-tenant MTA-STS fragment name, also the
// aggregate manifest name under the mail data dir. The host layer
// (internal/host) reads the aggregate to provision the policy host.
const (
	mtaSTSFragmentFile = "mta-sts"
	mtaSTSHostPrefix   = "mta-sts."
)

// writeMTASTSFragment records this tenant's MTA-STS-enabled mail
// domains as "domain<TAB>mode" lines. Only locally-routed domains with
// mode testing/enforce are written; remote-routed, unverified, disabled
// (none) and unset domains are skipped. An empty (but present) fragment is written
// when nothing is enabled so the aggregate rebuild is deterministic.
func writeMTASTSFragment(td string, tenant *provisioner.TenantInfo) (bool, error) {
	unverified := unverifiedMailDomains(tenant.Domains)
	var sb strings.Builder
	for _, d := range tenant.Domains {
		if d.MailUnverified || strings.EqualFold(strings.TrimSpace(d.MailRouting), provisioner.MailRoutingRemote) {
			continue
		}
		mode := strings.ToLower(strings.TrimSpace(d.MTASTSMode))
		if mode != "testing" && mode != "enforce" {
			continue
		}
		domain, ok := normalizeMTASTSDomain(d.Name)
		if !ok {
			return false, fmt.Errorf("invalid mta-sts domain %q", d.Name)
		}
		if _, skip := unverified[domain]; skip {
			continue
		}
		fmt.Fprintf(&sb, "%s\t%s\n", domain, mode)
	}
	changed, err := atomicWriteFile(filepath.Join(td, mtaSTSFragmentFile), []byte(sb.String()), 0644)
	return changed, err
}

func normalizeMTASTSDomain(domain string) (string, bool) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" || len(mtaSTSHostPrefix+domain) > 253 || !strings.Contains(domain, ".") {
		return "", false
	}
	if strings.ContainsAny(domain, "/\\\x00:") || strings.Contains(domain, "..") {
		return "", false
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 ||
			strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", false
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return "", false
		}
	}
	return domain, true
}
