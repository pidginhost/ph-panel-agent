package host

import (
	"fmt"
	"os"
	"strings"
)

// MTA-STS (RFC 8461) policy host support. The panel publishes the
// mta-sts.<domain> A record and the _mta-sts TXT; the agent terminates
// TLS for mta-sts.<domain> on the host cert and serves the policy file
// at https://mta-sts.<domain>/.well-known/mta-sts.txt.
//
// Per-domain mode flows from the panel via the mail provisioner, which
// writes the manifest read here. The host cert + nginx layer
// (host_cert.go) consumes this file to extend the cert SANs and render
// the :443 policy server block.
const (
	// mtaSTSMaxAge is the policy lifetime in seconds (7 days). MUST
	// match the value the panel hashes into the _mta-sts TXT id, or
	// senders would see an id that does not describe the served
	// policy.
	mtaSTSMaxAge = 604800

	// mtaSTSManifestPath is the agent-written list of mail domains and
	// their MTA-STS mode (one "domain<TAB>mode" per line). Sibling of
	// the postfix domains file under mailDataDir.
	mtaSTSManifestFile = "mta-sts"

	// mtaSTSPolicyDir holds the served policy files, one per domain at
	// <dir>/<domain>/.well-known/mta-sts.txt.
	mtaSTSPolicyDir = "/var/lib/phpanel/mta-sts"

	mtaSTSModeNone    = "none"
	mtaSTSModeTesting = "testing"
	mtaSTSModeEnforce = "enforce"
	mtaSTSHostPrefix  = "mta-sts."
)

// mtaStsEntry is one enabled mail domain and its policy mode.
type mtaStsEntry struct {
	Domain string
	Mode   string
}

// normalizeMTASTSMode mirrors the panel's models.NormalizeMTASTSMode:
// trims/lower-cases and maps anything but testing/enforce to none.
func normalizeMTASTSMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case mtaSTSModeTesting:
		return mtaSTSModeTesting
	case mtaSTSModeEnforce:
		return mtaSTSModeEnforce
	default:
		return mtaSTSModeNone
	}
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

// renderMTASTSPolicy returns the RFC 8461 §3.2 policy body for a domain
// in the given mode, or "" when MTA-STS is disabled (mode none/unknown)
// — in which case no file should be written. Lines are CRLF-separated
// as the spec requires. The single mx is mail.<domain>, matching the
// panel-published MX target.
func renderMTASTSPolicy(domain, mode string) string {
	mode = normalizeMTASTSMode(mode)
	if mode == mtaSTSModeNone {
		return ""
	}
	var ok bool
	domain, ok = normalizeMTASTSDomain(domain)
	if !ok {
		return ""
	}
	lines := []string{
		"version: STSv1",
		"mode: " + mode,
		"mx: mail." + domain,
		fmt.Sprintf("max_age: %d", mtaSTSMaxAge),
	}
	return strings.Join(lines, "\r\n") + "\r\n"
}

// readMTASTSManifest parses the agent-written manifest into enabled
// entries. Blank lines, comments, disabled (none) and malformed
// entries are skipped. A missing file is not an error — it means no
// domain has MTA-STS enabled on this node.
func readMTASTSManifest(path string) ([]mtaStsEntry, error) {
	body, err := os.ReadFile(path) // #nosec G304 -- agent-managed file path, not operator input
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read mta-sts manifest %s: %w", path, err)
	}
	var out []mtaStsEntry
	seen := map[string]struct{}{}
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		domain, ok := normalizeMTASTSDomain(fields[0])
		if !ok {
			continue
		}
		mode := normalizeMTASTSMode(fields[1])
		if mode == mtaSTSModeNone {
			continue
		}
		if _, dup := seen[domain]; dup {
			continue
		}
		seen[domain] = struct{}{}
		out = append(out, mtaStsEntry{Domain: domain, Mode: mode})
	}
	return out, nil
}

// mtaStsCertSANs returns the policy-host SAN for each enabled entry, in
// manifest order, for inclusion in the host certificate.
func mtaStsCertSANs(entries []mtaStsEntry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		domain, ok := normalizeMTASTSDomain(e.Domain)
		if !ok {
			continue
		}
		out = append(out, mtaSTSHostPrefix+domain)
	}
	return out
}
