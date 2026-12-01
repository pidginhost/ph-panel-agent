package main

import (
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// acmeDomainClassifier picks each tenant domain's ACME challenge. http-01
// serves every domain that resolves to this node. A zone in the local Knot
// does not prove that public DNS is delegated here: customers often keep
// external DNS and point an A record at the node, and dns-01 then never
// validates while each attempt costs a CA failed authorization. Knot dns-01
// is therefore used only when ssl.acme.challenge is dns-01; a configured
// Cloudflare token is its own explicit opt-in.
func acmeDomainClassifier(challenge string, knot, cloudflare bool, zoneExists func(string) bool) func(provisioner.DomainInfo) (string, string) {
	knotDNS01 := knot && strings.EqualFold(strings.TrimSpace(challenge), "dns-01")
	return func(d provisioner.DomainInfo) (string, string) {
		if knotDNS01 && zoneExists(d.Name) {
			return "dns-01", "knot"
		}
		if cloudflare {
			return "dns-01", "cloudflare"
		}
		return "http-01", ""
	}
}
