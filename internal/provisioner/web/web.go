package web

import (
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// WebProvisioner extends Provisioner with web-server-specific capabilities.
type WebProvisioner interface {
	provisioner.Provisioner
	// ManagesOwnTLS returns true if the web server handles TLS certificates
	// internally (e.g., Caddy). When true, the SSL provisioner and ACME
	// renewer skip all certificate management.
	ManagesOwnTLS() bool
}
