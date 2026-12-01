package solver

import "context"

// DNSProvider manages TXT records for ACME DNS-01 challenges.
// Implementations exist for Knot DNS (knotc), Cloudflare API, etc.
type DNSProvider interface {
	AddTXTRecord(ctx context.Context, fqdn, value string) error
	RemoveTXTRecord(ctx context.Context, fqdn, value string) error
	Name() string
}
