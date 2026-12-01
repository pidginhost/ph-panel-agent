package dns

import (
	"context"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
)

// DNSProvisioner extends Provisioner with zone and record management.
type DNSProvisioner interface {
	provisioner.Provisioner
	CreateZone(ctx context.Context, zone string) (bool, error)
	DeleteZone(ctx context.Context, zone string) error
	// SyncRecords reads the current records in zone, diffs against desired,
	// and applies the delta in a single zone transaction. An empty desired
	// slice removes all user-managed records. Protected records (SOA, apex
	// NS, _acme-challenge TXT) are never touched.
	SyncRecords(ctx context.Context, zone string, desired []provisioner.DNSRecord) error
	// ZoneExists checks whether a zone is configured.
	ZoneExists(ctx context.Context, zone string) (bool, error)
	// ListZones returns status info for all zones.
	ListZones(ctx context.Context) ([]knot.ZoneStatusInfo, error)
}
