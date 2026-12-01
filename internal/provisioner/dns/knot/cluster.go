package knot

import (
	"context"
	"fmt"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
)

// PrimaryZoneConfig defines notify/ACL settings for a primary zone.
type PrimaryZoneConfig struct {
	NotifyRemotes []string // remote IDs to NOTIFY
	ACL           string   // ACL ID for transfer access
}

// ZoneRoles is the DNS cluster's view of zone ownership;
// *dnscluster.Applier implements it. Both calls run while the Knot
// configuration lock or a zone transaction slot is held, so a cluster apply
// cannot change the answer before the write; they must not call the
// provisioner. A read error refuses the write.
type ZoneRoles interface {
	// IsManaged reports a tenant primary the cluster publishes.
	IsManaged(zone string) (bool, error)
	// IsSecondary reports a secondary copy the cluster created here.
	IsSecondary(zone string) (bool, error)
}

// WithZoneRoles sets the ownership view that guards zone writes. Without
// one the provisioner keeps its standalone behaviour. Call it before first
// use.
func (p *Provisioner) WithZoneRoles(r ZoneRoles) *Provisioner {
	p.roles = r
	return p
}

// PromoteZone converts a secondary zone to primary by removing the master
// directive and configuring NOTIFY targets and a transfer ACL.
func (p *Provisioner) PromoteZone(ctx context.Context, zone string, cfg PrimaryZoneConfig) error {
	if err := validateZone(zone); err != nil {
		return err
	}
	if err := validatePrimaryZoneConfig(cfg); err != nil {
		return err
	}
	// Remove master directive (converts slave to master), then add NOTIFY
	// and ACL for the new primary.
	cmds := [][]string{
		{"conf-unset", fmt.Sprintf("zone[%s].master", zone)},
	}
	for _, remote := range cfg.NotifyRemotes {
		cmds = append(cmds, []string{"conf-set", fmt.Sprintf("zone[%s].notify", zone), remote})
	}
	cmds = append(cmds, []string{"conf-set", fmt.Sprintf("zone[%s].acl", zone), cfg.ACL})

	return p.withConfLock(ctx, func() error {
		// A cluster copy is promoted only by moving the account.
		owned, err := p.ownedSecondary(zone)
		if err != nil {
			return err
		}
		if owned {
			return managedErr(zone)
		}
		if err := p.refuseManaged(ctx, zone); err != nil {
			return err
		}
		secondary, err := p.isZoneSecondary(ctx, zone)
		if err != nil {
			return err
		}
		if !secondary {
			return fmt.Errorf("zone %s is not secondary", zone)
		}
		_, err = p.confTxnLocked(ctx, func() error {
			for _, args := range cmds {
				if err := p.runKnotcInTxn(ctx, args...); err != nil {
					return err
				}
			}
			return nil
		})
		return err
	})
}

func managedErr(zone string) error {
	return fmt.Errorf("zone %s: %w", zone, dnscluster.ErrManagedZone)
}

// ownedSecondary reports whether zone is a secondary copy the DNS cluster
// created here. The caller holds the configuration lock or the zone's
// transaction slot, which a cluster apply also needs.
func (p *Provisioner) ownedSecondary(zone string) (bool, error) {
	if p.roles == nil {
		return false, nil
	}
	owned, err := p.roles.IsSecondary(strings.ToLower(strings.TrimSuffix(zone, ".")))
	if err != nil {
		return false, fmt.Errorf("read dns cluster role of %s: %w", zone, err)
	}
	return owned, nil
}

// refuseSecondary fails a write to a cluster secondary copy; its data comes
// only from its primary. Same locking as ownedSecondary.
func (p *Provisioner) refuseSecondary(zone string) error {
	owned, err := p.ownedSecondary(zone)
	if err != nil {
		return err
	}
	if owned {
		return fmt.Errorf("zone %s: %w", zone, dnscluster.ErrSecondaryZone)
	}
	return nil
}

// refuseManaged fails a manual promotion or deletion of a tenant primary the
// cluster publishes. A zone ensureZone bound to phc-primary counts at once,
// before the next cluster apply records it. The caller holds the
// configuration lock.
func (p *Provisioner) refuseManaged(ctx context.Context, zone string) error {
	if p.roles == nil {
		return nil
	}
	managed, err := p.roles.IsManaged(strings.ToLower(strings.TrimSuffix(zone, ".")))
	if err != nil {
		return fmt.Errorf("read dns cluster role of %s: %w", zone, err)
	}
	if !managed {
		tmpl, err := p.confItem(ctx, "zone["+zone+"].template")
		if err != nil {
			return err
		}
		managed = normalizeID(tmpl) == primaryTemplate
	}
	if managed {
		return managedErr(zone)
	}
	return nil
}
