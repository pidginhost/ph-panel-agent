package provisioner

import "context"

// KeptSites contains the names that stay in use through a provisioning pass.
// DNS zones are case insensitive. Certificate directories use the spelling
// of the vhost, so a zone can correspond to several directories.
type KeptSites struct {
	Zones  map[string]bool
	VHosts map[string]string // sole holder, or empty for a shared name
}

func (s KeptSites) HeldByOther(id, name string) bool {
	owner, held := s.VHosts[name]
	return held && owner != id
}

type keptSitesKey struct{}

func WithKeptSites(ctx context.Context, sites KeptSites) context.Context {
	return context.WithValue(ctx, keptSitesKey{}, sites)
}

func KeptSitesFrom(ctx context.Context) KeptSites {
	sites, _ := ctx.Value(keptSitesKey{}).(KeptSites)
	return sites
}
