package main

import (
	"context"
	"log/slog"

	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/files"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/quota"
	"github.com/pidginhost/ph-panel-agent/internal/sites"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// startStaticSites builds SiteService on the web provisioner and starts its
// background work. Call it before the first provisioning pass: from then on
// passes read live versions through the service.
func startStaticSites(workers *agentWorkers, cfg *config.Config, store *state.Store, web *nginx.Provisioner, worker sites.Worker, queue *provisioner.IssueQueue, limits quota.HostBackend) *sites.Service {
	svc := sites.NewService(sites.Deps{
		Store:       store,
		DiskLimitMB: limits.DiskLimitMB,
		QuotaFree:   quotaFree(limits),
		Tenants:     files.NewTenantResolver(store, cfg.Tenants.HomeBase),
		Worker:      worker,
		Web:         web,
		StagingRoot: cfg.Tenants.StaticStagingRoot,
		ReleaseRoot: cfg.Tenants.StaticReleaseRoot,
		// The reconciler drains this queue and re-applies the account.
		Reapply: queue.Add,
		Logger:  slog.Default(),
	})
	web.WithStaticReleases(svc.Releases())
	workers.Go(svc.Run)
	return svc
}

// quotaFree returns how the node tells what an account may still write, nil
// when its quota backend cannot.
func quotaFree(limits quota.HostBackend) func(context.Context, string) (uint64, bool, error) {
	if b, ok := limits.(interface {
		SpareBytes(ctx context.Context, username string) (spare uint64, limited bool, err error)
	}); ok {
		return b.SpareBytes
	}
	return nil
}
