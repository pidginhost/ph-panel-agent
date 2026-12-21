package main

import (
	"context"
	"log/slog"

	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/files"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/sites"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// startStaticSites builds SiteService on the web provisioner and starts its
// background work. Call it before the first provisioning pass: from then on
// passes read live versions through the service.
func startStaticSites(workers *agentWorkers, cfg *config.Config, store *state.Store, web *nginx.Provisioner, worker sites.Worker, queue *provisioner.IssueQueue, diskLimitMB func(context.Context, string) (uint64, error)) *sites.Service {
	svc := sites.NewService(sites.Deps{
		Store:       store,
		DiskLimitMB: diskLimitMB,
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
