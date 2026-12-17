package host

import (
	"context"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
)

// reloadNginx reloads nginx for the host's own server blocks the way every
// writer of nginx config does: under the config lock, after nginx -t, with
// every static site's rules file in place.
func reloadNginx(ctx context.Context, plat platform.Platform) error {
	unlock := nginx.LockConfigMutation()
	defer unlock()
	return reloadNginxLocked(ctx, plat)
}

func reloadNginxLocked(ctx context.Context, plat platform.Platform) error {
	if err := nginx.ValidateNode(ctx, plat); err != nil {
		return err
	}
	return nginx.ReloadNode(ctx, plat)
}
