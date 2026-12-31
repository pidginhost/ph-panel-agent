package main

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/host"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	phpruntime "github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// applyStaticProfile turns off every service a static node does not run, so
// the code after it can keep deciding from the provisioner settings alone.
// The loader defaults DNS and mail to on, so an agent.yaml that does not
// mention them still has them set here. A setting the operator wrote is
// ignored with a warning; a default is dropped without one. DNS is the
// exception: a static node runs Knot when the operator names it, and Load
// refuses any other named server. CSM stays, with the Redis it needs, which
// apps.redis does not control.
func applyStaticProfile(cfg *config.Config) {
	if !cfg.IsStatic() {
		return
	}
	cfg.Profile = config.ProfileStatic
	// Load accepts only nginx here. Some checks compare the exact value.
	cfg.Provisioners.Web = "nginx"

	if cfg.Named("provisioners.dns") && strings.EqualFold(strings.TrimSpace(cfg.Provisioners.DNS), "knot") {
		cfg.Provisioners.DNS = "knot" // host bootstrap compares the exact value
	} else {
		cfg.Provisioners.DNS = ""
	}
	if len(cfg.Provisioners.DB) > 0 {
		warnIgnoredOnStatic(cfg, "provisioners.db")
	}
	cfg.Provisioners.DB = nil
	turnOff(cfg, "provisioners.mail.smtp", &cfg.Provisioners.Mail.SMTP)
	turnOff(cfg, "provisioners.mail.imap", &cfg.Provisioners.Mail.IMAP)
	turnOff(cfg, "provisioners.mail.spam", &cfg.Provisioners.Mail.Spam)
	turnOff(cfg, "dav.enabled", &cfg.DAV.Enabled)
	turnOff(cfg, "dav.draft.enabled", &cfg.DAV.Draft.Enabled)
	turnOff(cfg, "apps.redis.enabled", &cfg.Apps.Redis.Enabled)
	turnOff(cfg, "runtimes.require_nsjail", &cfg.Runtimes.RequireNsjail)
	turnOff(cfg, "runtimes.use_core_scheduling", &cfg.Runtimes.UseCoreScheduling)
}

// turnOff clears setting, the value of key.
func turnOff[T comparable](cfg *config.Config, key string, setting *T) {
	var off T
	if *setting != off {
		warnIgnoredOnStatic(cfg, key)
	}
	*setting = off
}

func warnIgnoredOnStatic(cfg *config.Config, key string) {
	if cfg.Named(key) {
		slog.Warn("static node: ignoring " + key)
	}
}

// servesRuntimes reports whether the agent builds a runtime launcher and the
// runtime provisioner. A static node needs neither: the static runtime has
// no process, and without the provisioner SetRuntimes cannot add another.
func servesRuntimes(cfg *config.Config, defs map[string]*phpruntime.Definition) bool {
	return defs != nil && !cfg.IsStatic()
}

// checkStaticHost refuses to start a static node on a distribution that cannot
// serve its sites. Without this it would register, install nginx and then
// serve nothing. A start without a platform is allowed off Linux, for
// development.
func checkStaticHost(cfg *config.Config, plat platform.Platform, goos string) error {
	if !cfg.IsStatic() || (plat == nil && goos != "linux") {
		return nil
	}
	return host.CheckStaticPlatform(plat)
}

// warnStaticSitesUnavailable says why the node does not offer static sites to
// the panel when its nginx is the reason. The node still starts: an upgrade
// of nginx and a restart of the agent are enough to repair it.
func warnStaticSitesUnavailable(ctx context.Context, cfg *config.Config, exec platform.Executor) {
	if !cfg.IsStatic() {
		return
	}
	if err := nginx.CheckStaticSites(ctx, exec); err != nil {
		slog.Error("this static node cannot serve static sites", "error", err)
	}
}

// adoptNodeProfile records the profile this start runs with. It refuses a
// change between static and any other kind of node while accounts are stored:
// the new profile would install or leave out services under accounts built
// for the old one. Call it before anything else writes to the store or the
// host. Recording it before host bootstrap is safe: accounts arrive only
// after that, and without any the next start may choose again.
func adoptNodeProfile(store *state.Store, cfg *config.Config) error {
	profile := ""
	if cfg.IsStatic() {
		profile = config.ProfileStatic
	}
	last, err := store.NodeProfile()
	if err != nil {
		return fmt.Errorf("read the profile of the last start: %w", err)
	}
	if last == profile {
		return nil
	}
	from, to := last, profile
	if from == "" {
		from = "hosting" // a DNS-only node has no accounts to refuse for
	}
	if to == "" {
		to = "hosting"
		if cfg.IsDNSOnly() {
			to = "DNS-only"
		}
	}
	desired, err := orchestrator.LoadDesiredState(store)
	if err != nil {
		return fmt.Errorf("cannot change the node profile from %q to %q: %w", from, to, err)
	}
	if n := len(desired.GetTenants()); n > 0 {
		return fmt.Errorf("cannot change the node profile from %q to %q while accounts are stored (%d); "+
			"restore the old profile in agent.yaml, or remove the accounts first", from, to, n)
	}
	if err := store.SetNodeProfile(profile); err != nil {
		return fmt.Errorf("save the node profile: %w", err)
	}
	return nil
}

// Re-read the file on every attempt. It may have changed since startup,
// and a missing profile in the file must not erase the stored one.
func nodeProfileReader(path string, store *state.Store) func() (bool, error) {
	return func() (bool, error) {
		if requested, err := config.ProfileRequested(path); requested || err != nil {
			return requested, err
		}
		profile, err := store.NodeProfile()
		return profile != "", err
	}
}
