package main

import (
	"fmt"
	"log/slog"

	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	phpruntime "github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// applyStaticProfile turns off every service a static node does not run, so
// the code after it can keep deciding from the provisioner settings alone.
// The loader defaults DNS and mail to on, so an agent.yaml that does not
// mention them still has them set here. A setting the operator wrote is
// ignored with a warning; a default is dropped without one. CSM stays, with
// the Redis it needs, which apps.redis does not control.
func applyStaticProfile(cfg *config.Config) {
	if !cfg.IsStatic() {
		return
	}
	cfg.Profile = config.ProfileStatic
	// Load accepts only nginx here. Some checks compare the exact value.
	cfg.Provisioners.Web = "nginx"

	turnOff(cfg, "provisioners.dns", &cfg.Provisioners.DNS)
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
