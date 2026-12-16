package main

import (
	"log/slog"

	"github.com/pidginhost/ph-panel-agent/internal/config"
	phpruntime "github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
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
