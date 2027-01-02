package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/config"
)

func writeProfileConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	return path
}

// validProfileConfig is a config Validate accepts as it is.
func validProfileConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.Load(writeProfileConfig(t, "bootstrap:\n  token: \"t\"\n  core_ca_fingerprint: \"sha256:aa\"\n"))
	require.NoError(t, err)
	require.NoError(t, cfg.Validate())
	return cfg
}

// A profile the agent does not know must stop every command that reads the
// file. Some of them never call Validate, so Load refuses it as well.
func TestProfileValidation(t *testing.T) {
	for _, tc := range []struct {
		name       string
		yaml       string
		edit       func(*config.Config)
		wantStatic bool
		wantErr    []string
	}{
		{name: "absent", yaml: "{}", edit: func(*config.Config) {}},
		{name: "empty", yaml: "profile: \"\"\n", edit: func(c *config.Config) { c.Profile = "" }},
		{name: "blank", yaml: "profile: \"  \"\n", edit: func(c *config.Config) { c.Profile = "  " }},
		{name: "static", yaml: "profile: static\n", edit: func(c *config.Config) { c.Profile = "static" }, wantStatic: true},
		{name: "static with a capital and a space", yaml: "profile: \"Static \"\n", edit: func(c *config.Config) { c.Profile = "Static " }, wantStatic: true},
		{name: "static in capitals", yaml: "profile: \" STATIC\"\n", edit: func(c *config.Config) { c.Profile = " STATIC" }, wantStatic: true},
		{
			name: "static with the settings it allows",
			yaml: "profile: static\nprovisioners:\n  system: \" Linux \"\n  web: \" Nginx \"\ndb_cluster:\n  role: standalone\n",
			edit: func(c *config.Config) {
				c.Profile, c.Provisioners.System, c.Provisioners.Web, c.DBCluster.Role = "static", " Linux ", " Nginx ", "standalone"
			},
			wantStatic: true,
		},
		{name: "hosting", yaml: "profile: hosting\n", edit: func(c *config.Config) { c.Profile = "hosting" }, wantErr: []string{"profile", `"hosting"`, `"static"`}},
		{name: "misspelt", yaml: "profile: statc\n", edit: func(c *config.Config) { c.Profile = "statc" }, wantErr: []string{"profile", `"statc"`, `"static"`}},
		{
			name:    "static without system users",
			yaml:    "profile: static\nprovisioners:\n  system: \" None \"\n",
			edit:    func(c *config.Config) { c.Profile, c.Provisioners.System = "static", " None " },
			wantErr: []string{`profile "static"`, "provisioners.system"},
		},
		{
			name:    "static with another web server",
			yaml:    "profile: static\nprovisioners:\n  web: apache\n",
			edit:    func(c *config.Config) { c.Profile, c.Provisioners.Web = "static", "apache" },
			wantErr: []string{`profile "static"`, "provisioners.web", "nginx"},
		},
		{
			name:    "static with the web server turned off",
			yaml:    "profile: static\nprovisioners:\n  web: \"\"\n",
			edit:    func(c *config.Config) { c.Profile, c.Provisioners.Web = "static", "" },
			wantErr: []string{`profile "static"`, "provisioners.web", "nginx"},
		},
		{
			// A section without keys blanks every default in it.
			name:    "static with an empty provisioners section",
			yaml:    "profile: static\nprovisioners:\n",
			edit:    func(c *config.Config) { c.Profile, c.Provisioners = "static", config.ProvisionersConfig{} },
			wantErr: []string{`profile "static"`, "provisioners.web is empty", "remove an empty provisioners section"},
		},
		{
			name: "static on a database cluster member",
			yaml: "profile: static\nprovisioners:\n  db: [\"postgresql\"]\ndb_cluster:\n  role: \" Member \"\n",
			edit: func(c *config.Config) {
				c.Profile, c.Provisioners.DB, c.DBCluster.Role = "static", []string{"postgresql"}, " Member "
			},
			wantErr: []string{`profile "static"`, "db_cluster.role"},
		},
	} {
		check := func(t *testing.T, err error) {
			t.Helper()
			if tc.wantErr == nil {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			for _, want := range tc.wantErr {
				assert.Contains(t, err.Error(), want)
			}
		}
		t.Run("load "+tc.name, func(t *testing.T) {
			cfg, err := config.Load(writeProfileConfig(t, tc.yaml))
			check(t, err)
			if tc.wantErr != nil {
				assert.Nil(t, cfg)
				return
			}
			assert.Equal(t, tc.wantStatic, cfg.IsStatic())
			assert.False(t, cfg.IsDNSOnly())
		})
		t.Run("validate "+tc.name, func(t *testing.T) {
			cfg := validProfileConfig(t)
			tc.edit(cfg)
			check(t, cfg.Validate())
		})
	}
}

// Values of another type and keys in other letters take the same path as a
// misspelt name: either the static profile or an error.
func TestProfileFromUnusualYAML(t *testing.T) {
	for _, body := range []string{"profile: true\n", "profile: 1\n", "profile: [static]\n", "profile: {static: true}\n", "PROFILE: statc\n"} {
		_, err := config.Load(writeProfileConfig(t, body))
		assert.Error(t, err, body)
	}
	cfg, err := config.Load(writeProfileConfig(t, "Profile: static\n"))
	require.NoError(t, err)
	assert.True(t, cfg.IsStatic())
}

func TestProfileFromEnvironment(t *testing.T) {
	for _, tc := range []struct {
		name, yaml, env string
		wantStatic      bool
		wantErr         string
	}{
		{name: "set only there", yaml: "{}", env: "static", wantStatic: true},
		{name: "misspelt there", yaml: "profile: static\n", env: "statc", wantErr: `"statc"`},
		// An empty variable must not turn a static node into a hosting one.
		{name: "empty keeps the file's", yaml: "profile: static\n", env: "", wantStatic: true},
		{name: "blank keeps the file's", yaml: "profile: static\n", env: " ", wantStatic: true},
		{name: "empty does not hide a misspelt one", yaml: "profile: statc\n", env: "", wantErr: `"statc"`},
		{name: "empty alone", yaml: "{}", env: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PHPANEL_PROFILE", tc.env)
			cfg, err := config.Load(writeProfileConfig(t, tc.yaml))
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantStatic, cfg.IsStatic())
		})
	}
}

// A static node runs DNS only when its file or environment names it, and Knot
// is the only server it can name.
func TestStaticProfileDNSValues(t *testing.T) {
	for _, tc := range []struct {
		name, dns, env string
		ok             bool
	}{
		{name: "knot", dns: `"knot"`, ok: true},
		{name: "knot with a capital and spaces", dns: `" Knot "`, ok: true},
		{name: "empty", dns: `""`, ok: true},
		{name: "empty in the environment", env: " ", ok: true},
		{name: "bind", dns: `"bind"`},
		{name: "none", dns: `"none"`},
		{name: "bind in the environment", env: "bind"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := "profile: static\n"
			if tc.dns != "" {
				body += "provisioners:\n  dns: " + tc.dns + "\n"
			}
			if tc.env != "" {
				t.Setenv("PHPANEL_PROVISIONERS__DNS", tc.env)
			}
			cfg, err := config.Load(writeProfileConfig(t, body))
			if !tc.ok {
				require.ErrorContains(t, err, `provisioners.dns must be "knot" or left out`)
				assert.Nil(t, cfg)
				return
			}
			require.NoError(t, err)
		})
	}
}

// A key in other letters does not replace the loader's default "knot", yet it
// counts as named. On a static node that would run Knot against what the
// operator wrote.
func TestStaticProfileRefusesMiscasedDNSKey(t *testing.T) {
	for _, tc := range []struct{ name, yaml, written string }{
		{"bind", "provisioners:\n  DNS: bind\n", "provisioners.DNS"},
		{"empty", "provisioners:\n  DNS: \"\"\n", "provisioners.DNS"},
		{"knot", "provisioners:\n  DNS: knot\n", "provisioners.DNS"},
		{"section", "Provisioners: {dns: \"\"}\n", "Provisioners.dns"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.Load(writeProfileConfig(t, "profile: static\n"+tc.yaml))
			require.ErrorContains(t, err, `"`+tc.written+`"`)
			assert.ErrorContains(t, err, "in lower case")
			assert.Nil(t, cfg)
		})
	}

	t.Run("hosting node", func(t *testing.T) {
		cfg, err := config.Load(writeProfileConfig(t, "provisioners:\n  DNS: \"\"\n"))
		require.NoError(t, err)
		assert.Equal(t, "knot", cfg.Provisioners.DNS)
		assert.True(t, cfg.Named("provisioners.dns"))
	})
}

// Named tells a setting the operator wrote from a default of the loader.
func TestConfigNamed(t *testing.T) {
	t.Setenv("PHPANEL_APPS__REDIS__ENABLED", "true")
	cfg, err := config.Load(writeProfileConfig(t, "provisioners:\n  dns: knot\n  DB: [mariadb]\n  mail:\n    smtp: \"\"\n"))
	require.NoError(t, err)
	for _, key := range []string{"provisioners.dns", "provisioners.db", "provisioners.mail.smtp", "apps.redis.enabled"} {
		assert.True(t, cfg.Named(key), key)
	}
	for _, key := range []string{"provisioners.web", "provisioners.mail.imap", "dav.enabled", "provisioners"} {
		assert.False(t, cfg.Named(key), key)
	}
	assert.False(t, (&config.Config{}).Named("provisioners.dns"))
}

// The DNS-only profile is derived from the provisioners. A config that names
// the static profile never counts as one, whatever else it says.
func TestStaticProfileIsNotDNSOnly(t *testing.T) {
	cfg := &config.Config{Provisioners: config.ProvisionersConfig{System: "none", DNS: "knot"}}
	require.True(t, cfg.IsDNSOnly())
	cfg.Profile = "static"
	assert.False(t, cfg.IsDNSOnly())
}

// A static node ignores these settings, so a leftover in them must not stop
// it. The other checks stay, and so do all of them on other nodes.
func TestStaticProfileIgnoresOtherServices(t *testing.T) {
	for name, edit := range map[string]func(*config.Config){
		"dns":         func(c *config.Config) { c.Provisioners.DNS = "bind" },
		"db":          func(c *config.Config) { c.Provisioners.DB = []string{"oracle"} },
		"smtp":        func(c *config.Config) { c.Provisioners.Mail.SMTP = "exim" },
		"imap":        func(c *config.Config) { c.Provisioners.Mail.IMAP = "courier" },
		"spam":        func(c *config.Config) { c.Provisioners.Mail.Spam = "spamassassin" },
		"half a mail": func(c *config.Config) { c.Provisioners.Mail.SMTP = "" },
		"dav":         func(c *config.Config) { c.DAV.Enabled, c.DAV.Listen = true, "" },
		"dav drafts":  func(c *config.Config) { c.DAV.Draft.Enabled = true },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := validProfileConfig(t)
			edit(cfg)
			require.Error(t, cfg.Validate(), "hosting")
			cfg.Profile = "static"
			assert.NoError(t, cfg.Validate())
		})
	}
	for name, edit := range map[string]func(*config.Config){
		// Not ignored: it may be a misspelt member, which a static node cannot be.
		"db cluster": func(c *config.Config) { c.DBCluster.Role = "membr" },

		"waf":     func(c *config.Config) { c.Provisioners.Security.WAF = "naxsi" },
		"csm":     func(c *config.Config) { c.Provisioners.Security.CSM = "other" },
		"metrics": func(c *config.Config) { c.Metrics.Listen = "" },
		"acme":    func(c *config.Config) { c.SSL.ACME.Challenge = "tls-alpn-01" },
	} {
		cfg := validProfileConfig(t)
		cfg.Profile = "static"
		edit(cfg)
		assert.Error(t, cfg.Validate(), name)
	}
}

func TestStaticManagedRoot(t *testing.T) {
	for _, tc := range []struct {
		profile, root string
		ok            bool
	}{
		{"", "/srv/releases", false}, {"static", "relative", false}, {"static", "/home/sites", false}, {"static", "/srv/uploads/other", false}, {"static", "/srv/releases", true},
	} {
		c := validProfileConfig(t)
		c.Profile = tc.profile
		c.Tenants.HomeBase = "/home"
		c.Tenants.StaticStagingRoot = "/srv/uploads"
		c.Tenants.StaticReleaseRoot = tc.root
		if got := c.Validate(); (got == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, got)
		}
	}
}

func TestStaticAutoReleaseQuotasRequireRoot(t *testing.T) {
	c := validProfileConfig(t)
	c.Profile = "static"
	c.Tenants.StaticReleaseQuotas = true
	require.ErrorContains(t, c.Validate(), "static_release_root")
	c.Tenants.StaticReleaseRoot = "/srv/releases"
	require.NoError(t, c.Validate())
}
