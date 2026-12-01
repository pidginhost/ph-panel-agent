package nginx

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func wafWebTenant() *provisioner.TenantInfo {
	return &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		HomeDir:  "/home/alice",
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
		Domains: []provisioner.DomainInfo{
			{Name: "guarded.example", DocumentRoot: "public_html", WAFMode: "on"},
			{Name: "watched.example", WAFMode: "detect"},
			{Name: "open.example"},
		},
	}
}

func writeWAFBaseFixture(t *testing.T, modsecDir string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(modsecDir, wafReadyMarker), []byte(wafReadyMarkerContent), 0644))
	for _, name := range wafManagedBaseFiles {
		require.NoError(t, os.WriteFile(filepath.Join(modsecDir, name), []byte("present\n"), 0644))
	}
}

func TestRenderVHostEmitsWAFDirectives(t *testing.T) {
	tenant := wafWebTenant()

	on, err := RenderVHost(tenant, tenant.Domains[0], "/run/phpanel", t.TempDir())
	require.NoError(t, err)
	assert.Contains(t, on, "modsecurity on;")
	assert.Contains(t, on, "modsecurity_rules_file "+filepath.Join(DefaultModsecDir, "domains", "guarded.example.conf")+";")

	detect, err := RenderVHost(tenant, tenant.Domains[1], "/run/phpanel", t.TempDir())
	require.NoError(t, err)
	assert.Contains(t, detect, "modsecurity on;",
		"detect mode still loads the engine; DetectionOnly lives in the rules file")

	off, err := RenderVHost(tenant, tenant.Domains[2], "/run/phpanel", t.TempDir())
	require.NoError(t, err)
	assert.NotContains(t, off, "modsecurity")
}

func TestRenderVHostBypassesWAFForACMEChallenges(t *testing.T) {
	tests := []struct {
		name       string
		domain     provisioner.DomainInfo
		wantBypass bool
	}{
		{
			name:       "blocking WAF",
			domain:     provisioner.DomainInfo{Name: "guarded.example", WAFMode: provisioner.WAFModeOn},
			wantBypass: true,
		},
		{
			name:       "detection WAF",
			domain:     provisioner.DomainInfo{Name: "watched.example", WAFMode: provisioner.WAFModeDetect},
			wantBypass: true,
		},
		{
			name:   "WAF disabled",
			domain: provisioner.DomainInfo{Name: "open.example"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tenant := &provisioner.TenantInfo{
				Username: "alice",
				HomeDir:  "/home/alice",
				Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
				Domains:  []provisioner.DomainInfo{tt.domain},
			}

			rendered, err := RenderVHost(tenant, tt.domain, "/run/phpanel", t.TempDir())
			require.NoError(t, err)
			const challengeLocation = "location ^~ /.well-known/acme-challenge/ {"
			challengeStart := strings.Index(rendered, challengeLocation)
			require.NotEqual(t, -1, challengeStart)
			challengeEnd := strings.Index(rendered[challengeStart:], "\n    }")
			require.NotEqual(t, -1, challengeEnd)
			challenge := rendered[challengeStart : challengeStart+challengeEnd]
			if tt.wantBypass {
				assert.Contains(t, challenge, "modsecurity off;",
					"agent-controlled ACME tokens must not be rejected by tenant WAF rules")
				return
			}
			assert.NotContains(t, rendered, "modsecurity off;",
				"hosts without the ModSecurity module must not render its directives")
		})
	}
}

func TestRenderVHostRejectsInvalidWAFMode(t *testing.T) {
	tenant := wafWebTenant()
	bad := provisioner.DomainInfo{Name: "evil.example", WAFMode: "bogus"}

	_, err := RenderVHost(tenant, bad, "/run/phpanel", t.TempDir())
	require.ErrorContains(t, err, "evil.example")
}

func TestRenderWAFRulesFileContent(t *testing.T) {
	on, err := renderWAFRulesFile("on", DefaultModsecDir, "on.example")
	require.NoError(t, err)
	assert.Contains(t, on, "SecRuleEngine On\n")
	assert.Contains(t, on, "Include "+filepath.Join(DefaultModsecDir, "modsecurity.conf"))
	assert.Contains(t, on, "Include "+filepath.Join(DefaultModsecDir, "crs.conf"))
	assert.Contains(t, on, "Include "+filepath.Join(DefaultModsecDir, "csm-pack.conf"))

	detect, err := renderWAFRulesFile("detect", DefaultModsecDir, "detect.example")
	require.NoError(t, err)
	assert.Contains(t, detect, "SecRuleEngine DetectionOnly\n")

	_, err = renderWAFRulesFile("off", DefaultModsecDir, "off.example")
	require.Error(t, err, "off must never produce a rules file")
}

func TestRenderWAFRulesFileAppliesPerDomainModeAfterBase(t *testing.T) {
	tests := []struct {
		name string
		mode string
	}{
		{name: "blocking", mode: provisioner.WAFModeOn},
		{name: "detection", mode: provisioner.WAFModeDetect},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			content, err := renderWAFRulesFile(tt.mode, DefaultModsecDir, tt.name+".example")
			require.NoError(t, err)

			baseAt := strings.Index(content, "Include "+filepath.Join(DefaultModsecDir, "modsecurity.conf"))
			engineAt := strings.Index(content, "SecRuleEngine ")
			require.NotEqual(t, -1, baseAt)
			require.NotEqual(t, -1, engineAt)
			assert.Less(t, baseAt, engineAt,
				"the domain mode must override the distro base config's DetectionOnly default")
		})
	}
}

func TestWriteWAFRulesFileNamespacesPersistentCollectionsPerDomain(t *testing.T) {
	modsecDir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(modsecDir, "domains"), 0755))
	p := NewProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), nil).
		WithModsecDir(modsecDir)

	for _, fqdn := range []string{"one.example", "two.example"} {
		changed, err := p.writeWAFRulesFile(nil, fqdn, provisioner.WAFModeOn)
		require.NoError(t, err)
		assert.True(t, changed)
		changed, err = p.writeWAFRulesFile(nil, fqdn, provisioner.WAFModeOn)
		require.NoError(t, err)
		assert.False(t, changed, "identical rules must be a no-op")
		content, err := os.ReadFile(wafRulesFilePath(modsecDir, fqdn))
		require.NoError(t, err)
		assert.Contains(t, string(content), `SecWebAppId "`+fqdn+`"`,
			"persistent rate-limit collections must not collide across tenant vhosts")
	}
}

func TestWriteWAFRulesFileRejectsUnsafeDomainNames(t *testing.T) {
	tests := []struct {
		name   string
		domain string
	}{
		{name: "empty", domain: ""},
		{name: "path traversal", domain: "../escape"},
		{name: "absolute path", domain: "/tmp/escape"},
		{name: "nginx injection", domain: "safe.example; include /etc/passwd"},
		{name: "empty label", domain: "bad..example"},
		{name: "leading hyphen", domain: "-bad.example"},
		{name: "trailing hyphen", domain: "bad-.example"},
		{name: "surrounding whitespace", domain: " safe.example"},
		{name: "non ASCII", domain: "saf\u00e9.example"},
		{name: "oversized label", domain: strings.Repeat("a", 64) + ".example"},
		{
			name: "oversized path component",
			domain: strings.Join([]string{
				strings.Repeat("a", 63),
				strings.Repeat("b", 63),
				strings.Repeat("c", 63),
				strings.Repeat("d", 59),
			}, "."),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			modsecDir := filepath.Join(root, "modsec")
			require.NoError(t, os.MkdirAll(filepath.Join(modsecDir, "domains"), 0755))
			p := NewProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), nil).
				WithModsecDir(modsecDir)

			_, err := p.writeWAFRulesFile(nil, tt.domain, provisioner.WAFModeOn)

			require.ErrorContains(t, err, "invalid WAF domain")
			assert.NoFileExists(t, filepath.Join(root, "escape.conf"))
			assert.NoFileExists(t, filepath.Join(modsecDir, "escape.conf"))
		})
	}
}

func TestValidateWAFDomainNameAcceptsFilesystemSafeNames(t *testing.T) {
	tests := []struct {
		name   string
		domain string
	}{
		{name: "ordinary", domain: "safe.example"},
		{name: "uppercase", domain: "SAFE.EXAMPLE"},
		{name: "absolute fqdn", domain: "safe.example."},
		{
			name: "maximum path component",
			domain: strings.Join([]string{
				strings.Repeat("a", 63),
				strings.Repeat("b", 63),
				strings.Repeat("c", 63),
				strings.Repeat("d", 58),
			}, "."),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.NoError(t, validateWAFDomainName(tt.domain))
		})
	}
}

func TestWriteWAFRulesFileReplacesSymlinkWithoutFollowingIt(t *testing.T) {
	modsecDir := t.TempDir()
	domainsDir := filepath.Join(modsecDir, "domains")
	require.NoError(t, os.Mkdir(domainsDir, 0755))
	outside := filepath.Join(t.TempDir(), "outside.conf")
	require.NoError(t, os.WriteFile(outside, []byte("operator-owned\n"), 0600))
	target := filepath.Join(domainsDir, "safe.example.conf")
	require.NoError(t, os.Symlink(outside, target))
	p := NewProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), nil).
		WithModsecDir(modsecDir)

	_, err := p.writeWAFRulesFile(nil, "safe.example", provisioner.WAFModeOn)
	require.NoError(t, err)

	outsideBody, err := os.ReadFile(outside)
	require.NoError(t, err)
	assert.Equal(t, "operator-owned\n", string(outsideBody),
		"writing a managed rule must never follow an unexpected destination symlink")
	info, err := os.Lstat(target)
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular(), "the managed destination must be a regular file")
}

func TestWriteWAFRulesFileRepairsFileMode(t *testing.T) {
	tests := []struct {
		name string
		mode os.FileMode
	}{
		{name: "too restrictive", mode: 0600},
		{name: "world writable", mode: 0666},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			modsecDir := t.TempDir()
			domainsDir := filepath.Join(modsecDir, "domains")
			require.NoError(t, os.Mkdir(domainsDir, 0755))
			path := filepath.Join(domainsDir, "safe.example.conf")
			content, err := renderWAFRulesFile(provisioner.WAFModeOn, modsecDir, "safe.example")
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(path, []byte(content), tt.mode))
			require.NoError(t, os.Chmod(path, tt.mode))
			p := NewProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), nil).
				WithModsecDir(modsecDir)

			_, err = p.writeWAFRulesFile(nil, "safe.example", provisioner.WAFModeOn)
			require.NoError(t, err)

			info, err := os.Stat(path)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0644), info.Mode().Perm())
		})
	}
}

func TestProvisionWritesAndPrunesWAFRuleFiles(t *testing.T) {
	tenant := wafWebTenant()
	tenant.HomeDir = t.TempDir()
	tenant.Subdomains = []provisioner.SubdomainInfo{
		{Name: "shop.guarded.example"},
		{Name: "www.open.example"},
	}
	configDir := t.TempDir()
	modsecDir := t.TempDir()
	writeWAFBaseFixture(t, modsecDir)

	p := NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir()).
		WithModsecDir(modsecDir)

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	domainsDir := filepath.Join(modsecDir, "domains")
	assert.FileExists(t, filepath.Join(domainsDir, "guarded.example.conf"))
	assert.FileExists(t, filepath.Join(domainsDir, "watched.example.conf"))
	assert.FileExists(t, filepath.Join(domainsDir, "shop.guarded.example.conf"),
		"subdomain inherits the parent's WAF mode")
	assert.NoFileExists(t, filepath.Join(domainsDir, "open.example.conf"))
	assert.NoFileExists(t, filepath.Join(domainsDir, "www.open.example.conf"))

	watched, err := os.ReadFile(filepath.Join(domainsDir, "watched.example.conf"))
	require.NoError(t, err)
	assert.Contains(t, string(watched), "SecRuleEngine DetectionOnly")

	// Vhost of the enabled subdomain points at its own rules file.
	shopVhost, err := os.ReadFile(filepath.Join(configDir, "shop.guarded.example.conf"))
	require.NoError(t, err)
	assert.Contains(t, string(shopVhost), "modsecurity_rules_file "+filepath.Join(modsecDir, "domains", "shop.guarded.example.conf")+";")

	// Disabling prunes the rule file.
	tenant.Domains[1].WAFMode = "off"
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.NoFileExists(t, filepath.Join(domainsDir, "watched.example.conf"))

	// Domain removal prunes too.
	removed := tenant.Domains[0]
	tenant.Domains = tenant.Domains[1:]
	tenant.Subdomains = tenant.Subdomains[1:]
	tenant.RemovedDomains = []provisioner.DomainInfo{removed}
	tenant.RemovedSubdomains = []provisioner.SubdomainInfo{{Name: "shop.guarded.example"}}
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.NoFileExists(t, filepath.Join(domainsDir, "guarded.example.conf"))
	assert.NoFileExists(t, filepath.Join(domainsDir, "shop.guarded.example.conf"))
}

func TestProvisionReportsWAFRulesDrift(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "sites-enabled")
	modsecDir := filepath.Join(root, "modsec")
	require.NoError(t, os.Mkdir(configDir, 0o755))
	require.NoError(t, os.Mkdir(modsecDir, 0o755))
	writeWAFBaseFixture(t, modsecDir)
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  filepath.Join(root, "home"),
		Domains: []provisioner.DomainInfo{
			{Name: "guarded.example", WAFMode: provisioner.WAFModeOn},
		},
	}
	p := NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir()).
		WithModsecDir(modsecDir)

	first, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Positive(t, first.Changed, "a new WAF vhost must report changes")
	second, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Zero(t, second.Changed, "a converged WAF vhost must be quiet")

	rulesPath := wafRulesFilePath(modsecDir, "guarded.example")
	want, err := os.ReadFile(rulesPath)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(rulesPath, []byte("partial"), 0o644))
	repaired, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Positive(t, repaired.Changed,
		"repairing rules without changing the vhost must trigger drift reporting and reload")
	got, err := os.ReadFile(rulesPath)
	require.NoError(t, err)
	assert.Equal(t, want, got)

	// A stale rules file is still real drift when WAF is already disabled;
	// pruning it must not disappear from the reconciler's change signal.
	tenant.Domains[0].WAFMode = provisioner.WAFModeOff
	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Positive(t, result.Changed)
	require.NoError(t, os.WriteFile(rulesPath, want, 0o644))
	result, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Positive(t, result.Changed, "pruning stale disabled-WAF rules must report drift")
	assert.NoFileExists(t, rulesPath)
}

func TestProvisionFailsClosedWithoutWAFBase(t *testing.T) {
	tenant := wafWebTenant()
	tenant.HomeDir = t.TempDir()
	modsecDir := t.TempDir() // no modsecurity.conf: host bootstrap never ran / unsupported platform

	p := NewProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), nil).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir()).
		WithModsecDir(modsecDir)

	_, err := p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "WAF")
}

func TestProvisionWAFPreflightFailureDoesNotMutateManagedFiles(t *testing.T) {
	tests := []struct {
		name       string
		setRemoved func(*provisioner.TenantInfo, string)
	}{
		{
			name: "domain",
			setRemoved: func(tenant *provisioner.TenantInfo, name string) {
				tenant.RemovedDomains = []provisioner.DomainInfo{{Name: name}}
			},
		},
		{
			name: "subdomain",
			setRemoved: func(tenant *provisioner.TenantInfo, name string) {
				tenant.RemovedSubdomains = []provisioner.SubdomainInfo{{Name: name}}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tenant := wafWebTenant()
			tenant.HomeDir = filepath.Join(t.TempDir(), "home")
			removedName := "removed-" + tt.name + ".example"
			tt.setRemoved(tenant, removedName)
			configDir := t.TempDir()
			modsecDir := t.TempDir() // deliberately lacks the readiness marker
			domainsDir := filepath.Join(modsecDir, "domains")
			require.NoError(t, os.Mkdir(domainsDir, 0755))
			vhostPath := filepath.Join(configDir, removedName+".conf")
			rulesPath := filepath.Join(domainsDir, removedName+".conf")
			require.NoError(t, os.WriteFile(vhostPath, []byte("existing vhost\n"), 0644))
			require.NoError(t, os.WriteFile(rulesPath, []byte("existing rules\n"), 0644))
			p := NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
				WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir()).
				WithModsecDir(modsecDir)

			_, err := p.Provision(context.Background(), tenant)

			require.ErrorContains(t, err, "WAF")
			assert.FileExists(t, vhostPath,
				"readiness must be checked before stale vhosts are removed")
			assert.FileExists(t, rulesPath,
				"readiness must be checked before stale WAF rules are removed")
			assert.NoDirExists(t, tenant.HomeDir,
				"a failed WAF preflight must not create tenant paths")
		})
	}
}

func TestWAFDomainValidationPrecedesProvisionerMutations(t *testing.T) {
	tests := []struct {
		name string
		run  func(*Provisioner, *provisioner.TenantInfo) error
	}{
		{
			name: "provision",
			run: func(p *Provisioner, tenant *provisioner.TenantInfo) error {
				_, err := p.Provision(context.Background(), tenant)
				return err
			},
		},
		{
			name: "deprovision",
			run: func(p *Provisioner, tenant *provisioner.TenantInfo) error {
				_, err := p.Deprovision(context.Background(), tenant)
				return err
			},
		},
		{
			name: "suspend",
			run: func(p *Provisioner, tenant *provisioner.TenantInfo) error {
				_, err := p.Suspend(context.Background(), tenant)
				return err
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			configDir := filepath.Join(root, "sites")
			modsecDir := filepath.Join(root, "modsec")
			require.NoError(t, os.Mkdir(configDir, 0755))
			require.NoError(t, os.MkdirAll(filepath.Join(modsecDir, "domains"), 0755))
			outsideVhost := filepath.Join(root, "outside.conf")
			outsideRules := filepath.Join(modsecDir, "outside.conf")
			require.NoError(t, os.WriteFile(outsideVhost, []byte("keep vhost\n"), 0644))
			require.NoError(t, os.WriteFile(outsideRules, []byte("keep rules\n"), 0644))
			tenant := &provisioner.TenantInfo{
				Username: "alice",
				HomeDir:  filepath.Join(root, "home"),
				Domains:  []provisioner.DomainInfo{{Name: "../outside"}},
			}
			p := NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
				WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir()).
				WithSuspendedDir(filepath.Join(root, "suspended")).
				WithModsecDir(modsecDir)

			err := tt.run(p, tenant)

			require.ErrorContains(t, err, "invalid WAF domain")
			vhostBody, readErr := os.ReadFile(outsideVhost)
			require.NoError(t, readErr)
			assert.Equal(t, "keep vhost\n", string(vhostBody))
			rulesBody, readErr := os.ReadFile(outsideRules)
			require.NoError(t, readErr)
			assert.Equal(t, "keep rules\n", string(rulesBody))
		})
	}
}

func TestProvisionDoesNotInstallVHostBeforeWAFRules(t *testing.T) {
	tests := []struct {
		name   string
		fqdn   string
		tenant func(string) *provisioner.TenantInfo
	}{
		{
			name: "domain",
			fqdn: "guarded.example",
			tenant: func(home string) *provisioner.TenantInfo {
				return &provisioner.TenantInfo{
					Username: "alice",
					HomeDir:  home,
					Domains: []provisioner.DomainInfo{{
						Name: "guarded.example", WAFMode: "on",
					}},
				}
			},
		},
		{
			name: "subdomain",
			fqdn: "shop.guarded.example",
			tenant: func(home string) *provisioner.TenantInfo {
				return &provisioner.TenantInfo{
					Username: "alice",
					HomeDir:  home,
					Domains: []provisioner.DomainInfo{{
						Name: "guarded.example", WAFMode: "on",
					}},
					Subdomains: []provisioner.SubdomainInfo{{Name: "shop.guarded.example"}},
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			configDir := t.TempDir()
			modsecDir := t.TempDir()
			writeWAFBaseFixture(t, modsecDir)
			domainsDir := filepath.Join(modsecDir, "domains")
			require.NoError(t, os.Mkdir(domainsDir, 0755))
			// A directory at the destination makes the atomic rule-file install fail
			// under every UID, unlike a permission-only fixture that root can bypass.
			require.NoError(t, os.Mkdir(filepath.Join(domainsDir, tt.fqdn+".conf"), 0755))
			vhostPath := filepath.Join(configDir, tt.fqdn+".conf")
			require.NoError(t, os.WriteFile(vhostPath, []byte("known-good vhost\n"), 0644))
			p := NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
				WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir()).
				WithModsecDir(modsecDir)

			_, err := p.Provision(context.Background(), tt.tenant(t.TempDir()))

			require.ErrorContains(t, err, "write WAF rules")
			body, readErr := os.ReadFile(vhostPath)
			require.NoError(t, readErr)
			assert.Equal(t, "known-good vhost\n", string(body),
				"a vhost must not reference a rule file that failed to install")
		})
	}
}

func TestEnsureWAFBaseRejectsInvalidReadiness(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*testing.T, string)
		wantErr string
	}{
		{name: "valid"},
		{
			name: "empty readiness marker",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				require.NoError(t, os.WriteFile(filepath.Join(dir, wafReadyMarker), nil, 0644))
			},
			wantErr: "readiness marker",
		},
		{
			name: "wrong readiness version",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				require.NoError(t, os.WriteFile(filepath.Join(dir, wafReadyMarker), []byte("unknown\n"), 0644))
			},
			wantErr: "readiness marker",
		},
		{
			name: "readiness marker is directory",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				require.NoError(t, os.Remove(filepath.Join(dir, wafReadyMarker)))
				require.NoError(t, os.Mkdir(filepath.Join(dir, wafReadyMarker), 0755))
			},
			wantErr: "readiness marker",
		},
		{
			name: "readiness marker is symlink",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				path := filepath.Join(dir, wafReadyMarker)
				target := filepath.Join(t.TempDir(), "ready")
				require.NoError(t, os.WriteFile(target, []byte(wafReadyMarkerContent), 0644))
				require.NoError(t, os.Remove(path))
				require.NoError(t, os.Symlink(target, path))
			},
			wantErr: "not a regular file",
		},
		{
			name: "managed base is directory",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				path := filepath.Join(dir, "crs.conf")
				require.NoError(t, os.Remove(path))
				require.NoError(t, os.Mkdir(path, 0755))
			},
			wantErr: "not a regular file",
		},
		{
			name: "managed base is empty",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				require.NoError(t, os.WriteFile(filepath.Join(dir, "csm-pack.conf"), nil, 0644))
			},
			wantErr: "is empty",
		},
		{
			name: "managed base is symlink",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				path := filepath.Join(dir, "csm-pack.conf")
				target := filepath.Join(t.TempDir(), "csm-pack.conf")
				require.NoError(t, os.WriteFile(target, []byte("present\n"), 0644))
				require.NoError(t, os.Remove(path))
				require.NoError(t, os.Symlink(target, path))
			},
			wantErr: "not a regular file",
		},
		{
			name: "domains directory is symlink",
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				target := t.TempDir()
				require.NoError(t, os.Symlink(target, filepath.Join(dir, "domains")))
			},
			wantErr: "domains dir",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			modsecDir := t.TempDir()
			writeWAFBaseFixture(t, modsecDir)
			if tt.mutate != nil {
				tt.mutate(t, modsecDir)
			}
			p := NewProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), nil).
				WithModsecDir(modsecDir)

			err := p.ensureWAFBase()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestEnsureWAFBaseCorrectsDomainsDirectoryMode(t *testing.T) {
	modsecDir := t.TempDir()
	writeWAFBaseFixture(t, modsecDir)
	domainsDir := filepath.Join(modsecDir, "domains")
	require.NoError(t, os.Mkdir(domainsDir, 0700))
	p := NewProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), nil).
		WithModsecDir(modsecDir)

	require.NoError(t, p.ensureWAFBase())

	info, err := os.Stat(domainsDir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0755), info.Mode().Perm(),
		"the generated rules directory must remain traversable by nginx")
}

func TestDeprovisionRemovesWAFRuleFiles(t *testing.T) {
	tenant := wafWebTenant()
	tenant.HomeDir = t.TempDir()
	configDir := t.TempDir()
	modsecDir := t.TempDir()
	writeWAFBaseFixture(t, modsecDir)

	p := NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir()).
		WithModsecDir(modsecDir)

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.FileExists(t, filepath.Join(modsecDir, "domains", "guarded.example.conf"))

	_, err = p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.NoFileExists(t, filepath.Join(modsecDir, "domains", "guarded.example.conf"))
	assert.NoFileExists(t, filepath.Join(modsecDir, "domains", "watched.example.conf"))
}
