package nginx_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
)

// These filesystem tests assign the log directory to the test process's
// group. The identity tests separately exercise the production host floor.
func newTestProvisioner(configDir, socketDir, certDir string, plat platform.Platform) *nginx.Provisioner {
	p := nginx.NewProvisioner(configDir, socketDir, certDir, plat)
	nginx.SetTenantIDCheck(p, (platform.TenantIDFloor{UID: 1000, GID: testTenantGID()}).Check)
	return p
}

// recordingPlatform is a minimal Platform implementation that records
// the AddUserToGroup call so the nginx-provisioner test can assert
// the wiring. Other methods are no-ops because the test path doesn't
// exercise them — the nginx provisioner skips ValidateServiceConfig
// + ServiceReload when result.Changed == 0 in some paths, but our
// test expects the AddUserToGroup call to fire regardless.
type recordingPlatform struct {
	webUser              string
	addUserToGroupCalled bool
	addUserToGroupErr    error
	serviceReloadErr     error
	serviceReloadCalls   int
	configValidateCalls  int
	lastAddUser          string
	lastAddGroup         string
	lookupUsers          []string
	lookupErr            error
}

func (r *recordingPlatform) ID() string                                                 { return "debian" }
func (r *recordingPlatform) String() string                                             { return "debian-13" }
func (r *recordingPlatform) InstallPackages(_ context.Context, _ ...string) error       { return nil }
func (r *recordingPlatform) InstallPackageVersion(_ context.Context, _, _ string) error { return nil }
func (r *recordingPlatform) RemovePackages(_ context.Context, _ ...string) error        { return nil }
func (r *recordingPlatform) ServiceStart(_ context.Context, _ string) error             { return nil }
func (r *recordingPlatform) ServiceStop(_ context.Context, _ string) error              { return nil }
func (r *recordingPlatform) ServiceReload(_ context.Context, _ string) error {
	r.serviceReloadCalls++
	return r.serviceReloadErr
}
func (r *recordingPlatform) ServiceEnable(_ context.Context, _ string) error  { return nil }
func (r *recordingPlatform) ConfigPath(s string) string                       { return "/etc/" + s }
func (r *recordingPlatform) LoadMACProfile(_ context.Context, _ []byte) error { return nil }
func (r *recordingPlatform) ValidateServiceConfig(_ context.Context, _ string) error {
	r.configValidateCalls++
	return nil
}
func (r *recordingPlatform) CreateUser(_ context.Context, _, _ string, _, _ int) error {
	return nil
}
func (r *recordingPlatform) DeleteUser(_ context.Context, _ string) error { return nil }
func (r *recordingPlatform) LockUser(_ context.Context, _ string) error   { return nil }
func (r *recordingPlatform) UnlockUser(_ context.Context, _ string) error { return nil }
func (r *recordingPlatform) UserExists(_ context.Context, _ string) bool  { return true }
func (r *recordingPlatform) AddNftablesRule(_ context.Context, _ int) (bool, error) {
	return false, nil
}
func (r *recordingPlatform) RemoveNftablesRule(_ context.Context, _ int) error { return nil }

// LookupUserIDs reports a group the test process can assign, so the
// provisioner can set the tenant log dir group without root.
func (r *recordingPlatform) LookupUserIDs(_ context.Context, username string) (int, int, error) {
	r.lookupUsers = append(r.lookupUsers, username)
	if r.lookupErr != nil {
		return 0, 0, r.lookupErr
	}
	return 1001, testTenantGID(), nil
}

// testTenantGID returns a non-root group the test process may give a
// directory it owns: its own group, or a tenant-like gid when the suite runs
// as root (Linux containers), since a root group is never a tenant group.
func testTenantGID() int {
	if gid := os.Getgid(); gid != 0 {
		return gid
	}
	return 1001
}

func (r *recordingPlatform) AddUserToGroup(_ context.Context, user, group string) error {
	r.addUserToGroupCalled = true
	r.lastAddUser = user
	r.lastAddGroup = group
	return r.addUserToGroupErr
}
func (r *recordingPlatform) WebServerUser() string { return r.webUser }

type blockingGroupPlatform struct {
	recordingPlatform
	entered chan string
	release <-chan struct{}
}

func (p *blockingGroupPlatform) AddUserToGroup(_ context.Context, _, group string) error {
	p.entered <- group
	<-p.release
	return nil
}

func TestNginxProvisionerName(t *testing.T) {
	p := newTestProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), nil).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	assert.Equal(t, "web", p.Name())
}

func TestNginxProvisionCreatesDomainConfigs(t *testing.T) {
	configDir := t.TempDir()
	homeDir := t.TempDir()

	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  homeDir,
		Domains: []provisioner.DomainInfo{
			{Name: "example.com", DocumentRoot: filepath.Join(homeDir, "public_html")},
			{Name: "blog.example.com", DocumentRoot: filepath.Join(homeDir, "public_html")},
		},
	}

	p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	assert.Equal(t, 2, result.Changed)

	for _, domain := range tenant.Domains {
		confPath := filepath.Join(configDir, domain.Name+".conf")
		data, err := os.ReadFile(confPath)
		require.NoError(t, err, "conf file should exist: %s", confPath)
		assert.Contains(t, string(data), domain.Name)
	}
}

func TestNginxProvisionReloadsWhenOnlyWAFRulesDrift(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "sites-enabled")
	modsecDir := filepath.Join(root, "modsec")
	require.NoError(t, os.Mkdir(configDir, 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(modsecDir, "domains"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(modsecDir, ".ready"), []byte("phpanel-waf-v1\n"), 0o644))
	for _, name := range []string{"modsecurity.conf", "crs.conf", "csm-pack.conf"} {
		require.NoError(t, os.WriteFile(filepath.Join(modsecDir, name), []byte("present\n"), 0o644))
	}
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  filepath.Join(root, "home"),
		Domains: []provisioner.DomainInfo{
			{Name: "guarded.example", WAFMode: provisioner.WAFModeOn},
		},
	}
	platform := &recordingPlatform{webUser: "www-data"}
	p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), platform).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir()).
		WithModsecDir(modsecDir)

	first, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Positive(t, first.Changed)
	assert.Equal(t, 1, platform.serviceReloadCalls)
	second, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Zero(t, second.Changed)
	assert.Equal(t, 1, platform.serviceReloadCalls, "a no-op must not reload nginx")

	rulesPath := filepath.Join(modsecDir, "domains", "guarded.example.conf")
	require.NoError(t, os.WriteFile(rulesPath, []byte("partial"), 0o644))
	repaired, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Positive(t, repaired.Changed)
	assert.Equal(t, 2, platform.serviceReloadCalls,
		"a WAF-only repair must validate and reload nginx")
	assert.Equal(t, 2, platform.configValidateCalls)
}

func TestNginxProvisionRetriesFailedReloadAfterFilesConverge(t *testing.T) {
	configDir := t.TempDir()
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  t.TempDir(),
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
	}
	platform := &recordingPlatform{
		webUser:          "www-data",
		serviceReloadErr: errors.New("reload failed"),
	}
	p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), platform).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())

	first, err := p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "reload failed")
	require.NotNil(t, first)
	assert.Positive(t, first.Changed)
	assert.Equal(t, 1, platform.serviceReloadCalls)

	platform.serviceReloadErr = nil
	second, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Zero(t, second.Changed, "retrying a reload must not invent file drift")
	assert.Equal(t, 2, platform.serviceReloadCalls,
		"a failed reload must be retried after files have converged")
}

func TestNginxProvisionReloadsConvergedDiskConfigAfterRestart(t *testing.T) {
	configDir := t.TempDir()
	logrotateDir := t.TempDir()
	domlogsDir := t.TempDir()
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  t.TempDir(),
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
	}
	seed := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
		WithLogrotateDir(logrotateDir).WithDomlogsDir(domlogsDir)
	_, err := seed.Provision(context.Background(), tenant)
	require.NoError(t, err)

	platform := &recordingPlatform{webUser: "www-data"}
	restarted := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), platform).
		WithLogrotateDir(logrotateDir).WithDomlogsDir(domlogsDir)
	result, err := restarted.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Zero(t, result.Changed, "disk state was already converged")
	assert.Equal(t, 1, platform.serviceReloadCalls,
		"the first pass after restart must load converged disk config")
}

func TestNginxProvisionReplacesVhostSymlinkWithoutFollowingIt(t *testing.T) {
	tests := []struct {
		name   string
		tenant func(string) *provisioner.TenantInfo
	}{
		{
			name: "domain",
			tenant: func(home string) *provisioner.TenantInfo {
				return &provisioner.TenantInfo{
					Username: "alice", HomeDir: home,
					Domains: []provisioner.DomainInfo{{Name: "safe.example"}},
				}
			},
		},
		{
			name: "subdomain",
			tenant: func(home string) *provisioner.TenantInfo {
				return &provisioner.TenantInfo{
					Username: "alice", HomeDir: home,
					Subdomains: []provisioner.SubdomainInfo{{Name: "safe.example"}},
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			configDir := t.TempDir()
			outside := filepath.Join(t.TempDir(), "outside.conf")
			require.NoError(t, os.WriteFile(outside, []byte("operator-owned\n"), 0600))
			target := filepath.Join(configDir, "safe.example.conf")
			require.NoError(t, os.Symlink(outside, target))
			p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
				WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())

			_, err := p.Provision(context.Background(), tt.tenant(t.TempDir()))
			require.NoError(t, err)

			outsideBody, err := os.ReadFile(outside)
			require.NoError(t, err)
			assert.Equal(t, "operator-owned\n", string(outsideBody))
			info, err := os.Lstat(target)
			require.NoError(t, err)
			assert.True(t, info.Mode().IsRegular(), "managed vhost must replace a destination symlink")
		})
	}
}

func TestNginxProvisionerSerializesConcurrentMutations(t *testing.T) {
	entered := make(chan string, 2)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseAll)
	platform := &blockingGroupPlatform{
		recordingPlatform: recordingPlatform{webUser: "www-data"},
		entered:           entered,
		release:           release,
	}
	p := newTestProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), platform).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	tenant := func(username, domain string) *provisioner.TenantInfo {
		return &provisioner.TenantInfo{
			Username: username,
			HomeDir:  t.TempDir(),
			Domains:  []provisioner.DomainInfo{{Name: domain}},
		}
	}
	alice := tenant("alice", "alice.example")
	bob := tenant("bob", "bob.example")
	errs := make(chan error, 2)
	go func() {
		_, err := p.Provision(context.Background(), alice)
		errs <- err
	}()
	select {
	case group := <-entered:
		require.Equal(t, "alice", group)
	case <-time.After(time.Second):
		t.Fatal("first nginx mutation did not enter the platform")
	}

	started := make(chan struct{})
	go func() {
		close(started)
		_, err := p.Provision(context.Background(), bob)
		errs <- err
	}()
	<-started
	select {
	case group := <-entered:
		t.Fatalf("concurrent nginx mutation reached platform for %s", group)
	case <-time.After(100 * time.Millisecond):
	}

	releaseAll()
	select {
	case group := <-entered:
		assert.Equal(t, "bob", group)
	case <-time.After(time.Second):
		t.Fatal("serialized nginx mutation did not resume")
	}
	require.NoError(t, <-errs)
	require.NoError(t, <-errs)
}

func TestNginxDeprovisionRemovesConfigs(t *testing.T) {
	configDir := t.TempDir()
	homeDir := t.TempDir()

	tenant := &provisioner.TenantInfo{
		Username: "bob",
		HomeDir:  homeDir,
		Domains: []provisioner.DomainInfo{
			{Name: "bob.example.com", DocumentRoot: filepath.Join(homeDir, "public_html")},
		},
	}

	p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())

	// Provision first to create the files.
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	confPath := filepath.Join(configDir, "bob.example.com.conf")
	_, err = os.Stat(confPath)
	require.NoError(t, err, "conf file should exist after provision")

	// Now deprovision.
	result, err := p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)

	assert.Equal(t, 1, result.Changed)
	assert.Contains(t, result.Messages[0], "bob.example.com")

	_, err = os.Stat(confPath)
	assert.True(t, os.IsNotExist(err), "conf file should be removed after deprovision")
}

func TestNginxSuspendReturns503(t *testing.T) {
	configDir := t.TempDir()
	homeDir := t.TempDir()

	tenant := &provisioner.TenantInfo{
		Username: "carol",
		HomeDir:  homeDir,
		Domains: []provisioner.DomainInfo{
			{Name: "carol.example.com", DocumentRoot: filepath.Join(homeDir, "public_html")},
		},
	}

	p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).WithSuspendedDir(t.TempDir()).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	result, err := p.Suspend(context.Background(), tenant)
	require.NoError(t, err)

	assert.Equal(t, 1, result.Changed)

	confPath := filepath.Join(configDir, "carol.example.com.conf")
	data, err := os.ReadFile(confPath)
	require.NoError(t, err)

	assert.Contains(t, string(data), "return 503;")
	assert.Contains(t, string(data), "carol.example.com")
}

func TestNginxSuspendUsesModernHTTP2Directive(t *testing.T) {
	nginx.SetLegacyHTTP2(t, false)
	tests := []struct {
		name             string
		certificateReady bool
		wantTLS          bool
		wantHTTP2Count   int
	}{
		{
			name:             "certificate ready",
			certificateReady: true,
			wantTLS:          true,
			wantHTTP2Count:   1,
		},
		{
			name: "certificate missing",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			configDir := t.TempDir()
			certDir := t.TempDir()
			homeDir := t.TempDir()
			const domainName = "suspended.example.com"
			if tt.certificateReady {
				domainCertDir := filepath.Join(certDir, domainName)
				require.NoError(t, os.MkdirAll(domainCertDir, 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(domainCertDir, "cert.pem"), []byte("cert"), 0o644))
				require.NoError(t, os.WriteFile(filepath.Join(domainCertDir, "key.pem"), []byte("key"), 0o600))
			}

			tenant := &provisioner.TenantInfo{
				Username: "carol",
				HomeDir:  homeDir,
				Domains: []provisioner.DomainInfo{{
					Name:         domainName,
					DocumentRoot: filepath.Join(homeDir, "public_html"),
					SSLEnabled:   true,
				}},
			}
			p := newTestProvisioner(configDir, "/run/phpanel", certDir, nil).
				WithSuspendedDir(t.TempDir()).
				WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())

			_, err := p.Suspend(context.Background(), tenant)
			require.NoError(t, err)
			data, err := os.ReadFile(filepath.Join(configDir, domainName+".conf"))
			require.NoError(t, err)
			conf := string(data)

			assert.Equal(t, tt.wantTLS, strings.Contains(conf, "listen 443 ssl;"))
			assert.NotContains(t, conf, "listen 443 ssl http2;",
				"deprecated inline http2 parameter must not be emitted")
			assert.Equal(t, tt.wantHTTP2Count, strings.Count(conf, "http2 on;"),
				"standalone http2 directive must appear exactly once in the TLS server block")
			if tt.wantTLS {
				// The certificate was found under certDir, so nginx must load it from there.
				include := filepath.Join(certDir, domainName, "live", "ssl_certificate.conf")
				assert.Contains(t, conf, "include "+include+";")
				data, err := os.ReadFile(include)
				require.NoError(t, err)
				assert.Contains(t, string(data), "ssl_certificate "+filepath.Join(certDir, domainName, "pair-"))
				assert.Contains(t, string(data), "ssl_certificate_key "+filepath.Join(certDir, domainName, "pair-"))
			}
		})
	}
}

// TestNginxSuspendUsesListenHTTP2OnOldNginx: nginx before 1.25.1 rejects
// the standalone http2 directive, so the suspended TLS block of a host with
// such a release must enable HTTP/2 with the listen parameter.
func TestNginxSuspendUsesListenHTTP2OnOldNginx(t *testing.T) {
	nginx.SetLegacyHTTP2(t, true)
	configDir := t.TempDir()
	certDir := t.TempDir()
	homeDir := t.TempDir()
	const domainName = "suspended.example.com"
	domainCertDir := filepath.Join(certDir, domainName)
	require.NoError(t, os.MkdirAll(domainCertDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(domainCertDir, "cert.pem"), []byte("cert"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(domainCertDir, "key.pem"), []byte("key"), 0o600))

	tenant := &provisioner.TenantInfo{
		Username: "carol",
		HomeDir:  homeDir,
		Domains: []provisioner.DomainInfo{{
			Name:         domainName,
			DocumentRoot: filepath.Join(homeDir, "public_html"),
			SSLEnabled:   true,
		}},
	}
	p := newTestProvisioner(configDir, "/run/phpanel", certDir, nil).
		WithSuspendedDir(t.TempDir()).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())

	_, err := p.Suspend(context.Background(), tenant)
	require.NoError(t, err)
	data, err := os.ReadFile(filepath.Join(configDir, domainName+".conf"))
	require.NoError(t, err)
	conf := string(data)

	assert.Contains(t, conf, "server {\n    listen 443 ssl http2;\n    server_name "+domainName+";\n")
	assert.NotContains(t, conf, "http2 on;", "nginx before 1.25.1 has no standalone http2 directive")
	assert.Equal(t, 1, strings.Count(conf, "http2"))
}

func TestNginxProvisionWritesSubdomainVhost(t *testing.T) {
	configDir := t.TempDir()
	homeDir := t.TempDir()

	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  homeDir,
		Domains: []provisioner.DomainInfo{
			{Name: "example.com", DocumentRoot: filepath.Join(homeDir, "public_html")},
		},
		Subdomains: []provisioner.SubdomainInfo{
			{Name: "blog.example.com", DocumentRoot: filepath.Join(homeDir, "blog")},
			{Name: "shop.example.com", DocumentRoot: filepath.Join(homeDir, "shop")},
		},
	}

	p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	// 1 domain + 2 subdomains
	assert.Equal(t, 3, result.Changed)

	for _, sub := range tenant.Subdomains {
		confPath := filepath.Join(configDir, sub.Name+".conf")
		data, err := os.ReadFile(confPath)
		require.NoError(t, err, "subdomain conf must exist: %s", confPath)
		assert.Contains(t, string(data), sub.Name, "subdomain vhost must reference its FQDN")
		assert.Contains(t, string(data), sub.DocumentRoot, "subdomain vhost must point at its document_root")
	}
}

func TestNginxProvisionRemovesDroppedSubdomains(t *testing.T) {
	configDir := t.TempDir()
	homeDir := t.TempDir()

	// Pre-create the vhost file for a subdomain that is about to be removed.
	stalePath := filepath.Join(configDir, "gone.example.com.conf")
	require.NoError(t, os.WriteFile(stalePath, []byte("server{}"), 0644))

	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  homeDir,
		RemovedSubdomains: []provisioner.SubdomainInfo{
			{Name: "gone.example.com"},
		},
	}

	p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	_, err = os.Stat(stalePath)
	assert.True(t, os.IsNotExist(err), "stale subdomain vhost must be removed")
}

// TestNginxProvisionAddsWebUserToTenantGroup proves the nginx
// provisioner calls AddUserToGroup(www-data, <tenant>) so nginx can
// traverse the tenant home (chmod 0750) and read the per-tenant
// php-fpm socket. Without this call the runtime path 404s with
// "stat failed: permission denied" — the exact failure mode caught
// during the first live smoke test.
func TestNginxProvisionAddsWebUserToTenantGroup(t *testing.T) {
	configDir := t.TempDir()
	homeDir := t.TempDir()

	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  homeDir,
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
		Domains: []provisioner.DomainInfo{
			{Name: "wp.example.com", DocumentRoot: filepath.Join(homeDir, "public_html")},
		},
	}

	mock := &recordingPlatform{webUser: "www-data"}
	p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), mock).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	require.True(t, mock.addUserToGroupCalled,
		"nginx provisioner must call AddUserToGroup so www-data can read the tenant php-fpm socket")
	assert.Equal(t, "www-data", mock.lastAddUser, "first arg must be the web-server user")
	assert.Equal(t, "alice", mock.lastAddGroup, "second arg must be the tenant group")
}

// TestNginxProvisionFailsWhenGroupAddFails proves Provision is
// fail-closed on the web-user group membership: without it nginx
// cannot traverse the tenant home or read the php-fpm socket, so a
// tenant that "provisioned successfully" would serve only 502/404.
func TestNginxProvisionFailsWhenGroupAddFails(t *testing.T) {
	configDir := t.TempDir()
	homeDir := t.TempDir()
	logrotateDir := t.TempDir()
	domlogsDir := t.TempDir()

	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  homeDir,
		Domains: []provisioner.DomainInfo{
			{Name: "example.com", DocumentRoot: filepath.Join(homeDir, "public_html")},
		},
	}

	mock := &recordingPlatform{webUser: "www-data", addUserToGroupErr: errors.New("usermod: group missing")}
	p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), mock).WithLogrotateDir(logrotateDir).WithDomlogsDir(domlogsDir)
	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "alice")
	assert.NoFileExists(t, filepath.Join(logrotateDir, "phpanel-alice"),
		"a missing tenant group must not leave a policy that logrotate cannot parse")
}

func TestNginxSuspendFailsBeforeWritingLogrotateWhenGroupAddFails(t *testing.T) {
	logrotateDir := t.TempDir()
	domlogsDir := t.TempDir()
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		UID:      1001, // supplied by the successful system suspension
		GID:      1001,
		HomeDir:  t.TempDir(),
		Domains: []provisioner.DomainInfo{
			{Name: "example.com"},
		},
	}
	mock := &recordingPlatform{webUser: "www-data", addUserToGroupErr: errors.New("usermod: group missing")}
	p := newTestProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), mock).
		WithSuspendedDir(t.TempDir()).
		WithLogrotateDir(logrotateDir).WithDomlogsDir(domlogsDir)

	_, err := p.Suspend(context.Background(), tenant)
	require.ErrorContains(t, err, "add web-server user")
	assert.NoFileExists(t, filepath.Join(logrotateDir, "phpanel-alice"),
		"suspended reconciliation must not install a policy for an unknown group")
}

// TestNginxProvisionFailsWhenLogDirCreateFails proves Provision is
// fail-closed on the tenant log dir: every rendered vhost points its
// access_log/error_log there, so nginx would fail to reload against
// a vhost whose log dir does not exist. The domlogs base is a regular
// file here, so the per-tenant dir cannot be created.
func TestNginxProvisionFailsWhenLogDirCreateFails(t *testing.T) {
	configDir := t.TempDir()
	blocker := filepath.Join(t.TempDir(), "domlogs")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0600))
	homeDir := t.TempDir()

	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  homeDir,
		Domains: []provisioner.DomainInfo{
			{Name: "example.com", DocumentRoot: filepath.Join(homeDir, "public_html")},
		},
	}

	p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
		WithLogrotateDir(t.TempDir()).
		WithDomlogsDir(blocker)
	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "log dir")
	assert.NoFileExists(t, filepath.Join(configDir, "example.com.conf"),
		"no vhost may reference a log dir that could not be prepared")
}

// logDirectivePaths returns the file argument of every access_log and
// error_log directive in a rendered nginx config.
func logDirectivePaths(conf string) []string {
	var out []string
	for _, line := range strings.Split(conf, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && (fields[0] == "access_log" || fields[0] == "error_log") {
			out = append(out, strings.TrimSuffix(fields[1], ";"))
		}
	}
	return out
}

// TestNginxProvisionWritesTenantLogsOutsideHome pins the CVE-2016-1247
// class fix: nginx's root master opens every access_log/error_log path
// on start and reload, so no path may sit in a directory the tenant can
// write. A reconcile over an old-layout vhost must leave nothing pointing
// at the home dir, while the tenant's old log files stay where they are.
func TestNginxProvisionWritesTenantLogsOutsideHome(t *testing.T) {
	configDir := t.TempDir()
	homeDir := t.TempDir()
	domlogsDir := filepath.Join(t.TempDir(), "var", "log", "phpanel", "domlogs")
	oldLogDir := filepath.Join(homeDir, "logs")
	require.NoError(t, os.MkdirAll(oldLogDir, 0o755))
	oldLog := filepath.Join(oldLogDir, "example.com-access.log")
	require.NoError(t, os.WriteFile(oldLog, []byte("old line\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(configDir, "example.com.conf"),
		[]byte("server {\n    access_log "+oldLog+";\n}\n"), 0o644))

	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  homeDir,
		GID:      testTenantGID(),
		Domains: []provisioner.DomainInfo{
			{Name: "example.com", DocumentRoot: filepath.Join(homeDir, "public_html")},
		},
		Subdomains: []provisioner.SubdomainInfo{
			{Name: "blog.example.com", DocumentRoot: filepath.Join(homeDir, "blog")},
		},
	}
	p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
		WithLogrotateDir(t.TempDir()).
		WithDomlogsDir(domlogsDir)
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	tenantLogDir := filepath.Join(domlogsDir, "alice")
	for _, name := range []string{"example.com", "blog.example.com"} {
		data, err := os.ReadFile(filepath.Join(configDir, name+".conf"))
		require.NoError(t, err)
		paths := logDirectivePaths(string(data))
		assert.ElementsMatch(t, []string{
			filepath.Join(tenantLogDir, name+"-access.log"),
			filepath.Join(tenantLogDir, "bandwidth.log"),
			filepath.Join(tenantLogDir, name+"-error.log"),
		}, paths, "vhost %s", name)
		for _, path := range paths {
			assert.False(t, strings.HasPrefix(path, homeDir+string(filepath.Separator)),
				"nginx must not open %s under the tenant home", path)
		}
	}

	entries, err := os.ReadDir(configDir)
	require.NoError(t, err)
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(configDir, entry.Name()))
		require.NoError(t, err)
		assert.NotContains(t, string(data), homeDir+string(filepath.Separator)+"logs",
			"%s still points nginx at the tenant home", entry.Name())
	}

	info, err := os.Lstat(tenantLogDir)
	require.NoError(t, err)
	assert.True(t, info.IsDir())
	assert.Equal(t, os.FileMode(0o750), info.Mode().Perm())
	oldBody, err := os.ReadFile(oldLog)
	require.NoError(t, err)
	assert.Equal(t, "old line\n", string(oldBody), "old tenant-home logs are left in place")
}

// TestNginxProvisionRefusesSymlinkedTenantLogDir proves the per-tenant
// log dir is never created or adjusted through a symlink, and that no
// vhost is written when the dir cannot be verified.
func TestNginxProvisionRefusesSymlinkedTenantLogDir(t *testing.T) {
	configDir := t.TempDir()
	domlogsDir := filepath.Join(t.TempDir(), "domlogs")
	require.NoError(t, os.MkdirAll(domlogsDir, 0o755))
	victim := filepath.Join(t.TempDir(), "victim")
	require.NoError(t, os.Mkdir(victim, 0o700))
	require.NoError(t, os.Symlink(victim, filepath.Join(domlogsDir, "alice")))

	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  t.TempDir(),
		GID:      testTenantGID(),
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
	}
	p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
		WithLogrotateDir(t.TempDir()).
		WithDomlogsDir(domlogsDir)
	_, err := p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "log dir")

	assert.NoFileExists(t, filepath.Join(configDir, "example.com.conf"))
	info, err := os.Stat(victim)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm(), "symlink target must not be touched")
}

// TestNginxProvisionResolvesTenantGroupForLogDir proves the log dir gets
// the tenant's group even when the web stage runs without the system
// stage having filled in tenant.GID.
func TestNginxProvisionResolvesTenantGroupForLogDir(t *testing.T) {
	domlogsDir := filepath.Join(t.TempDir(), "domlogs")
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  t.TempDir(),
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
	}
	mock := &recordingPlatform{webUser: "www-data"}
	p := newTestProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), mock).
		WithLogrotateDir(t.TempDir()).
		WithDomlogsDir(domlogsDir)
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, []string{"alice"}, mock.lookupUsers)

	info, err := os.Lstat(filepath.Join(domlogsDir, "alice"))
	require.NoError(t, err)
	st, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	assert.Equal(t, uint32(testTenantGID()), st.Gid)
}

func TestNginxProvisionFailsWhenTenantGroupLookupFails(t *testing.T) {
	configDir := t.TempDir()
	domlogsDir := filepath.Join(t.TempDir(), "domlogs")
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  t.TempDir(),
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
	}
	mock := &recordingPlatform{webUser: "www-data", lookupErr: errors.New("no such user")}
	p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), mock).
		WithLogrotateDir(t.TempDir()).
		WithDomlogsDir(domlogsDir)
	_, err := p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "no such user")
	assert.NoFileExists(t, filepath.Join(configDir, "example.com.conf"))
	assert.NoDirExists(t, filepath.Join(domlogsDir, "alice"))
}

// TestNginxDeprovisionRemovesTenantLogDir proves teardown removes the
// tenant's root-owned log dir after nginx stops referencing it.
func TestNginxDeprovisionRemovesTenantLogDir(t *testing.T) {
	domlogsDir := filepath.Join(t.TempDir(), "domlogs")
	homeDir := t.TempDir()
	tenant := &provisioner.TenantInfo{
		Username: "bob",
		HomeDir:  homeDir,
		GID:      testTenantGID(),
		Domains:  []provisioner.DomainInfo{{Name: "bob.example.com"}},
	}
	p := newTestProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), nil).
		WithLogrotateDir(t.TempDir()).
		WithDomlogsDir(domlogsDir)
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	logFile := filepath.Join(domlogsDir, "bob", "bob.example.com-access.log")
	require.NoError(t, os.WriteFile(logFile, []byte("line\n"), 0o644))

	_, err = p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.NoDirExists(t, filepath.Join(domlogsDir, "bob"))
	assert.DirExists(t, domlogsDir)

	_, err = p.Deprovision(context.Background(), tenant)
	require.NoError(t, err, "teardown stays idempotent once the log dir is gone")
}

func TestNginxDeprovisionKeepsLogDirWhenReloadFails(t *testing.T) {
	domlogsDir := filepath.Join(t.TempDir(), "domlogs")
	tenant := &provisioner.TenantInfo{
		Username: "bob",
		HomeDir:  t.TempDir(),
		Domains:  []provisioner.DomainInfo{{Name: "bob.example.com"}},
	}
	mock := &recordingPlatform{webUser: "www-data"}
	p := newTestProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), mock).
		WithLogrotateDir(t.TempDir()).
		WithDomlogsDir(domlogsDir)
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	mock.serviceReloadErr = errors.New("reload failed")
	_, err = p.Deprovision(context.Background(), tenant)
	require.ErrorContains(t, err, "reload")
	assert.DirExists(t, filepath.Join(domlogsDir, "bob"),
		"logs stay until nginx has dropped the vhosts that write them")

	mock.serviceReloadErr = nil
	_, err = p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.NoDirExists(t, filepath.Join(domlogsDir, "bob"))
}

// TestNginxProvisionWritesLogrotateConfig proves Provision installs a
// per-tenant logrotate policy. Without it tenant access/error/bandwidth
// logs grow unbounded. The traffic log must keep its
// old descriptor readable until the workers reopen the new file. Each stanza's su
// directive matches its directory: the root-owned domlogs dir rotates as
// root with the tenant group, while the tenant-owned home log dir rotates
// as the tenant so logrotate never acts as root inside it.
func TestNginxProvisionWritesLogrotateConfig(t *testing.T) {
	configDir := t.TempDir()
	homeDir := t.TempDir()
	logrotateDir := t.TempDir()
	domlogsDir := filepath.Join(t.TempDir(), "domlogs")

	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  homeDir,
		Domains: []provisioner.DomainInfo{
			{Name: "example.com", DocumentRoot: filepath.Join(homeDir, "public_html")},
		},
	}

	p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
		WithLogrotateDir(logrotateDir).
		WithDomlogsDir(domlogsDir)
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	data, err := os.ReadFile(filepath.Join(logrotateDir, "phpanel-alice"))
	require.NoError(t, err, "logrotate config must be written for the tenant")
	stanzas := logrotateStanzas(t, string(data))
	require.Len(t, stanzas, 3)

	nginxLogs := stanzas[filepath.Join(domlogsDir, "alice", "*-*.log")]
	require.NotEmpty(t, nginxLogs, "nginx-written logs must be rotated from the domlogs dir")
	assert.Contains(t, nginxLogs, "su root alice\n")
	fpmLog := stanzas[filepath.Join(homeDir, "logs", "php-fpm.log")]
	require.NotEmpty(t, fpmLog, "the tenant-written php-fpm log keeps its rotation")
	assert.Contains(t, fpmLog, "su alice alice\n")
	assert.Contains(t, string(data), `"`+filepath.Join(homeDir, "logs", "runtime.log")+`" "`+filepath.Join(homeDir, "logs", "php-fpm.log")+`" {`,
		"node and python output rotates as the tenant too")
	meter := stanzas[filepath.Join(domlogsDir, "alice", "bandwidth.log")]
	require.NotEmpty(t, meter)
	assert.NotContains(t, meter, "copytruncate")
	assert.Contains(t, meter, "delaycompress")
	assert.Contains(t, meter, "nodateext")
	assert.Contains(t, meter, "USR1")
	assert.Contains(t, meter, "su root alice")
	for _, body := range []string{nginxLogs, fpmLog} {
		assert.Contains(t, body, "copytruncate")
	}
	for _, body := range stanzas {
		assert.Contains(t, body, "missingok")
		assert.Contains(t, body, "notifempty")
	}
	assert.NotContains(t, string(data), filepath.Join(homeDir, "logs", "*.log"),
		"logrotate must not act as root over the tenant-owned log dir")
}

// logrotateStanzas maps each quoted path of a rendered logrotate policy
// to the body of its block.
func logrotateStanzas(t *testing.T, conf string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	rest := conf
	for {
		open := strings.Index(rest, "\" {\n")
		if open < 0 {
			return out
		}
		quote := strings.LastIndex(rest[:open], "\"")
		require.GreaterOrEqual(t, quote, 0)
		path := rest[quote+1 : open]
		body := rest[open+len("\" {\n"):]
		closing := strings.Index(body, "\n}\n")
		require.GreaterOrEqual(t, closing, 0, "unterminated stanza for %s", path)
		out[path] = body[:closing+1]
		rest = body[closing+len("\n}\n"):]
	}
}

func TestNginxProvisionRejectsUnsafeLogrotateUsernames(t *testing.T) {
	tests := []struct {
		name     string
		username string
		homeDir  string
	}{
		{name: "directive injection", username: "alice\npostrotate"},
		{name: "oversized", username: strings.Repeat("a", 33)},
		{name: "log path injection", username: "alice", homeDir: filepath.Join(t.TempDir(), "alice\npostrotate")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logrotateDir := t.TempDir()
			domlogsDir := t.TempDir()
			p := newTestProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), nil).WithLogrotateDir(logrotateDir).WithDomlogsDir(domlogsDir)
			homeDir := tt.homeDir
			if homeDir == "" {
				homeDir = t.TempDir()
			}

			_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
				Username: tt.username,
				HomeDir:  homeDir,
			})
			require.ErrorContains(t, err, "invalid")

			entries, readErr := os.ReadDir(logrotateDir)
			require.NoError(t, readErr)
			assert.Empty(t, entries, "invalid input must not install a root-run logrotate policy")
		})
	}
}

func TestNginxDeprovisionRejectsUnsafeUsername(t *testing.T) {
	p := newTestProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), nil).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())

	_, err := p.Deprovision(context.Background(), &provisioner.TenantInfo{
		Username: "Alice",
		HomeDir:  t.TempDir(),
	})
	require.ErrorContains(t, err, "invalid username")
}

func TestNginxSuspendRepairsLogrotateConfig(t *testing.T) {
	logrotateDir := t.TempDir()
	domlogsDir := filepath.Join(t.TempDir(), "domlogs")
	homeDir := t.TempDir()
	p := newTestProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), nil).
		WithSuspendedDir(t.TempDir()).
		WithLogrotateDir(logrotateDir).
		WithDomlogsDir(domlogsDir)
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		UID:      1001, // supplied by the successful system suspension
		GID:      1001,
		HomeDir:  homeDir,
		Domains: []provisioner.DomainInfo{
			{Name: "example.com"},
		},
	}

	_, err := p.Suspend(context.Background(), tenant)
	require.NoError(t, err)

	conf, err := os.ReadFile(filepath.Join(logrotateDir, "phpanel-alice"))
	require.NoError(t, err, "suspended reconciliation must restore deleted logrotate state")
	assert.Contains(t, string(conf), filepath.Join(domlogsDir, "alice", "*-*.log"))
	assert.Contains(t, string(conf), filepath.Join(homeDir, "logs", "php-fpm.log"))
}

func TestNginxProvisionReplacesLogrotateSymlinkWithoutFollowing(t *testing.T) {
	logrotateDir := t.TempDir()
	domlogsDir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	require.NoError(t, os.WriteFile(victim, []byte("keep me"), 0600))

	confPath := filepath.Join(logrotateDir, "phpanel-alice")
	require.NoError(t, os.Symlink(victim, confPath))

	p := newTestProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), nil).WithLogrotateDir(logrotateDir).WithDomlogsDir(domlogsDir)
	_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  t.TempDir(),
	})
	require.NoError(t, err)

	victimData, err := os.ReadFile(victim)
	require.NoError(t, err)
	assert.Equal(t, "keep me", string(victimData), "config replacement must not follow an existing symlink")

	info, err := os.Lstat(confPath)
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular(), "installed config must be a regular file")
}

// TestNginxDeprovisionRemovesLogrotateConfig proves teardown removes
// the per-tenant logrotate policy so /etc/logrotate.d does not
// accumulate entries for deleted tenants.
func TestNginxDeprovisionRemovesLogrotateConfig(t *testing.T) {
	configDir := t.TempDir()
	homeDir := t.TempDir()
	logrotateDir := t.TempDir()
	domlogsDir := t.TempDir()

	tenant := &provisioner.TenantInfo{
		Username: "bob",
		HomeDir:  homeDir,
		Domains: []provisioner.DomainInfo{
			{Name: "bob.example.com", DocumentRoot: filepath.Join(homeDir, "public_html")},
		},
	}

	p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).WithLogrotateDir(logrotateDir).WithDomlogsDir(domlogsDir)
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	confPath := filepath.Join(logrotateDir, "phpanel-bob")
	_, err = os.Stat(confPath)
	require.NoError(t, err, "logrotate config should exist after provision")

	_, err = p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)

	_, err = os.Stat(confPath)
	assert.True(t, os.IsNotExist(err), "logrotate config should be removed after deprovision")
}

// TestNginxDeprovisionSurfacesReloadFailure pins honest teardown: if
// nginx cannot reload after vhost removal it may keep serving the
// deleted tenant's config from memory; warn-only reporting hid that
// behind a successful delete. The error must surface so the retry
// re-runs the reload.
func TestNginxDeprovisionSurfacesReloadFailure(t *testing.T) {
	configDir := t.TempDir()
	homeDir := t.TempDir()

	tenant := &provisioner.TenantInfo{
		Username: "bob",
		HomeDir:  homeDir,
		Domains: []provisioner.DomainInfo{
			{Name: "bob.example.com", DocumentRoot: filepath.Join(homeDir, "public_html")},
		},
	}

	mock := &recordingPlatform{webUser: "www-data"}
	p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), mock).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	mock.serviceReloadErr = errors.New("reload failed")
	_, err = p.Deprovision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reload")
	assert.Equal(t, 2, mock.serviceReloadCalls)

	mock.serviceReloadErr = nil
	result, err := p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Zero(t, result.Changed, "retrying the reload must not invent deletion drift")
	assert.Equal(t, 3, mock.serviceReloadCalls,
		"a failed deprovision reload must be retried after files are already absent")
}

// A vhost rendered for a tenant whose name is now reserved must still be
// removable: teardown touches only agent-owned files and needs a path-safe
// name. Provision refuses it; Suspend can withdraw service without granting
// access to that account.
func TestNginxReservedTenantNameIsTornDownButNeverApplied(t *testing.T) {
	configDir := t.TempDir()
	logrotateDir := t.TempDir()
	homeDir := t.TempDir()
	tenant := &provisioner.TenantInfo{
		Username: "staff",
		HomeDir:  homeDir,
		Domains:  []provisioner.DomainInfo{{Name: "staff.example.com", DocumentRoot: filepath.Join(homeDir, "public_html")}},
	}
	confPath := filepath.Join(configDir, "staff.example.com.conf")
	logrotatePath := filepath.Join(logrotateDir, "phpanel-staff")
	require.NoError(t, os.WriteFile(confPath, []byte("server {}\n"), 0o644))
	require.NoError(t, os.WriteFile(logrotatePath, []byte("legacy\n"), 0o644))
	p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
		WithSuspendedDir(t.TempDir()).
		WithLogrotateDir(logrotateDir)

	_, err := p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "reserved")
	_, err = p.Suspend(context.Background(), tenant)
	require.NoError(t, err)
	assert.NoFileExists(t, logrotatePath)

	_, err = p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.NoFileExists(t, confPath)
	assert.NoFileExists(t, logrotatePath)
}

func TestNginxSuspendUnverifiedAccountOnlyWithdrawsService(t *testing.T) {
	for _, tc := range []struct {
		name     string
		uid, gid int
	}{
		{name: "operatorlogin"}, {name: "serviceacct", uid: 33, gid: 33},
		{name: "staff", uid: 1001, gid: 1001},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configDir, logrotateDir := t.TempDir(), t.TempDir()
			policy := filepath.Join(logrotateDir, "phpanel-"+tc.name)
			require.NoError(t, os.WriteFile(policy, []byte("stale"), 0600))
			mock := &recordingPlatform{webUser: "www-data"}
			p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), mock).
				WithSuspendedDir(t.TempDir()).WithLogrotateDir(logrotateDir)
			_, err := p.Suspend(context.Background(), &provisioner.TenantInfo{
				Username: tc.name, UID: tc.uid, GID: tc.gid, HomeDir: t.TempDir(),
				Domains: []provisioner.DomainInfo{{Name: "example.com"}},
			})
			require.NoError(t, err)
			assert.False(t, mock.addUserToGroupCalled)
			assert.NoFileExists(t, policy)
			conf, err := os.ReadFile(filepath.Join(configDir, "example.com.conf"))
			require.NoError(t, err)
			assert.Contains(t, string(conf), "return 503;")
		})
	}
}
