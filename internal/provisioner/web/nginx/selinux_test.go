package nginx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

func TestProvisionAppliesRHELSELinuxContextsBeforeReload(t *testing.T) {
	configDir := t.TempDir()
	homeDir := t.TempDir()
	docRoot := filepath.Join(homeDir, "public_html")
	require.NoError(t, os.MkdirAll(docRoot, 0755))

	var trace []string
	restore := stubSELinuxCommandOutput(t, recordSELinuxCommands(&trace))
	defer restore()

	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  homeDir,
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
		Domains: []provisioner.DomainInfo{
			{
				Name:         "example.com",
				DocumentRoot: docRoot,
				ErrorPages:   []provisioner.ErrorPageInfo{{StatusCode: 404, Content: "<h1>gone</h1>"}},
			},
		},
	}
	plat := &selinuxTestPlatform{id: "rhel", webUser: "nginx", trace: &trace}
	domlogsDir := filepath.Join(t.TempDir(), "domlogs")
	p := NewProvisioner(configDir, "/run/phpanel", t.TempDir(), plat).
		WithLogrotateDir(t.TempDir()).
		WithDomlogsDir(domlogsDir)
	p.checkIDs = (platform.TenantIDFloor{UID: 1000, GID: selinuxTestTenantGID()}).Check
	errorPageDir, err := p.errorPageDir(tenant, "example.com")
	require.NoError(t, err)

	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	assert.Equal(t, []string{
		"chcon -h -R -P -t httpd_log_t " + filepath.Join(domlogsDir, "alice"),
		"chcon -h -R -P -t httpd_sys_content_t /proc/self/fd/3/. [fd3 " + docRoot + "]",
		"chcon -h -R -P -t httpd_sys_content_t " + errorPageDir,
		"validate:nginx",
		"reload:nginx",
	}, trace)
}

func TestProvisionSkipsSELinuxContextsOutsideRHEL(t *testing.T) {
	configDir := t.TempDir()
	homeDir := t.TempDir()
	docRoot := filepath.Join(homeDir, "public_html")
	require.NoError(t, os.MkdirAll(docRoot, 0755))

	var calls []string
	restore := stubSELinuxCommandOutput(t, recordSELinuxCommands(&calls))
	defer restore()

	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  homeDir,
		Domains: []provisioner.DomainInfo{
			{Name: "example.com", DocumentRoot: docRoot},
		},
	}
	p := NewProvisioner(configDir, "/run/phpanel", t.TempDir(), &selinuxTestPlatform{id: "debian", webUser: "www-data"}).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	p.checkIDs = (platform.TenantIDFloor{UID: 1000, GID: selinuxTestTenantGID()}).Check

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	assert.Empty(t, calls)
}

func TestApplyRHELSELinuxContextsPropagatesChconFailure(t *testing.T) {
	homeDir := t.TempDir()
	logDir := filepath.Join(homeDir, "logs")
	require.NoError(t, os.MkdirAll(logDir, 0755))

	restore := stubSELinuxCommandOutput(t, func(context.Context, []*os.File, string, ...string) ([]byte, error) {
		return []byte("denied"), errors.New("failed")
	})
	defer restore()

	p := NewProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), &selinuxTestPlatform{id: "rhel", webUser: "nginx"}).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	err := p.applyRHELSELinuxContexts(context.Background(), &provisioner.TenantInfo{Username: "alice", HomeDir: homeDir}, logDir)
	require.ErrorContains(t, err, "chcon httpd_log_t")
	require.ErrorContains(t, err, "denied")
}

func stubSELinuxCommandOutput(t *testing.T, fn func(context.Context, []*os.File, string, ...string) ([]byte, error)) func() {
	t.Helper()
	old := selinuxCommandOutput
	selinuxCommandOutput = fn
	return func() {
		selinuxCommandOutput = old
	}
}

// recordSELinuxCommands records each command line; a descriptor handed to the
// child is recorded as "[fd3 <path it was opened as>]".
func recordSELinuxCommands(trace *[]string) func(context.Context, []*os.File, string, ...string) ([]byte, error) {
	return func(_ context.Context, extra []*os.File, name string, args ...string) ([]byte, error) {
		line := strings.Join(append([]string{name}, args...), " ")
		for i, f := range extra {
			line += fmt.Sprintf(" [fd%d %s]", 3+i, f.Name())
		}
		*trace = append(*trace, line)
		return nil, nil
	}
}

// TestApplyRHELSELinuxContextsPinsTenantDocumentRoots proves chcon relabels
// the tenant document roots through descriptors the agent opened without
// following links, never by path: a document root the tenant swaps for a
// link after that open is still labelled where it was checked, not at the
// link's target.
func TestApplyRHELSELinuxContextsPinsTenantDocumentRoots(t *testing.T) {
	homeDir := t.TempDir()
	outside := t.TempDir()
	logDir := t.TempDir()
	domainRoot := filepath.Join(homeDir, "sites", "shop")
	subRoot := filepath.Join(homeDir, "blog")
	require.NoError(t, os.MkdirAll(domainRoot, 0o755))
	require.NoError(t, os.MkdirAll(subRoot, 0o755))

	type call struct {
		args  []string
		dir   string
		match bool
	}
	var calls []call
	var handed []*os.File
	restore := stubSELinuxCommandOutput(t, func(_ context.Context, extra []*os.File, name string, args ...string) ([]byte, error) {
		require.Equal(t, "chcon", name)
		c := call{args: args}
		if len(extra) > 0 {
			require.Len(t, extra, 1)
			handed = append(handed, extra[0])
			c.dir = extra[0].Name()
			// The tenant swaps the directory for a link to outside the home
			// after the agent opened it.
			moved := c.dir + ".moved"
			require.NoError(t, os.Rename(c.dir, moved))
			require.NoError(t, os.Symlink(outside, c.dir))
			got, err := extra[0].Stat()
			require.NoError(t, err)
			want, err := os.Stat(moved)
			require.NoError(t, err)
			target, err := os.Stat(c.dir)
			require.NoError(t, err)
			c.match = os.SameFile(want, got) && !os.SameFile(target, got)
		}
		calls = append(calls, c)
		return nil, nil
	})
	defer restore()

	tenant := &provisioner.TenantInfo{
		Username:   "alice",
		HomeDir:    homeDir,
		Domains:    []provisioner.DomainInfo{{Name: "shop.example", DocumentRoot: "sites/shop"}},
		Subdomains: []provisioner.SubdomainInfo{{Name: "blog.shop.example", DocumentRoot: subRoot}},
	}
	p := NewProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), &selinuxTestPlatform{id: "rhel", webUser: "nginx"}).WithDomlogsDir(t.TempDir())
	require.NoError(t, p.applyRHELSELinuxContexts(context.Background(), tenant, logDir))

	require.Len(t, calls, 3)
	assert.Equal(t, []string{"-h", "-R", "-P", "-t", "httpd_log_t", logDir}, calls[0].args)
	assert.Empty(t, calls[0].dir, "the agent-owned log dir is labelled by path")
	for i, want := range []string{domainRoot, subRoot} {
		c := calls[i+1]
		assert.Equal(t, []string{"-h", "-R", "-P", "-t", "httpd_sys_content_t", "/proc/self/fd/3/."}, c.args)
		assert.Equal(t, want, c.dir)
		assert.True(t, c.match, "descriptor for %s must name the directory the agent opened", want)
	}
	for _, f := range handed {
		_, err := f.Stat()
		assert.ErrorIs(t, err, os.ErrClosed, "descriptor handed to chcon must be closed afterwards")
	}
}

// TestProvisionRefusesSymlinkedDocumentRootBeforeRelabel proves a document
// root reached through a link at any component below the tenant home is
// refused before any chcon runs, so the recursive relabel can never be
// redirected outside the home.
func TestProvisionRefusesSymlinkedDocumentRootBeforeRelabel(t *testing.T) {
	tests := []struct {
		name  string
		plant func(t *testing.T, homeDir, outside string)
		sub   bool
		root  string
	}{
		{
			name: "intermediate component",
			root: "sites/public_html",
			plant: func(t *testing.T, homeDir, outside string) {
				require.NoError(t, os.Mkdir(filepath.Join(outside, "public_html"), 0o755))
				require.NoError(t, os.Symlink(outside, filepath.Join(homeDir, "sites")))
			},
		},
		{
			name: "document root itself",
			root: "public_html",
			plant: func(t *testing.T, homeDir, outside string) {
				require.NoError(t, os.Symlink(outside, filepath.Join(homeDir, "public_html")))
			},
		},
		{
			name: "subdomain document root",
			root: "blog",
			sub:  true,
			plant: func(t *testing.T, homeDir, outside string) {
				require.NoError(t, os.Symlink(outside, filepath.Join(homeDir, "blog")))
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			homeDir := t.TempDir()
			outside := t.TempDir()
			tt.plant(t, homeDir, outside)

			var trace []string
			restore := stubSELinuxCommandOutput(t, recordSELinuxCommands(&trace))
			defer restore()

			tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: homeDir}
			if tt.sub {
				require.NoError(t, os.Mkdir(filepath.Join(homeDir, "public_html"), 0o755))
				tenant.Domains = []provisioner.DomainInfo{{Name: "example.com"}}
				tenant.Subdomains = []provisioner.SubdomainInfo{{Name: "blog.example.com", DocumentRoot: tt.root}}
			} else {
				tenant.Domains = []provisioner.DomainInfo{{Name: "example.com", DocumentRoot: tt.root}}
			}
			plat := &selinuxTestPlatform{id: "rhel", webUser: "nginx", trace: &trace}
			p := NewProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), plat).
				WithLogrotateDir(t.TempDir()).
				WithDomlogsDir(t.TempDir())
			p.checkIDs = (platform.TenantIDFloor{UID: 1000, GID: selinuxTestTenantGID()}).Check

			_, err := p.Provision(context.Background(), tenant)
			require.ErrorIs(t, err, tenantfs.ErrSymlink)
			assert.Empty(t, trace, "no chcon, validate or reload may run once a document root is refused")
		})
	}
}

func TestApplyRHELSELinuxContextsSkipsMissingDocumentRoots(t *testing.T) {
	homeDir := t.TempDir()
	logDir := t.TempDir()
	var trace []string
	restore := stubSELinuxCommandOutput(t, recordSELinuxCommands(&trace))
	defer restore()

	tenant := &provisioner.TenantInfo{
		Username:   "alice",
		HomeDir:    homeDir,
		Domains:    []provisioner.DomainInfo{{Name: "example.com", DocumentRoot: "sites/example"}},
		Subdomains: []provisioner.SubdomainInfo{{Name: "blog.example.com", DocumentRoot: "blog"}},
	}
	p := NewProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), &selinuxTestPlatform{id: "rhel", webUser: "nginx"}).WithDomlogsDir(t.TempDir())
	require.NoError(t, p.applyRHELSELinuxContexts(context.Background(), tenant, logDir))
	assert.Equal(t, []string{"chcon -h -R -P -t httpd_log_t " + logDir}, trace)
}

type selinuxTestPlatform struct {
	id      string
	webUser string
	actions []string
	trace   *[]string
}

func (p *selinuxTestPlatform) ID() string                                       { return p.id }
func (p *selinuxTestPlatform) String() string                                   { return p.id + "-test" }
func (p *selinuxTestPlatform) InstallPackages(context.Context, ...string) error { return nil }
func (p *selinuxTestPlatform) RemovePackages(context.Context, ...string) error  { return nil }
func (p *selinuxTestPlatform) InstallPackageVersion(context.Context, string, string) error {
	return nil
}
func (p *selinuxTestPlatform) ServiceStart(context.Context, string) error { return nil }
func (p *selinuxTestPlatform) ServiceStop(context.Context, string) error  { return nil }
func (p *selinuxTestPlatform) ServiceReload(_ context.Context, name string) error {
	p.record("reload:" + name)
	return nil
}
func (p *selinuxTestPlatform) ServiceEnable(context.Context, string) error  { return nil }
func (p *selinuxTestPlatform) ConfigPath(service string) string             { return "/etc/" + service }
func (p *selinuxTestPlatform) LoadMACProfile(context.Context, []byte) error { return nil }
func (p *selinuxTestPlatform) ValidateServiceConfig(_ context.Context, name string) error {
	p.record("validate:" + name)
	return nil
}
func (p *selinuxTestPlatform) CreateUser(context.Context, string, string, int, int) error {
	return nil
}
func (p *selinuxTestPlatform) DeleteUser(context.Context, string) error { return nil }
func (p *selinuxTestPlatform) LockUser(context.Context, string) error   { return nil }
func (p *selinuxTestPlatform) UnlockUser(context.Context, string) error { return nil }
func (p *selinuxTestPlatform) UserExists(context.Context, string) bool  { return true }

// LookupUserIDs reports a group the test process can assign, so the
// provisioner can set the tenant log dir group without root.
func (p *selinuxTestPlatform) LookupUserIDs(context.Context, string) (int, int, error) {
	return 1001, selinuxTestTenantGID(), nil
}

// selinuxTestTenantGID returns a non-root group the test process may give a
// directory it owns: its own group, or a tenant-like gid when the suite runs
// as root (Linux containers), since a root group is never a tenant group.
func selinuxTestTenantGID() int {
	if gid := os.Getgid(); gid != 0 {
		return gid
	}
	return 1001
}
func (p *selinuxTestPlatform) AddNftablesRule(context.Context, int) (bool, error)   { return false, nil }
func (p *selinuxTestPlatform) RemoveNftablesRule(context.Context, int) error        { return nil }
func (p *selinuxTestPlatform) AddUserToGroup(context.Context, string, string) error { return nil }
func (p *selinuxTestPlatform) WebServerUser() string                                { return p.webUser }

func (p *selinuxTestPlatform) record(action string) {
	if p.trace != nil {
		*p.trace = append(*p.trace, action)
		return
	}
	p.actions = append(p.actions, action)
}

func TestDocumentRootOpenerEdgeCases(t *testing.T) {
	t.Run("home itself is refused", func(t *testing.T) {
		homeDir := t.TempDir()
		opener := &documentRootOpener{homeDir: homeDir}
		defer func() { require.NoError(t, opener.close()) }()
		file, err := opener.open(homeDir)
		require.ErrorIs(t, err, provisioner.ErrUnsafeDocumentRoot)
		assert.Nil(t, file)
	})
	t.Run("missing home has no document roots", func(t *testing.T) {
		homeDir := filepath.Join(t.TempDir(), "gone")
		opener := &documentRootOpener{homeDir: homeDir}
		defer func() { require.NoError(t, opener.close()) }()
		for _, root := range []string{"public_html", "sites/shop"} {
			file, err := opener.open(filepath.Join(homeDir, root))
			require.NoError(t, err)
			assert.Nil(t, file)
		}
	})
	t.Run("document root that is a file is an error", func(t *testing.T) {
		homeDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(homeDir, "public_html"), nil, 0o600))
		opener := &documentRootOpener{homeDir: homeDir}
		defer func() { require.NoError(t, opener.close()) }()
		file, err := opener.open(filepath.Join(homeDir, "public_html"))
		require.Error(t, err)
		assert.NotErrorIs(t, err, tenantfs.ErrSymlink)
		assert.Nil(t, file)
	})
}
