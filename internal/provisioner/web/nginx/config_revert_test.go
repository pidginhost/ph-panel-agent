package nginx_test

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
)

// poisonedNginx is a Debian platform whose nginx -t fails while any file
// below dirs contains marker, the way a real nginx rejects one bad vhost
// for the whole node.
func poisonedNginx(t *testing.T, marker string, dirs ...string) (platform.Platform, func(string) int) {
	t.Helper()
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("getent", func(args []string) (platform.CmdResult, error) {
		return platform.CmdResult{Stdout: args[len(args)-1] + ":x:1001:"}, nil
	})
	exec.Register("usermod", platform.CmdResult{}, nil)
	exec.Register("systemctl", platform.CmdResult{}, nil)
	exec.RegisterFunc("nginx", func([]string) (platform.CmdResult, error) {
		for _, dir := range dirs {
			var bad string
			require.NoError(t, filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
				if err != nil || entry.IsDir() {
					return err
				}
				data, err := os.ReadFile(path)
				if err == nil && bytes.Contains(data, []byte(marker)) {
					bad = path
				}
				return err
			}))
			if bad != "" {
				return platform.CmdResult{ExitCode: 1, Stderr: "nginx: [emerg] rejected " + bad}, nil
			}
		}
		return platform.CmdResult{}, nil
	})
	calls := func(command string) int {
		n := 0
		for _, rec := range exec.History() {
			if rec.Command == command {
				n++
			}
		}
		return n
	}
	return platform.NewDebianProvider("debian", "13", exec), calls
}

// TestProvisionRevertsConfigNginxRejects proves one tenant's rejected vhost
// no longer blocks the node: the previous files come back before the pass
// returns, other tenants keep provisioning, and the pending reload is what it
// was before the failed pass.
func TestProvisionRevertsConfigNginxRejects(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "sites-enabled")
	confD := filepath.Join(root, "conf.d")
	require.NoError(t, os.MkdirAll(configDir, 0o755))
	plat, calls := poisonedNginx(t, "rejected.example", configDir, confD)
	p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), plat).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	tenant := func(name, domain string, aliases ...string) *provisioner.TenantInfo {
		return &provisioner.TenantInfo{
			Username: name, HomeDir: t.TempDir(), UID: 1001, GID: testTenantGID(),
			Domains: []provisioner.DomainInfo{{Name: domain, Aliases: aliases}},
		}
	}
	ctx := context.Background()

	alice := tenant("alice", "alice.example")
	_, err := p.Provision(ctx, alice)
	require.NoError(t, err)
	require.Equal(t, 1, calls("systemctl"))
	aliceConf := filepath.Join(configDir, "alice.example.conf")
	converged, err := os.ReadFile(aliceConf)
	require.NoError(t, err)

	// A rejected change to an existing vhost restores its previous bytes.
	alice.Domains[0].Aliases = []string{"rejected.example"}
	_, err = p.Provision(ctx, alice)
	require.ErrorContains(t, err, "rejected")
	current, err := os.ReadFile(aliceConf)
	require.NoError(t, err)
	assert.Equal(t, string(converged), string(current))

	// A rejected new tenant leaves none of its nginx config behind.
	bob := tenant("bob", "rejected.example")
	_, err = p.Provision(ctx, bob)
	require.ErrorContains(t, err, "rejected")
	assert.NoFileExists(t, filepath.Join(configDir, "rejected.example.conf"))
	assert.NoFileExists(t, filepath.Join(confD, "phpanel-zone-bob.conf"))

	// Another tenant still provisions and reloads.
	_, err = p.Provision(ctx, tenant("carol", "carol.example"))
	require.NoError(t, err)
	assert.FileExists(t, filepath.Join(configDir, "carol.example.conf"))
	assert.Equal(t, 2, calls("systemctl"))

	// The reverted passes left nothing pending: a converged pass is a no-op.
	alice.Domains[0].Aliases = nil
	result, err := p.Provision(ctx, alice)
	require.NoError(t, err)
	assert.Zero(t, result.Changed)
	assert.Equal(t, 2, calls("systemctl"))
}

// TestProvisionKeepsChangeWhenNodeConfigWasAlreadyInvalid proves a pass does
// not revert a change that could not have broken nginx -t: with several bad
// vhosts on disk, each fix must land for the node to recover.
func TestProvisionKeepsChangeWhenNodeConfigWasAlreadyInvalid(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "sites-enabled")
	require.NoError(t, os.MkdirAll(configDir, 0o755))
	plat, calls := poisonedNginx(t, "rejected.example", configDir)
	p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), plat).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	legacy := filepath.Join(configDir, "legacy.example.conf")
	require.NoError(t, os.WriteFile(legacy, []byte("server_name rejected.example;\n"), 0o644))

	dave := &provisioner.TenantInfo{
		Username: "dave", HomeDir: t.TempDir(), UID: 1001, GID: testTenantGID(),
		Domains: []provisioner.DomainInfo{{Name: "dave.example"}},
	}
	_, err := p.Provision(context.Background(), dave)
	require.ErrorContains(t, err, "also fails validation")
	assert.FileExists(t, filepath.Join(configDir, "dave.example.conf"))
	assert.Zero(t, calls("systemctl"))

	require.NoError(t, os.Remove(legacy))
	result, err := p.Provision(context.Background(), dave)
	require.NoError(t, err)
	assert.Zero(t, result.Changed, "the kept change is already on disk")
	assert.Equal(t, 1, calls("systemctl"), "the kept change is still pending a reload")
}

// TestEnsureServerNamesHash proves the http-level hash setting is installed
// when nginx accepts it, comes back out when it is what nginx rejects (an
// operator already sets the directive), and stays when the node's config
// was already invalid without it.
func TestEnsureServerNamesHash(t *testing.T) {
	for _, tt := range []struct {
		name     string
		rejected func(hashFile bool) bool
		wantErr  string
		wantFile bool
	}{
		{"accepted", func(bool) bool { return false }, "", true},
		{"operator duplicate", func(hashFile bool) bool { return hashFile }, "duplicate", false},
		{"already invalid", func(bool) bool { return true }, "also fails validation", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			confDir := t.TempDir()
			path := filepath.Join(confDir, nginx.ServerNamesHashFile)
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("nginx", func([]string) (platform.CmdResult, error) {
				_, err := os.Stat(path)
				if tt.rejected(err == nil) {
					return platform.CmdResult{ExitCode: 1, Stderr: `"server_names_hash_bucket_size" directive is duplicate`}, nil
				}
				return platform.CmdResult{}, nil
			})
			err := nginx.EnsureServerNamesHash(context.Background(), platform.NewDebianProvider("debian", "13", exec), confDir)
			if tt.wantErr == "" {
				require.NoError(t, err)
				data, readErr := os.ReadFile(path)
				require.NoError(t, readErr)
				assert.Contains(t, string(data), "server_names_hash_bucket_size 512;")
			} else {
				require.ErrorContains(t, err, tt.wantErr)
			}
			if tt.wantFile {
				assert.FileExists(t, path)
			} else {
				assert.NoFileExists(t, path)
			}
		})
	}
}

// A suspended tenant's Domain or Subdomain DELETE reaches web only as a
// suspend pass. It must withdraw the dropped vhosts and their WAF rules the
// way Provision does, in the same recorded change, so a removal nginx
// rejects comes back and a later pass removes it.
func TestSuspendRemovesDroppedVhosts(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "sites-enabled")
	modsecDir := filepath.Join(root, "modsec")
	require.NoError(t, os.MkdirAll(configDir, 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(modsecDir, "domains"), 0o755))
	dropped := map[string]string{
		filepath.Join(configDir, "gone.example.conf"):                 "server_name gone.example;\n",
		filepath.Join(configDir, "blog.gone.example.conf"):            "server_name blog.gone.example;\n",
		filepath.Join(modsecDir, "domains", "gone.example.conf"):      "SecRuleEngine On\n",
		filepath.Join(modsecDir, "domains", "blog.gone.example.conf"): "SecRuleEngine On\n",
	}
	for path, content := range dropped {
		require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	}
	goneVhost := filepath.Join(configDir, "gone.example.conf")

	rejectRemoval := true
	exec := platform.NewMockExecutor()
	exec.Register("systemctl", platform.CmdResult{}, nil)
	exec.RegisterFunc("nginx", func([]string) (platform.CmdResult, error) {
		if _, err := os.Stat(goneVhost); rejectRemoval && os.IsNotExist(err) {
			return platform.CmdResult{ExitCode: 1, Stderr: "config rejected after vhost removal"}, nil
		}
		return platform.CmdResult{}, nil
	})
	p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), platform.NewDebianProvider("debian", "13", exec)).
		WithModsecDir(modsecDir).WithSuspendedDir(t.TempDir()).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	tenant := &provisioner.TenantInfo{
		Username: "carol", HomeDir: t.TempDir(),
		Domains:           []provisioner.DomainInfo{{Name: "kept.example"}},
		RemovedDomains:    []provisioner.DomainInfo{{Name: "gone.example"}},
		RemovedSubdomains: []provisioner.SubdomainInfo{{Name: "blog.gone.example"}},
	}

	_, err := p.Suspend(context.Background(), tenant)
	require.ErrorContains(t, err, "rejected")
	for path, content := range dropped {
		data, readErr := os.ReadFile(path)
		require.NoError(t, readErr, "a rejected removal must restore %s", path)
		assert.Equal(t, content, string(data))
	}

	rejectRemoval = false
	_, err = p.Suspend(context.Background(), tenant)
	require.NoError(t, err)
	for path := range dropped {
		assert.NoFileExists(t, path)
	}
	kept, err := os.ReadFile(filepath.Join(configDir, "kept.example.conf"))
	require.NoError(t, err)
	assert.Contains(t, string(kept), "return 503;")
}
