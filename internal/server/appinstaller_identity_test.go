package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// lookupPlatform answers only LookupUserIDs; any other platform call panics
// on the nil embedded interface, which would expose an unexpected call.
type lookupPlatform struct {
	platform.Platform
	uid, gid int
	err      error
}

func (p lookupPlatform) LookupUserIDs(context.Context, string) (int, int, error) {
	return p.uid, p.gid, p.err
}

// An install runs the tenant's setup script as the tenant (sudo -u) and chowns
// the docroot to the resolved ids. A tenant whose name is reserved, resolves
// to a root or system account, or does not resolve at all on a node must be
// refused before anything is fetched, written, or run.
func TestInstallAppRefusesAccountsThatAreNotTenants(t *testing.T) {
	floor, err := platform.HostTenantIDFloor()
	require.NoError(t, err)

	for _, tc := range []struct {
		name     string
		username string
		plat     platform.Platform
	}{
		{name: "reserved name", username: "www-data"},
		{name: "resolves to a system uid", username: "alice", plat: lookupPlatform{uid: 33, gid: floor.GID}},
		{name: "resolves to a system gid", username: "alice", plat: lookupPlatform{uid: floor.UID, gid: 42}},
		{name: "resolves to root", username: "alice", plat: lookupPlatform{}},
		{name: "does not resolve", username: "alice", plat: lookupPlatform{err: errors.New("unknown user alice")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			homeBase := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(homeBase, tc.username, "public_html"), 0o755))
			tenantStore := seedDesiredState(t, "t1", tc.username)
			appStore, engine, launcher, stop := buildMinimalStore(t)
			defer stop()
			svc := newAppInstallerService(tenantStore, tc.plat, homeBase).withApps(appStore, engine)

			resp, err := svc.InstallApp(context.Background(), &agentv1.InstallAppRequest{
				TenantId: "t1", Slug: "myapp", SiteDomain: "example.com", SiteUrl: "https://example.com",
			})
			require.NoError(t, err)
			st := pollInstallStatus(t, svc, resp.JobId)
			assert.Equal(t, agentv1.InstallJobState_FAILED, st.State)
			assert.Empty(t, launcher.gotTenant, "the setup script must not run")
			assert.NoFileExists(t, filepath.Join(homeBase, tc.username, "public_html", "index.html"))
		})
	}
}

func TestInstallWordPressRefusesAccountsThatAreNotTenants(t *testing.T) {
	for _, tc := range []struct {
		name     string
		username string
		plat     platform.Platform
	}{
		{name: "reserved name", username: "www-data"},
		{name: "resolves to a system account", username: "alice", plat: lookupPlatform{uid: 33, gid: 33}},
		{name: "does not resolve", username: "alice", plat: lookupPlatform{err: errors.New("unknown user alice")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := newAppInstallerService(seedDesiredState(t, "t1", tc.username), tc.plat, t.TempDir())

			_, err := svc.InstallWordPress(context.Background(), &agentv1.InstallWordPressRequest{
				TenantId: "t1", Domain: "example.com",
			})
			require.Error(t, err)
			assert.Equal(t, codes.FailedPrecondition, status.Code(err), err.Error())
		})
	}
}

// recordingSudo puts stub wp and sudo binaries first on PATH. sudo records
// every invocation, so a test can prove no tenant command ran.
func recordingSudo(t *testing.T) (logPath string) {
	t.Helper()
	bin := t.TempDir()
	logPath = filepath.Join(t.TempDir(), "sudo.log")
	for name, body := range map[string]string{
		"wp":   "#!/bin/sh\nexit 0\n",
		"sudo": "#!/bin/sh\necho \"$@\" >> \"" + logPath + "\"\nprintf '[]'\n",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755))
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

// notTenantAccounts are names and lookups that must never become the account
// a tenant command runs as.
func notTenantAccounts(t *testing.T) []struct {
	name     string
	username string
	plat     platform.Platform
} {
	floor, err := platform.HostTenantIDFloor()
	require.NoError(t, err)
	return []struct {
		name     string
		username string
		plat     platform.Platform
	}{
		{name: "reserved name", username: "www-data"},
		{name: "resolves to a system uid", username: "alice", plat: lookupPlatform{uid: 33, gid: floor.GID}},
		{name: "resolves to root", username: "alice", plat: lookupPlatform{}},
		{name: "does not resolve", username: "alice", plat: lookupPlatform{err: errors.New("unknown user alice")}},
	}
}

// UpdateWordPress and WordPressInventory run wp-cli, and so the tenant's
// plugins, as the tenant. They must refuse the same accounts install does
// before wp-cli runs.
func TestWordPressCommandsRefuseAccountsThatAreNotTenants(t *testing.T) {
	rpcs := map[string]func(*appInstallerService) error{
		"update": func(svc *appInstallerService) error {
			_, err := svc.UpdateWordPress(context.Background(), &agentv1.UpdateWordPressRequest{TenantId: "t1"})
			return err
		},
		"inventory": func(svc *appInstallerService) error {
			_, err := svc.WordPressInventory(context.Background(), &agentv1.WordPressInventoryRequest{TenantId: "t1"})
			return err
		},
	}
	for rpcName, call := range rpcs {
		for _, tc := range notTenantAccounts(t) {
			t.Run(rpcName+"/"+tc.name, func(t *testing.T) {
				homeBase := t.TempDir()
				docroot := filepath.Join(homeBase, tc.username, "public_html")
				require.NoError(t, os.MkdirAll(docroot, 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(docroot, "wp-config.php"), []byte("<?php"), 0o640))
				sudoLog := recordingSudo(t)
				svc := newAppInstallerService(seedDesiredState(t, "t1", tc.username), tc.plat, homeBase)

				err := call(svc)
				require.Error(t, err)
				assert.Equal(t, codes.FailedPrecondition, status.Code(err), err.Error())
				assert.NoFileExists(t, sudoLog, "wp-cli must not run")
			})
		}
	}
}

// Every git RPC runs git as the tenant, and a repository's configuration is
// the tenant's to write. The account must pass the same floor as install.
func TestGitServiceRefusesAccountsThatAreNotTenants(t *testing.T) {
	ctx := context.Background()
	rpcs := map[string]func(*gitService) error{
		"create": func(svc *gitService) error {
			_, err := svc.CreateRepository(ctx, &agentv1.CreateRepositoryRequest{TenantId: "t1", RepoPath: "repositories/site"})
			return err
		},
		"list": func(svc *gitService) error {
			_, err := svc.ListRepositories(ctx, &agentv1.ListRepositoriesRequest{TenantId: "t1", RepoPaths: []string{"repositories/site"}})
			return err
		},
		"pull": func(svc *gitService) error {
			_, err := svc.PullRepository(ctx, &agentv1.PullRepositoryRequest{TenantId: "t1", RepoPath: "repositories/site"})
			return err
		},
		"deploy": func(svc *gitService) error {
			_, err := svc.DeployRepository(ctx, &agentv1.DeployRepositoryRequest{TenantId: "t1", RepoPath: "repositories/site", DeployPath: "public_html"})
			return err
		},
	}
	for rpcName, call := range rpcs {
		for _, tc := range notTenantAccounts(t) {
			t.Run(rpcName+"/"+tc.name, func(t *testing.T) {
				homeBase := t.TempDir()
				require.NoError(t, os.MkdirAll(filepath.Join(homeBase, tc.username, "repositories", "site", ".git"), 0o755))
				sudoLog := recordingSudo(t)
				svc := newGitService(seedDesiredState(t, "t1", tc.username), tc.plat, homeBase)

				err := call(svc)
				require.Error(t, err)
				assert.Equal(t, codes.FailedPrecondition, status.Code(err), err.Error())
				assert.NoFileExists(t, sudoLog, "git must not run")
			})
		}
	}
}
