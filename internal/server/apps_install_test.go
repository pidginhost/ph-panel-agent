package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/apps"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// buildTGZ creates a gzip'd tar containing the given name→body entries.
// Returns the raw bytes and the hex SHA-256 of those bytes.
func buildTGZ(t *testing.T, files map[string]string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, body := range files {
		hdr := &tar.Header{Name: name, Mode: 0644, Size: int64(len(body))}
		require.NoError(t, tw.WriteHeader(hdr))
		_, err := tw.Write([]byte(body))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

// installFakeLauncher is a test double for apps.Launcher that records its args.
type installFakeLauncher struct {
	gotTenant string
	gotCwd    string
	gotScript string
	gotEnv    []string
	err       error // if non-nil, RunScript returns this error
}

func (f *installFakeLauncher) RunScript(_ context.Context, tenant tenantcmd.Tenant, cwd, script string, env []string) (string, error) {
	f.gotTenant, f.gotCwd, f.gotScript, f.gotEnv = tenant.Username(), cwd, script, env
	if f.err != nil {
		return "", f.err
	}
	return "ok", nil
}

// seedDesiredState opens a bbolt state store and saves a DesiredState with one
// tenant. Returns the store (caller must Close via t.Cleanup).
func seedDesiredState(t *testing.T, tenantID, username string) *state.Store {
	t.Helper()
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: tenantID, Username: username}},
	}))
	return store
}

// pollInstallStatus polls InstallAppStatus until the job leaves RUNNING state
// (or deadline exceeds). Returns the final status response.
func pollInstallStatus(t *testing.T, svc *appInstallerService, jobID string) *agentv1.InstallAppStatusResponse {
	t.Helper()
	var resp *agentv1.InstallAppStatusResponse
	require.Eventually(t, func() bool {
		var err error
		resp, err = svc.InstallAppStatus(context.Background(), &agentv1.InstallAppStatusRequest{
			JobId: jobID,
		})
		if err != nil {
			return false
		}
		return resp.GetFound() && resp.GetState() != agentv1.InstallJobState_RUNNING
	}, 10*time.Second, 50*time.Millisecond, "job %s must reach a terminal state", jobID)
	return resp
}

func TestInstallApp_HappyPath(t *testing.T) {
	// 1. Build a tiny tarball (strip_components=1 so the archive has a "myapp/" prefix).
	tgzBody, tgzSum := buildTGZ(t, map[string]string{
		"myapp/index.html": "<html>hello</html>",
	})

	// 2. Serve it via an httptest server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(tgzBody)
	}))
	defer srv.Close()

	// 3. Seed an apps.Store with a manifest whose fetch.url points at the test server.
	storeDir := t.TempDir()
	store := apps.NewStore(storeDir)
	manifestJSON := `{
		"slug": "myapp",
		"name": "My App",
		"version": "1.2.3",
		"fetch": {
			"url": "` + srv.URL + `/myapp.tar.gz",
			"sha256": "` + tgzSum + `",
			"strip_components": 1
		},
		"inputs": [],
		"setup": "echo installed",
		"success": {
			"installed_marker": "index.html",
			"url_template": "{{ site.url }}/welcome"
		}
	}`
	m, err := apps.ParseManifest([]byte(manifestJSON))
	require.NoError(t, err)
	require.NoError(t, store.Save([]apps.Manifest{m}))

	// 4. Build an Engine with a fake launcher.
	launcher := &installFakeLauncher{}
	engine := &apps.Engine{
		HTTP:     srv.Client(),
		CacheDir: t.TempDir(),
		Launcher: launcher,
	}

	// 5. Build an appInstallerService with the store and engine wired in.
	homeBase := t.TempDir()
	username := "alice"
	homeDir := filepath.Join(homeBase, username)
	require.NoError(t, os.MkdirAll(homeDir, 0755))

	docroot := filepath.Join(homeDir, "public_html")
	require.NoError(t, os.MkdirAll(docroot, 0755))

	tenantStore := seedDesiredState(t, "t1", username)
	svc := newAppInstallerService(tenantStore, nil, homeBase).withApps(store, engine)

	// 6. Call InstallApp — returns job_id immediately.
	resp, err := svc.InstallApp(context.Background(), &agentv1.InstallAppRequest{
		TenantId:     "t1",
		Username:     username,
		Slug:         "myapp",
		Version:      "1.2.3",
		DocumentRoot: docroot,
		SiteDomain:   "example.com",
		SiteUrl:      "https://example.com",
		Inputs:       map[string]string{"lang": "en"},
		Db:           map[string]string{"name": "mydb"},
		Sizing:       map[string]string{"mem": "256M"},
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.NotEmpty(t, resp.JobId, "InstallApp must return a non-empty job_id")

	// 7. Poll until done.
	status := pollInstallStatus(t, svc, resp.JobId)
	assert.True(t, status.Found)
	assert.Equal(t, agentv1.InstallJobState_SUCCEEDED, status.State, "job must SUCCEED: %s", status.Message)
	assert.False(t, status.AlreadyInstalled)
	assert.Equal(t, "https://example.com/welcome", status.Url)

	// 8. Assert the launcher saw the right tenant username and docroot.
	assert.Equal(t, username, launcher.gotTenant)
	assert.Equal(t, docroot, launcher.gotCwd)

	// 9. Assert the archive was extracted into docroot.
	assert.FileExists(t, filepath.Join(docroot, "index.html"))
}

func TestInstallApp_UnknownSlugReturnsFailure(t *testing.T) {
	storeDir := t.TempDir()
	store := apps.NewStore(storeDir)
	// Store is empty — no manifests saved.

	launcher := &installFakeLauncher{}
	engine := &apps.Engine{
		HTTP:     http.DefaultClient,
		CacheDir: t.TempDir(),
		Launcher: launcher,
	}

	homeBase := t.TempDir()
	username := "bob"
	homeDir := filepath.Join(homeBase, username)
	require.NoError(t, os.MkdirAll(homeDir, 0755))
	docroot := filepath.Join(homeDir, "public_html")
	require.NoError(t, os.MkdirAll(docroot, 0755))

	tenantStore := seedDesiredState(t, "t2", username)
	svc := newAppInstallerService(tenantStore, nil, homeBase).withApps(store, engine)

	resp, err := svc.InstallApp(context.Background(), &agentv1.InstallAppRequest{
		TenantId:     "t2",
		Username:     username,
		Slug:         "no-such-app",
		DocumentRoot: docroot,
	})
	require.NoError(t, err) // gRPC error must be nil — failure is in the job status
	require.NotNil(t, resp)
	assert.NotEmpty(t, resp.JobId, "even for business failures, a job_id must be returned")

	// Poll until the job reaches a terminal state.
	st := pollInstallStatus(t, svc, resp.JobId)
	assert.True(t, st.Found)
	assert.Equal(t, agentv1.InstallJobState_FAILED, st.State)
	assert.Contains(t, st.Message, "not found")
}

func TestInstallApp_NilStoreOrEngineReturnsFailedPrecondition(t *testing.T) {
	homeBase := t.TempDir()
	svc := newAppInstallerService(nil, nil, homeBase)
	// Neither store nor engine are set.

	_, err := svc.InstallApp(context.Background(), &agentv1.InstallAppRequest{
		TenantId:     "t3",
		Username:     "charlie",
		Slug:         "myapp",
		DocumentRoot: filepath.Join(homeBase, "charlie", "public_html"),
	})
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
}

func TestInstallApp_DocRootEscapeRejected(t *testing.T) {
	storeDir := t.TempDir()
	store := apps.NewStore(storeDir)

	// We won't actually install — just need something in the store to get past the load step.
	// But the docroot check runs before the engine, so even a missing slug would trigger that
	// first. We actually need the load to succeed to reach the confinement check.
	// Alternatively, we can check the order: slug-load happens first per spec, so use an
	// existing slug. Build a minimal manifest to seed the store.
	tgzBody, tgzSum := buildTGZ(t, map[string]string{"myapp/x": "y"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(tgzBody)
	}))
	defer srv.Close()

	m, err := apps.ParseManifest([]byte(`{
		"slug":"myapp","name":"My App","version":"1.0",
		"fetch":{"url":"` + srv.URL + `","sha256":"` + tgzSum + `","strip_components":1},
		"inputs":[],"setup":"true","success":{}
	}`))
	require.NoError(t, err)
	require.NoError(t, store.Save([]apps.Manifest{m}))

	launcher := &installFakeLauncher{}
	engine := &apps.Engine{HTTP: srv.Client(), CacheDir: t.TempDir(), Launcher: launcher}

	homeBase := t.TempDir()
	username := "dave"
	require.NoError(t, os.MkdirAll(filepath.Join(homeBase, username), 0755))

	tenantStore := seedDesiredState(t, "t4", username)
	svc := newAppInstallerService(tenantStore, nil, homeBase).withApps(store, engine)

	// Provide a document_root that escapes the tenant home via path traversal.
	// Use string concatenation so the literal ".." reaches the handler's filepath.Clean guard.
	badRoot := homeBase + "/" + username + "/../../../etc/evil"
	resp, err := svc.InstallApp(context.Background(), &agentv1.InstallAppRequest{
		TenantId:     "t4",
		Username:     username,
		Slug:         "myapp",
		DocumentRoot: badRoot,
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.NotEmpty(t, resp.JobId)

	// The job must fail with an "escapes" message.
	st := pollInstallStatus(t, svc, resp.JobId)
	assert.True(t, st.Found)
	assert.Equal(t, agentv1.InstallJobState_FAILED, st.State)
	assert.Contains(t, st.Message, "escapes")
}

func TestInstallApp_UsesProvisionedUsernameNotRequestUsername(t *testing.T) {
	// Tenant "t-sec" is provisioned as "alice".
	realUsername := "alice"
	store := seedDesiredState(t, "t-sec", realUsername)

	tgzBody, tgzSum := buildTGZ(t, map[string]string{
		"myapp/index.html": "<html>ok</html>",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(tgzBody)
	}))
	defer srv.Close()

	appStoreDir := t.TempDir()
	appStore := apps.NewStore(appStoreDir)
	m, err := apps.ParseManifest([]byte(`{
		"slug":"myapp","name":"My App","version":"1.0",
		"fetch":{"url":"` + srv.URL + `/myapp.tar.gz","sha256":"` + tgzSum + `","strip_components":1},
		"inputs":[],"setup":"echo done","success":{"installed_marker":"index.html","url_template":"{{ site.url }}/"}
	}`))
	require.NoError(t, err)
	require.NoError(t, appStore.Save([]apps.Manifest{m}))

	launcher := &installFakeLauncher{}
	engine := &apps.Engine{HTTP: srv.Client(), CacheDir: t.TempDir(), Launcher: launcher}

	homeBase := t.TempDir()
	// Create the real tenant home (alice's home).
	homeDir := filepath.Join(homeBase, realUsername)
	require.NoError(t, os.MkdirAll(homeDir, 0755))
	docroot := filepath.Join(homeDir, "public_html")
	require.NoError(t, os.MkdirAll(docroot, 0755))

	svc := newAppInstallerService(store, nil, homeBase).withApps(appStore, engine)

	// The request carries a bogus traversal username — the handler must IGNORE it
	// and use the provisioned "alice".
	resp, err := svc.InstallApp(context.Background(), &agentv1.InstallAppRequest{
		TenantId:     "t-sec",
		Username:     "../../etc", // MUST be ignored
		Slug:         "myapp",
		DocumentRoot: docroot, // absolute path under alice's home
		SiteDomain:   "example.com",
		SiteUrl:      "https://example.com",
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.NotEmpty(t, resp.JobId)

	// Install must succeed using the provisioned username.
	st := pollInstallStatus(t, svc, resp.JobId)
	assert.True(t, st.Found)
	assert.Equal(t, agentv1.InstallJobState_SUCCEEDED, st.State, "install must succeed with provisioned username: %s", st.Message)

	// The launcher must have received the provisioned username, NOT the traversal string.
	assert.Equal(t, realUsername, launcher.gotTenant, "launcher must see the provisioned username")
	// The extracted file must be under alice's docroot, not under /etc.
	assert.FileExists(t, filepath.Join(docroot, "index.html"))
}

func TestInstallApp_UnknownTenantIDReturnsFailure(t *testing.T) {
	store := seedDesiredState(t, "real-tenant", "alice")

	appStoreDir := t.TempDir()
	appStore := apps.NewStore(appStoreDir)
	// We need a slug in the store to get past the manifest-load step.
	tgzBody, tgzSum := buildTGZ(t, map[string]string{"myapp/index.html": "x"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(tgzBody)
	}))
	defer srv.Close()
	m, err := apps.ParseManifest([]byte(`{
		"slug":"myapp","name":"My App","version":"1.0",
		"fetch":{"url":"` + srv.URL + `","sha256":"` + tgzSum + `","strip_components":1},
		"inputs":[],"setup":"true","success":{}
	}`))
	require.NoError(t, err)
	require.NoError(t, appStore.Save([]apps.Manifest{m}))

	launcher := &installFakeLauncher{}
	engine := &apps.Engine{HTTP: srv.Client(), CacheDir: t.TempDir(), Launcher: launcher}

	homeBase := t.TempDir()
	svc := newAppInstallerService(store, nil, homeBase).withApps(appStore, engine)

	resp, err := svc.InstallApp(context.Background(), &agentv1.InstallAppRequest{
		TenantId:     "unknown-tenant", // not in desired state
		Username:     "alice",
		Slug:         "myapp",
		DocumentRoot: filepath.Join(homeBase, "alice", "public_html"),
	})
	require.NoError(t, err) // gRPC error must be nil
	require.NotNil(t, resp)
	assert.NotEmpty(t, resp.JobId)

	// Job must fail with "not provisioned".
	st := pollInstallStatus(t, svc, resp.JobId)
	assert.True(t, st.Found)
	assert.Equal(t, agentv1.InstallJobState_FAILED, st.State)
	assert.Contains(t, st.Message, "not provisioned")
	// Launcher must not have been called — no filesystem work.
	assert.Empty(t, launcher.gotTenant, "launcher must not be called for unknown tenant")
}

func TestInstallApp_EmptyTenantIDReturnsInvalidArgument(t *testing.T) {
	store := seedDesiredState(t, "t1", "alice")
	appStoreDir := t.TempDir()
	appStore := apps.NewStore(appStoreDir)
	engine := &apps.Engine{HTTP: http.DefaultClient, CacheDir: t.TempDir(), Launcher: &installFakeLauncher{}}
	svc := newAppInstallerService(store, nil, t.TempDir()).withApps(appStore, engine)

	_, err := svc.InstallApp(context.Background(), &agentv1.InstallAppRequest{
		TenantId:     "", // empty — must be rejected
		Username:     "alice",
		Slug:         "myapp",
		DocumentRoot: "/home/alice/public_html",
	})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

// buildMinimalStore is a helper that seeds an apps.Store with a minimal
// manifest backed by a test HTTP server, returning the store, engine,
// fake launcher, and a cleanup function that closes the server.
func buildMinimalStore(t *testing.T) (*apps.Store, *apps.Engine, *installFakeLauncher, func()) {
	t.Helper()
	tgzBody, tgzSum := buildTGZ(t, map[string]string{"myapp/index.html": "<html>ok</html>"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(tgzBody)
	}))
	storeDir := t.TempDir()
	store := apps.NewStore(storeDir)
	m, err := apps.ParseManifest([]byte(`{
		"slug":"myapp","name":"My App","version":"1.0",
		"fetch":{"url":"` + srv.URL + `/myapp.tar.gz","sha256":"` + tgzSum + `","strip_components":1},
		"inputs":[],"setup":"echo installed",
		"success":{"installed_marker":"index.html","url_template":"{{ site.url }}/welcome"}
	}`))
	require.NoError(t, err)
	require.NoError(t, store.Save([]apps.Manifest{m}))
	launcher := &installFakeLauncher{}
	engine := &apps.Engine{HTTP: srv.Client(), CacheDir: t.TempDir(), Launcher: launcher}
	return store, engine, launcher, srv.Close
}

// TestInstallAppResolvesRelativeDocroot checks that a relative document_root
// (e.g. "public_html/blog") is resolved against the tenant home directory
// before being passed to the install engine. The resolved path must be
// absolute and the launcher must see it as the working directory.
func TestInstallAppResolvesRelativeDocroot(t *testing.T) {
	username := "alice"
	homeBase := t.TempDir()
	homeDir := filepath.Join(homeBase, username)
	docroot := filepath.Join(homeDir, "public_html", "blog")
	require.NoError(t, os.MkdirAll(docroot, 0755))

	tenantStore := seedDesiredState(t, "t-rel", username)
	appStore, engine, launcher, stop := buildMinimalStore(t)
	defer stop()
	svc := newAppInstallerService(tenantStore, nil, homeBase).withApps(appStore, engine)

	// Send a RELATIVE document_root — the panel typically sends "public_html/blog".
	resp, err := svc.InstallApp(context.Background(), &agentv1.InstallAppRequest{
		TenantId:     "t-rel",
		Username:     username,
		Slug:         "myapp",
		DocumentRoot: "public_html/blog", // relative — must be resolved
		SiteDomain:   "example.com",
		SiteUrl:      "https://example.com",
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.NotEmpty(t, resp.JobId)

	// Must not return the old "is not an absolute path" rejection.
	st := pollInstallStatus(t, svc, resp.JobId)
	assert.True(t, st.Found)
	assert.Equal(t, agentv1.InstallJobState_SUCCEEDED, st.State, "relative docroot install must succeed: %s", st.Message)
	// Engine's launcher must have received the resolved absolute path.
	assert.Equal(t, docroot, launcher.gotCwd,
		"launcher must see the absolute docroot resolved against tenant home")
}

// TestInstallAppEmptyDocrootDefaultsToPublicHtml checks that an empty
// document_root resolves to <homeBase>/<username>/public_html, matching
// the InstallWordPress fallback.
func TestInstallAppEmptyDocrootDefaultsToPublicHtml(t *testing.T) {
	username := "bob"
	homeBase := t.TempDir()
	homeDir := filepath.Join(homeBase, username)
	publicHTML := filepath.Join(homeDir, "public_html")
	require.NoError(t, os.MkdirAll(publicHTML, 0755))

	tenantStore := seedDesiredState(t, "t-empty", username)
	appStore, engine, launcher, stop := buildMinimalStore(t)
	defer stop()
	svc := newAppInstallerService(tenantStore, nil, homeBase).withApps(appStore, engine)

	resp, err := svc.InstallApp(context.Background(), &agentv1.InstallAppRequest{
		TenantId:     "t-empty",
		Username:     username,
		Slug:         "myapp",
		DocumentRoot: "", // empty — must default to public_html
		SiteDomain:   "example.com",
		SiteUrl:      "https://example.com",
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.NotEmpty(t, resp.JobId)

	st := pollInstallStatus(t, svc, resp.JobId)
	assert.True(t, st.Found)
	assert.Equal(t, agentv1.InstallJobState_SUCCEEDED, st.State, "empty docroot install must succeed: %s", st.Message)
	assert.Equal(t, publicHTML, launcher.gotCwd,
		"empty document_root must default to <home>/public_html")
}

// TestInstallAppRelativeTraversalRejected checks that a relative path that
// attempts to escape the tenant home via ".." is rejected with an
// "escapes tenant home" message.
func TestInstallAppRelativeTraversalRejected(t *testing.T) {
	username := "carol"
	homeBase := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(homeBase, username), 0755))

	tenantStore := seedDesiredState(t, "t-trav", username)
	appStore, engine, _, stop := buildMinimalStore(t)
	defer stop()
	svc := newAppInstallerService(tenantStore, nil, homeBase).withApps(appStore, engine)

	resp, err := svc.InstallApp(context.Background(), &agentv1.InstallAppRequest{
		TenantId:     "t-trav",
		Username:     username,
		Slug:         "myapp",
		DocumentRoot: "../../etc", // relative traversal — must be rejected
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.NotEmpty(t, resp.JobId)

	st := pollInstallStatus(t, svc, resp.JobId)
	assert.True(t, st.Found)
	assert.Equal(t, agentv1.InstallJobState_FAILED, st.State)
	assert.Contains(t, st.Message, "escapes tenant home")
}

// fakeSharedDB is a test double for sharedDBEnsurer. On first Ensure call for a
// given tenant it creates creds of the form "<user>_shared" and caches them;
// subsequent calls for the same tenant return the cached creds — matching the
// idempotency contract of the real SharedDBManager.
type fakeSharedDB struct {
	err   error // if non-nil, Ensure returns this error
	store map[string]apps.SharedDBCreds
}

func newFakeSharedDB() *fakeSharedDB {
	return &fakeSharedDB{store: make(map[string]apps.SharedDBCreds)}
}

func (f *fakeSharedDB) Ensure(_ context.Context, tenantID, _ string) (apps.SharedDBCreds, error) {
	if f.err != nil {
		return apps.SharedDBCreds{}, f.err
	}
	if c, ok := f.store[tenantID]; ok {
		return c, nil
	}
	// Derive the name the same way the real implementation does:
	// strip hyphens, take first 12 hex chars, prefix "shared_".
	hex := strings.ReplaceAll(tenantID, "-", "")
	if len(hex) > 12 {
		hex = hex[:12]
	}
	name := "shared_" + hex
	c := apps.SharedDBCreds{
		Name:     name,
		User:     name,
		Password: "s3cr3t",
		Host:     "localhost",
	}
	f.store[tenantID] = c
	return c, nil
}

// TestInstallApp_SharedDatabase_InjectsCreds verifies that when shared_database=true
// the handler calls sharedDB.Ensure and injects the resulting creds into the
// apps.Context.DB map, preserving the caller-supplied table_prefix.
func TestInstallApp_SharedDatabase_InjectsCreds(t *testing.T) {
	username := "shared-user"
	homeBase := t.TempDir()
	homeDir := filepath.Join(homeBase, username)
	docroot := filepath.Join(homeDir, "public_html")
	require.NoError(t, os.MkdirAll(docroot, 0755))

	tenantStore := seedDesiredState(t, "2b17e0e5-5411-4e62-b7c3-000000000001", username)
	appStore, engine, launcher, stop := buildMinimalStore(t)
	defer stop()

	fakeDB := newFakeSharedDB()
	svc := newAppInstallerService(tenantStore, nil, homeBase).
		withApps(appStore, engine).
		withSharedDB(fakeDB)

	resp, err := svc.InstallApp(context.Background(), &agentv1.InstallAppRequest{
		TenantId:       "2b17e0e5-5411-4e62-b7c3-000000000001",
		Slug:           "myapp",
		DocumentRoot:   docroot,
		SiteDomain:     "example.com",
		SiteUrl:        "https://example.com",
		SharedDatabase: true,
		Db:             map[string]string{"table_prefix": "wp_"},
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.NotEmpty(t, resp.JobId)

	st := pollInstallStatus(t, svc, resp.JobId)
	assert.True(t, st.Found)
	assert.Equal(t, agentv1.InstallJobState_SUCCEEDED, st.State, "install must succeed: %s", st.Message)

	// Parse env vars emitted to the launcher to verify DB creds.
	// Context.EnvVars serialises Context.DB entries as DB_<UPPER_KEY>=<value>.
	envMap := make(map[string]string)
	for _, kv := range launcher.gotEnv {
		parts := strings.SplitN(kv, "=", 2)
		if len(parts) == 2 {
			envMap[parts[0]] = parts[1]
		}
	}
	assert.Equal(t, "shared_2b17e0e55411", envMap["DB_NAME"], "DB name must be shared_<hex12>")
	assert.Equal(t, "shared_2b17e0e55411", envMap["DB_USER"], "DB user must be shared_<hex12>")
	assert.Equal(t, "s3cr3t", envMap["DB_PASSWORD"], "DB password must come from shared creds")
	assert.Equal(t, "localhost", envMap["DB_HOST"], "DB host must come from shared creds")
	assert.Equal(t, "wp_", envMap["DB_TABLE_PREFIX"], "table_prefix must be preserved from request")
}

// TestInstallApp_SharedDatabase_Idempotent verifies that two installs with
// shared_database=true for the same tenant receive the same credentials.
func TestInstallApp_SharedDatabase_Idempotent(t *testing.T) {
	username := "idem-user"
	homeBase := t.TempDir()
	docroot := filepath.Join(homeBase, username, "public_html")
	require.NoError(t, os.MkdirAll(docroot, 0755))

	tenantStore := seedDesiredState(t, "2b17e0e5-5411-4e62-b7c3-000000000002", username)
	appStore, engine, _, stop := buildMinimalStore(t)
	defer stop()

	fakeDB := newFakeSharedDB()
	svc := newAppInstallerService(tenantStore, nil, homeBase).
		withApps(appStore, engine).
		withSharedDB(fakeDB)

	req := &agentv1.InstallAppRequest{
		TenantId:       "2b17e0e5-5411-4e62-b7c3-000000000002",
		Slug:           "myapp",
		DocumentRoot:   docroot,
		SiteDomain:     "example.com",
		SiteUrl:        "https://example.com",
		SharedDatabase: true,
		Db:             map[string]string{"table_prefix": "app_"},
	}

	resp1, err := svc.InstallApp(context.Background(), req)
	require.NoError(t, err)
	require.NotEmpty(t, resp1.JobId)
	st1 := pollInstallStatus(t, svc, resp1.JobId)
	require.Equal(t, agentv1.InstallJobState_SUCCEEDED, st1.State, st1.Message)

	// Second install — fakeSharedDB returns the same cached creds.
	resp2, err := svc.InstallApp(context.Background(), req)
	require.NoError(t, err)
	require.NotEmpty(t, resp2.JobId)
	st2 := pollInstallStatus(t, svc, resp2.JobId)
	require.Equal(t, agentv1.InstallJobState_SUCCEEDED, st2.State, st2.Message)

	// Both installs must have used the same creds (only one entry was ever stored).
	assert.Len(t, fakeDB.store, 1, "fakeSharedDB must have exactly one tenant entry (idempotent)")
}

// TestInstallApp_SharedDatabase_NotConfigured verifies that when shared_database=true
// but no sharedDB manager is wired, the handler returns a business failure.
func TestInstallApp_SharedDatabase_NotConfigured(t *testing.T) {
	username := "uncfg-user"
	homeBase := t.TempDir()
	docroot := filepath.Join(homeBase, username, "public_html")
	require.NoError(t, os.MkdirAll(docroot, 0755))

	tenantStore := seedDesiredState(t, "t-uncfg", username)
	appStore, engine, _, stop := buildMinimalStore(t)
	defer stop()

	// No withSharedDB call — sharedDB is nil.
	svc := newAppInstallerService(tenantStore, nil, homeBase).withApps(appStore, engine)

	resp, err := svc.InstallApp(context.Background(), &agentv1.InstallAppRequest{
		TenantId:       "t-uncfg",
		Slug:           "myapp",
		DocumentRoot:   docroot,
		SiteDomain:     "example.com",
		SiteUrl:        "https://example.com",
		SharedDatabase: true,
	})
	require.NoError(t, err) // gRPC error must be nil
	require.NotNil(t, resp)
	assert.NotEmpty(t, resp.JobId)

	st := pollInstallStatus(t, svc, resp.JobId)
	assert.True(t, st.Found)
	assert.Equal(t, agentv1.InstallJobState_FAILED, st.State)
	assert.Contains(t, st.Message, "shared database not configured")
}

// TestInstallAppSharedDatabaseNotConfiguredBusinessFailure is the regression
// test for the typed-nil interface trap (Finding 1). It builds the
// appInstallerService WITHOUT calling withSharedDB (simulating what
// NewWithCertStore does when passed a nil *apps.SharedDBManager), sends a
// shared_database=true InstallApp request, and asserts:
//   - no panic (the test failing means panic = the bug)
//   - gRPC error is nil (business failures live in the response)
//   - job eventually reaches FAILED with "shared database not configured"
func TestInstallAppSharedDatabaseNotConfiguredBusinessFailure(t *testing.T) {
	username := "noshared-user"
	homeBase := t.TempDir()
	docroot := filepath.Join(homeBase, username, "public_html")
	require.NoError(t, os.MkdirAll(docroot, 0755))

	tenantStore := seedDesiredState(t, "t-noshared", username)
	appStore, engine, _, stop := buildMinimalStore(t)
	defer stop()

	// Intentionally do NOT call withSharedDB — this is the production path when
	// NewWithCertStore receives a nil *apps.SharedDBManager: the concrete nil
	// check fires, withSharedDB is never called, and s.sharedDB stays a true
	// nil interface value. A shared_database=true request must return a business
	// failure, NOT panic.
	svc := newAppInstallerService(tenantStore, nil, homeBase).withApps(appStore, engine)

	resp, err := svc.InstallApp(context.Background(), &agentv1.InstallAppRequest{
		TenantId:       "t-noshared",
		Slug:           "myapp",
		DocumentRoot:   docroot,
		SiteDomain:     "example.com",
		SiteUrl:        "https://example.com",
		SharedDatabase: true,
	})
	require.NoError(t, err, "gRPC error must be nil — failure is in the response body")
	require.NotNil(t, resp)
	assert.NotEmpty(t, resp.JobId)

	st := pollInstallStatus(t, svc, resp.JobId)
	assert.True(t, st.Found)
	assert.False(t, st.AlreadyInstalled, "response must report failure state")
	assert.Equal(t, agentv1.InstallJobState_FAILED, st.State)
	assert.Contains(t, st.Message, "shared database not configured",
		"message must explain that shared DB is not configured on this node")
}

// panicLauncher is a test double for apps.Launcher that panics on every call.
// It is used to verify that the async install goroutine recovers from panics.
type panicLauncher struct{}

func (p *panicLauncher) RunScript(_ context.Context, _ tenantcmd.Tenant, _, _ string, _ []string) (string, error) {
	panic("simulated internal error in launcher")
}

// TestInstallApp_PanicBecomesFailedJob verifies that a panic inside the async
// install goroutine (here triggered by the launcher) is caught by the recover
// wrapper, the job transitions to FAILED with a non-empty message, and the agent
// process does not crash (which would cause the test to fail with a signal).
func TestInstallApp_PanicBecomesFailedJob(t *testing.T) {
	tgzBody, tgzSum := buildTGZ(t, map[string]string{"myapp/index.html": "<html>ok</html>"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(tgzBody)
	}))
	defer srv.Close()

	storeDir := t.TempDir()
	appStore := apps.NewStore(storeDir)
	m, err := apps.ParseManifest([]byte(`{
		"slug":"myapp","name":"My App","version":"1.0",
		"fetch":{"url":"` + srv.URL + `/myapp.tar.gz","sha256":"` + tgzSum + `","strip_components":1},
		"inputs":[],"setup":"echo installed",
		"success":{"installed_marker":"index.html","url_template":"{{ site.url }}/welcome"}
	}`))
	require.NoError(t, err)
	require.NoError(t, appStore.Save([]apps.Manifest{m}))

	// panicLauncher panics during RunScript — simulates a bug inside the engine.
	engine := &apps.Engine{
		HTTP:     srv.Client(),
		CacheDir: t.TempDir(),
		Launcher: &panicLauncher{},
	}

	homeBase := t.TempDir()
	username := "panic-user"
	homeDir := filepath.Join(homeBase, username)
	docroot := filepath.Join(homeDir, "public_html")
	require.NoError(t, os.MkdirAll(docroot, 0755))

	tenantStore := seedDesiredState(t, "t-panic", username)
	svc := newAppInstallerService(tenantStore, nil, homeBase).withApps(appStore, engine)

	resp, err := svc.InstallApp(context.Background(), &agentv1.InstallAppRequest{
		TenantId:     "t-panic",
		Slug:         "myapp",
		DocumentRoot: docroot,
		SiteDomain:   "example.com",
		SiteUrl:      "https://example.com",
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.NotEmpty(t, resp.JobId)

	// The recover wrapper must catch the panic and mark the job FAILED.
	st := pollInstallStatus(t, svc, resp.JobId)
	assert.True(t, st.Found)
	assert.Equal(t, agentv1.InstallJobState_FAILED, st.State, "panicking install must become FAILED")
	assert.NotEmpty(t, st.Message, "FAILED job from panic must have a non-empty message")
}

// TestInstallApp_NonShared_Unchanged verifies that a non-shared install still
// passes the request's Db map verbatim into the context (existing behaviour).
func TestInstallApp_NonShared_Unchanged(t *testing.T) {
	username := "plain-user"
	homeBase := t.TempDir()
	docroot := filepath.Join(homeBase, username, "public_html")
	require.NoError(t, os.MkdirAll(docroot, 0755))

	tenantStore := seedDesiredState(t, "t-plain", username)
	appStore, engine, launcher, stop := buildMinimalStore(t)
	defer stop()

	// Wire a fake sharedDB so we can verify it is NOT called.
	fakeDB := newFakeSharedDB()
	svc := newAppInstallerService(tenantStore, nil, homeBase).
		withApps(appStore, engine).
		withSharedDB(fakeDB)

	resp, err := svc.InstallApp(context.Background(), &agentv1.InstallAppRequest{
		TenantId:     "t-plain",
		Slug:         "myapp",
		DocumentRoot: docroot,
		SiteDomain:   "example.com",
		SiteUrl:      "https://example.com",
		// SharedDatabase is false (default) — must not touch fakeDB.
		Db: map[string]string{"name": "mydb", "user": "myuser", "password": "pw", "host": "127.0.0.1"},
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.NotEmpty(t, resp.JobId)

	st := pollInstallStatus(t, svc, resp.JobId)
	assert.True(t, st.Found)
	assert.Equal(t, agentv1.InstallJobState_SUCCEEDED, st.State, st.Message)

	// sharedDB.Ensure must not have been called.
	assert.Empty(t, fakeDB.store, "sharedDB must not be called for a non-shared install")

	// The launcher must have received the original request creds.
	envMap := make(map[string]string)
	for _, kv := range launcher.gotEnv {
		parts := strings.SplitN(kv, "=", 2)
		if len(parts) == 2 {
			envMap[parts[0]] = parts[1]
		}
	}
	assert.Equal(t, "mydb", envMap["DB_NAME"])
	assert.Equal(t, "myuser", envMap["DB_USER"])
}

// TestInstallAppStatus_UnknownID verifies that InstallAppStatus with an unknown
// job_id returns found=false and no gRPC error.
func TestInstallAppStatus_UnknownID(t *testing.T) {
	svc := newAppInstallerService(nil, nil, t.TempDir())

	resp, err := svc.InstallAppStatus(context.Background(), &agentv1.InstallAppStatusRequest{
		JobId: "does-not-exist",
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.False(t, resp.Found, "InstallAppStatus must return found=false for unknown id")
}

// TestInstallApp_EngineError_BecomesFailedJob verifies that when the install
// engine returns an error, the job transitions to FAILED with the error in Message.
func TestInstallApp_EngineError_BecomesFailedJob(t *testing.T) {
	tgzBody, tgzSum := buildTGZ(t, map[string]string{"myapp/index.html": "x"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(tgzBody)
	}))
	defer srv.Close()

	storeDir := t.TempDir()
	appStore := apps.NewStore(storeDir)
	m, err := apps.ParseManifest([]byte(`{
		"slug":"myapp","name":"My App","version":"1.0",
		"fetch":{"url":"` + srv.URL + `","sha256":"` + tgzSum + `","strip_components":1},
		"inputs":[],"setup":"true","success":{}
	}`))
	require.NoError(t, err)
	require.NoError(t, appStore.Save([]apps.Manifest{m}))

	// Launcher returns an error — install engine will propagate it.
	launcher := &installFakeLauncher{err: errors.New("disk full")}
	engine := &apps.Engine{HTTP: srv.Client(), CacheDir: t.TempDir(), Launcher: launcher}

	homeBase := t.TempDir()
	username := "erruser"
	homeDir := filepath.Join(homeBase, username)
	docroot := filepath.Join(homeDir, "public_html")
	require.NoError(t, os.MkdirAll(docroot, 0755))

	tenantStore := seedDesiredState(t, "t-err", username)
	svc := newAppInstallerService(tenantStore, nil, homeBase).withApps(appStore, engine)

	resp, err := svc.InstallApp(context.Background(), &agentv1.InstallAppRequest{
		TenantId:     "t-err",
		Slug:         "myapp",
		DocumentRoot: docroot,
		SiteDomain:   "example.com",
		SiteUrl:      "https://example.com",
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.NotEmpty(t, resp.JobId)

	st := pollInstallStatus(t, svc, resp.JobId)
	assert.True(t, st.Found)
	assert.Equal(t, agentv1.InstallJobState_FAILED, st.State)
	assert.NotEmpty(t, st.Message, "FAILED job must have a non-empty message")
}
