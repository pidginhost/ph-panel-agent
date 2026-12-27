package main

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/emersion/go-vcard"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	panelv1 "github.com/pidginhost/ph-panel-agent/gen/proto/panel/v1"
	"github.com/pidginhost/ph-panel-agent/internal/apps"
	"github.com/pidginhost/ph-panel-agent/internal/backup"
	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/control"
	"github.com/pidginhost/ph-panel-agent/internal/dav/backend"
	"github.com/pidginhost/ph-panel-agent/internal/dav/drafthttp"
	"github.com/pidginhost/ph-panel-agent/internal/dav/draftimap"
	"github.com/pidginhost/ph-panel-agent/internal/dav/store"
	"github.com/pidginhost/ph-panel-agent/internal/fleetcfg"
	"github.com/pidginhost/ph-panel-agent/internal/host"
	"github.com/pidginhost/ph-panel-agent/internal/identity"
	"github.com/pidginhost/ph-panel-agent/internal/mail/migrate"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/mail"
	phpruntime "github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
	"github.com/pidginhost/ph-panel-agent/internal/server"
	"github.com/pidginhost/ph-panel-agent/internal/state"
	"github.com/pidginhost/ph-panel-agent/internal/usage"
)

func TestCheckHostBootstrapResult(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		fatal bool
	}{
		{name: "converged"},
		{name: "optional setup failed", err: errors.New("optional setup unavailable")},
		{name: "link protection required", err: fmt.Errorf("bootstrap: %w", host.ErrLinkProtection), fatal: true},
		{name: "joined failure", err: errors.Join(errors.New("optional failure"), host.ErrLinkProtection), fatal: true},
		{name: "shared PHP pool isolation required", err: fmt.Errorf("bootstrap: %w", host.ErrDistroPHPFPM), fatal: true},
		{name: "joined PHP isolation failure", err: errors.Join(errors.New("optional failure"), host.ErrDistroPHPFPM), fatal: true},
		{name: "tenant listener protection required", err: fmt.Errorf("bootstrap: %w", host.ErrTenantListenerProtection), fatal: true},
		{name: "joined listener protection failure", err: errors.Join(errors.New("optional failure"), host.ErrTenantListenerProtection), fatal: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkHostBootstrapResult(context.Background(), tc.err)
			if tc.fatal {
				require.ErrorIs(t, err, tc.err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestStartupSequenceConfigAndState(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.yaml")
	dbPath := filepath.Join(dir, "agent.state")
	certsDir := filepath.Join(dir, "certs")

	require.NoError(t, os.WriteFile(cfgPath, []byte(`
bootstrap:
  token: "test-token"
  core_ca_fingerprint: "sha256:abc123"
certs_dir: "`+certsDir+`"
state:
  path: "`+dbPath+`"
`), 0644))

	// 1. Load config
	cfg, err := config.Load(cfgPath)
	require.NoError(t, err)
	require.Equal(t, "test-token", cfg.Bootstrap.Token)
	require.Equal(t, "sha256:abc123", cfg.Bootstrap.CoreCAFingerprint)

	// 2. Set Registered based on identity check
	cfg.Registered = identity.IsBootstrapped(cfg.CertsDir)
	require.False(t, cfg.Registered)

	// 3. Open state store (before identity check, bootstrap needs it)
	store, err := state.Open(cfg.State.Path)
	require.NoError(t, err)
	defer store.Close()

	// 4. Not yet bootstrapped
	require.False(t, identity.IsBootstrapped(cfg.CertsDir))
}

func TestSelectRuntimeLauncherRequiresNsjailOnLinux(t *testing.T) {
	launcher, err := selectRuntimeLauncher(false, false, true)
	require.Error(t, err)
	require.Nil(t, launcher)
	require.Contains(t, err.Error(), "nsjail")
}

func TestSelectRuntimeLauncherFallsBackWhenNsjailIsOptional(t *testing.T) {
	launcher, err := selectRuntimeLauncher(false, false, false)
	require.NoError(t, err)
	require.NotNil(t, launcher)
	require.False(t, launcher.Sandboxed())
}

func TestSelectRuntimeLauncherUsesNsjailWhenAvailable(t *testing.T) {
	launcher, err := selectRuntimeLauncher(false, true, true)
	require.NoError(t, err)
	require.NotNil(t, launcher)
	require.True(t, launcher.Sandboxed())
}

func TestDefaultResourceLimitsFromConfig(t *testing.T) {
	limits := defaultResourceLimits(config.DefaultLimits{
		CPUCores:    2,
		MemoryMB:    768,
		DiskGB:      25,
		PidsMax:     75,
		IOReadMBps:  40,
		IOWriteMBps: 20,
	})
	require.Equal(t, uint64(200000), limits.CPUQuotaUS)
	require.Equal(t, uint64(100000), limits.CPUPeriodUS)
	require.Equal(t, uint64(768*1024*1024), limits.MemoryMaxBytes)
	require.Equal(t, uint64(25*1024*1024*1024), limits.DiskQuotaBytes)
	require.Equal(t, uint32(75), limits.PidsMax)
	require.Equal(t, uint64(40*1024*1024), limits.IOReadBPS)
	require.Equal(t, uint64(20*1024*1024), limits.IOWriteBPS)
}

func TestBackupProgressControlEvent(t *testing.T) {
	ev := backupProgressControlEvent(backup.ProgressEvent{
		Operation:      "backup",
		Step:           "restic_backup",
		Status:         backup.ProgressStatusCompleted,
		TenantID:       "tenant-1",
		Username:       "alice",
		CatalogID:      "catalog-1",
		SnapshotID:     "snap-1",
		DatabaseName:   "alice_wp",
		DatabaseEngine: "mariadb",
		Message:        "Restic backup completed",
		Bytes:          2048,
	})

	require.Equal(t, "backup_progress", ev.Type)
	require.Equal(t, "info", ev.Severity)
	require.Equal(t, "backup", ev.ResourceType)
	require.Equal(t, "catalog-1", ev.ResourceID)
	require.Equal(t, "Restic backup completed", ev.Message)
	require.Equal(t, "restic_backup", ev.Metadata["step"])
	require.Equal(t, "completed", ev.Metadata["status"])
	require.Equal(t, "snap-1", ev.Metadata["snapshot_id"])
	require.Equal(t, "2048", ev.Metadata["bytes"])
}

func TestBackupProgressControlEventFailureUsesErrorSeverity(t *testing.T) {
	ev := backupProgressControlEvent(backup.ProgressEvent{
		Operation:  "restore",
		Step:       "db_reload",
		Status:     backup.ProgressStatusFailed,
		TenantID:   "tenant-1",
		SnapshotID: "snap-1",
		Message:    "reload failed",
	})

	require.Equal(t, "restore_progress", ev.Type)
	require.Equal(t, "error", ev.Severity)
	require.Equal(t, "snap-1", ev.ResourceID)
}

func TestRuntimeProgressControlEvent(t *testing.T) {
	ev := runtimeProgressControlEvent(phpruntime.ProgressEvent{
		Operation: "provision",
		Step:      "package_install",
		Status:    "failed",
		TenantID:  "tenant-1",
		Username:  "alice",
		Runtime:   "python",
		Version:   "3.12",
		Message:   "package install failed",
		Error:     "apt failed",
	})

	require.Equal(t, "runtime_progress", ev.Type)
	require.Equal(t, "error", ev.Severity)
	require.Equal(t, "tenant", ev.ResourceType)
	require.Equal(t, "tenant-1", ev.ResourceID)
	require.Equal(t, "package install failed", ev.Message)
	require.Equal(t, "package_install", ev.Metadata["step"])
	require.Equal(t, "failed", ev.Metadata["status"])
	require.Equal(t, "python", ev.Metadata["runtime"])
	require.Equal(t, "3.12", ev.Metadata["version"])
	require.Equal(t, "apt failed", ev.Metadata["error"])
}

func TestRuntimeHealthControlEvent(t *testing.T) {
	degraded := runtimeHealthControlEvent(phpruntime.HealthEvent{
		Type:     phpruntime.EventRuntimeDegraded,
		TenantID: "tenant-1",
		Username: "alice",
		Runtime:  "php",
		Version:  "8.3",
		Message:  "php 8.3 runtime for alice stopped restarting after 5 consecutive failures",
	})
	require.Equal(t, "runtime_degraded", degraded.Type)
	require.Equal(t, "error", degraded.Severity)
	require.Equal(t, "tenant", degraded.ResourceType)
	require.Equal(t, "tenant-1", degraded.ResourceID)
	require.Equal(t, "php 8.3 runtime for alice stopped restarting after 5 consecutive failures", degraded.Message)
	require.Equal(t, "tenant-1", degraded.Metadata["tenant_id"])
	require.Equal(t, "alice", degraded.Metadata["username"])
	require.Equal(t, "php", degraded.Metadata["runtime"])
	require.Equal(t, "8.3", degraded.Metadata["version"])

	recovered := runtimeHealthControlEvent(phpruntime.HealthEvent{
		Type:     phpruntime.EventRuntimeRecovered,
		TenantID: "tenant-1",
		Message:  "runtime for alice is running again",
	})
	require.Equal(t, "runtime_recovered", recovered.Type)
	require.Equal(t, "info", recovered.Severity)
	require.Equal(t, "tenant-1", recovered.ResourceID)
	require.NotContains(t, recovered.Metadata, "version")
}

func TestNewDAVBackendWiresControlEventSink(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "agent.state")
	st, err := state.Open(storePath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	outbox, err := state.NewOutbox(st, 10)
	require.NoError(t, err)
	eventEmitter, err := control.NewEmitter(outbox, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)

	davBackend := newDAVBackend(eventEmitter)
	uid := os.Getuid()
	if uid == 0 {
		uid = 1
	}
	gid := os.Getgid()
	if gid == 0 {
		gid = 1
	}
	ctx := backend.ContextWithAuth(context.Background(), state.TenantIdentity{
		TenantID: "tenant-1",
		Username: "alice@example.org",
		HomeDir:  t.TempDir(),
		UID:      uid,
		GID:      gid,
	})
	card := vcard.Card{}
	card.SetValue(vcard.FieldVersion, "4.0")
	card.SetValue(vcard.FieldUID, "alice")
	card.SetValue(vcard.FieldFormattedName, "Alice")
	card.SetValue(vcard.FieldEmail, "alice@example.org")

	_, err = davBackend.PutAddressObject(ctx, "/dav/contacts/alice@example.org/contacts/alice.vcf", card, nil)
	require.NoError(t, err)

	entries, err := outbox.Drain(10)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	var got panelv1.Event
	require.NoError(t, proto.Unmarshal(entries[0].Data, &got))
	assert.Equal(t, "webmail.contact.changed", got.EventType)
	assert.Equal(t, "tenant-1", got.Metadata["tenant_id"])
	assert.Equal(t, "contact", got.Metadata["kind"])
	assert.Equal(t, "1", got.Metadata["seq"])
}

func TestBuildDAVExtraRoutesMountsUnavailableDraftHandlerWhenDovecotMissing(t *testing.T) {
	cfg := &config.Config{}
	cfg.DAV.Draft.Enabled = true

	routes, err := buildDAVExtraRoutes(context.Background(), cfg, nil, nil, nil, nil, func(context.Context, *config.Config, *state.Store, *state.Encryptor, *control.Emitter) (http.Handler, error) {
		return nil, fmt.Errorf("probe dovecot: %w", mail.ErrDovecotUnavailable)
	})
	require.NoError(t, err)
	require.Contains(t, routes, drafthttp.RoutePrefix)

	req := httptest.NewRequest(http.MethodGet, drafthttp.RoutePrefix+uuid.NewString(), nil)
	req = req.WithContext(backend.ContextWithAuth(req.Context(), state.TenantIdentity{
		TenantID: "tenant-1",
		Username: "alice@example.org",
	}))
	rec := httptest.NewRecorder()

	routes[drafthttp.RoutePrefix].ServeHTTP(rec, req)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

func TestBuildDAVExtraRoutesReturnsHardDraftHandlerErrors(t *testing.T) {
	cfg := &config.Config{}
	cfg.DAV.Draft.Enabled = true
	hardErr := errors.New("invalid imap TLS config")

	routes, err := buildDAVExtraRoutes(context.Background(), cfg, nil, nil, nil, nil, func(context.Context, *config.Config, *state.Store, *state.Encryptor, *control.Emitter) (http.Handler, error) {
		return nil, hardErr
	})

	require.ErrorIs(t, err, hardErr)
	assert.Contains(t, err.Error(), "build draft HTTP handler")
	assert.Nil(t, routes)
}

type mainTestDraftDialer struct{}

func (mainTestDraftDialer) Dial(context.Context, string) (draftimap.Session, error) {
	return nil, errors.New("unexpected draft dial")
}

func TestBuildDAVExtraRoutesUsesProvidedDraftManager(t *testing.T) {
	cfg := &config.Config{}
	cfg.DAV.Draft.Enabled = true
	mgr, err := draftimap.NewManager(mainTestDraftDialer{}, nil)
	require.NoError(t, err)
	builderCalled := false

	routes, err := buildDAVExtraRoutes(context.Background(), cfg, nil, nil, nil, mgr, func(context.Context, *config.Config, *state.Store, *state.Encryptor, *control.Emitter) (http.Handler, error) {
		builderCalled = true
		return nil, errors.New("must not build a second manager")
	})

	require.NoError(t, err)
	assert.False(t, builderCalled)
	assert.Contains(t, routes, drafthttp.RoutePrefix)
}

// TestDraftBlobJanitorKeepsBlobsOfLiveDrafts sweeps a tenant with the
// janitor the DAV listener runs. A blob a saved draft still references
// outlives the age cap and an old orphan goes; when the draft index cannot
// be read, both stay.
func TestDraftBlobJanitorKeepsBlobsOfLiveDrafts(t *testing.T) {
	referenced := strings.Repeat("a", 64)
	orphan := strings.Repeat("b", 64)
	for _, tc := range []struct {
		name    string
		index   string
		wantErr bool
	}{
		{name: "readable index", index: fmt.Sprintf(`{"draft-1":{"revision":"1:1","attachments":[%q],"updated_at":"2026-01-01T00:00:00Z"}}`, referenced)},
		{name: "corrupt index", index: `{"draft-1":`, wantErr: true},
		{name: "truncated index", index: "", wantErr: true},
		{name: "whitespace index", index: " \n", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
			require.NoError(t, err)
			defer st.Close() //nolint:errcheck
			home := filepath.Join(t.TempDir(), "alice")
			require.NoError(t, os.Mkdir(home, 0o700))
			saveAgentTenantIdentity(t, st, "tenant-1", "alice", home)
			id, err := st.LoadTenantIdentity("tenant-1", "alice")
			require.NoError(t, err)
			paths, err := store.EnsureDAVRoot(context.Background(), id)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(paths.DraftBlobRefsFile, []byte(tc.index), 0o600))
			old := time.Now().Add(-48 * time.Hour)
			for _, hash := range []string{referenced, orphan} {
				blob := filepath.Join(paths.DraftBlobsDir, hash)
				require.NoError(t, os.WriteFile(blob, []byte(hash), 0o600))
				require.NoError(t, os.Chtimes(blob, old, old))
			}

			j, err := newDraftBlobJanitor(st)
			require.NoError(t, err)
			err = j.SweepOnce(context.Background())

			assert.FileExists(t, filepath.Join(paths.DraftBlobsDir, referenced), "a blob a draft references must outlive the age cap")
			if tc.wantErr {
				require.Error(t, err)
				assert.FileExists(t, filepath.Join(paths.DraftBlobsDir, orphan), "an unreadable index must keep every blob")
				return
			}
			require.NoError(t, err)
			assert.NoFileExists(t, filepath.Join(paths.DraftBlobsDir, orphan))
		})
	}
}

func TestBuildDraftHTTPHandlerReturnsPlatformDetectionErrors(t *testing.T) {
	orig := detectDraftPlatform
	t.Cleanup(func() {
		detectDraftPlatform = orig
	})
	detectDraftPlatform = func() (platform.Platform, error) {
		return nil, errors.New("unsupported OS")
	}

	handler, err := buildDraftHTTPHandler(context.Background(), &config.Config{}, nil, nil, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "detect platform")
	assert.Nil(t, handler)
}

func TestConfiguredServiceHealthUnits(t *testing.T) {
	tests := []struct {
		name       string
		platformID string
		cfg        *config.Config
		want       []usage.ServiceUnit
	}{
		{
			name:       "debian full stack",
			platformID: "debian",
			cfg: &config.Config{
				Provisioners: config.ProvisionersConfig{
					Web: "nginx",
					DNS: "knot",
					DB:  []string{"mysql", "mariadb", "postgresql"},
					Mail: config.MailProvisionerConfig{
						SMTP: "postfix",
						IMAP: "dovecot",
						Spam: "rspamd",
					},
					Security: config.SecurityProvisionerConfig{CSM: "csm"},
				},
			},
			want: []usage.ServiceUnit{
				{Name: "nginx", Unit: "nginx"},
				{Name: "knot", Unit: "knot"},
				{Name: "mariadb", Unit: "mariadb"},
				{Name: "postgresql", Unit: "postgresql"},
				{Name: "postfix", Unit: "postfix"},
				{Name: "dovecot", Unit: "dovecot"},
				{Name: "opendkim", Unit: "opendkim"},
				{Name: "rspamd", Unit: "rspamd"},
				{Name: "redis-server", Unit: "redis-server"},
				{Name: "csm", Unit: "csm.service"},
			},
		},
		{
			// rspamd signs DKIM on every mail node; Redis is only for spam
			// filtering and CSM.
			name:       "debian mail without spam filtering",
			platformID: "debian",
			cfg: &config.Config{Provisioners: config.ProvisionersConfig{
				Mail: config.MailProvisionerConfig{SMTP: "postfix", IMAP: "dovecot"},
			}},
			want: []usage.ServiceUnit{
				{Name: "postfix", Unit: "postfix"},
				{Name: "dovecot", Unit: "dovecot"},
				{Name: "opendkim", Unit: "opendkim"},
				{Name: "rspamd", Unit: "rspamd"},
			},
		},
		{
			name:       "rhel CSM only",
			platformID: "rhel",
			cfg: &config.Config{Provisioners: config.ProvisionersConfig{
				Security: config.SecurityProvisionerConfig{CSM: " CSM "},
			}},
			want: []usage.ServiceUnit{
				{Name: "valkey", Unit: "valkey"},
				{Name: "csm", Unit: "csm.service"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := configuredServiceHealthUnits(tt.cfg, tt.platformID)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestSnapshotDraftIndexerWiredOnlyForDovecot(t *testing.T) {
	withDovecot := &config.Config{
		Provisioners: config.ProvisionersConfig{
			Mail: config.MailProvisionerConfig{IMAP: "dovecot"},
		},
	}
	require.NotNil(t, snapshotDraftIndexer(withDovecot))

	withoutIMAP := &config.Config{}
	require.Nil(t, snapshotDraftIndexer(withoutIMAP))
}

func TestShouldManageHostCert(t *testing.T) {
	tests := []struct {
		name string
		cfg  *config.Config
		want bool
	}{
		{
			name: "mail provisioner needs managed host cert",
			cfg: &config.Config{
				Provisioners: config.ProvisionersConfig{
					Mail: config.MailProvisionerConfig{IMAP: "dovecot"},
				},
			},
			want: true,
		},
		{
			name: "DAV listener on managed host cert needs ACME loop",
			cfg: &config.Config{
				DAV: config.DAVConfig{
					Enabled:  true,
					CertFile: "/etc/phpanel/certs/host.crt",
					KeyFile:  "/etc/phpanel/certs/host.key",
				},
			},
			want: true,
		},
		{
			name: "DAV listener with custom cert is not managed here",
			cfg: &config.Config{
				DAV: config.DAVConfig{
					Enabled:  true,
					CertFile: "/etc/custom/dav.crt",
					KeyFile:  "/etc/custom/dav.key",
				},
			},
			want: false,
		},
		{
			name: "disabled DAV and mail does not need host cert loop",
			cfg:  &config.Config{},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, shouldManageHostCert(tt.cfg))
		})
	}
}

func TestServiceHealthInterval(t *testing.T) {
	got, err := serviceHealthInterval("")
	require.NoError(t, err)
	require.Equal(t, time.Minute, got)

	got, err = serviceHealthInterval("30s")
	require.NoError(t, err)
	require.Equal(t, 30*time.Second, got)

	_, err = serviceHealthInterval("0s")
	require.Error(t, err)
}

// --- startControlChannel coverage ---
//
// startControlChannel is the seam where config, the cert store, and
// the control package meet. Its branches:
//   1. Endpoint parse failure (bad host:port).
//   2. Cert store in bootstrap mode → no client TLS config.
//   3. control.Dial error (refused construction).
//   4. Successful start (server + event loop goroutines).
//
// Cases 1 and 2 are testable without a live panel listener or real
// certificates: they fail before any network or file I/O. Case 4
// needs the full mTLS + bufconn stack and lives in a future
// integration-tier suite; exercising just the branches that return
// before any external effect is a substantial correctness improvement
// because those are the paths an operator hits on misconfiguration.

func TestStartControlChannel_RejectsInvalidPanelEndpoint(t *testing.T) {
	cfg := &config.Config{
		Control: config.ControlConfig{
			Enabled:           true,
			PanelEndpoint:     "garbage-not-host-port",
			HeartbeatInterval: "15s",
			HeartbeatTimeout:  "5s",
			EventOutboxSize:   10,
		},
		State: config.StateConfig{IdempotencyTTL: "24h"},
	}

	// Cert store + store can be zero — we must fail before they're
	// consulted.
	workers := startAgentWorkers(context.Background(), nil, "", 0)
	defer workers.Stop()
	err := startControlChannel(
		workers,
		cfg,
		server.NewCertStore(tls.Certificate{}), // bootstrap mode, but we fail earlier
		"node-id",
		nil, // store — unused on this error path
		time.Now(),
		nil, // emitter — unused on this error path
		nil, // runtime capabilities — unused on this error path
		nil, // dns cluster identity, unused on this error path
		"",  // platform family, unused on this error path
	)
	require.Error(t, err)
	require.Contains(t, err.Error(), "panel_endpoint")
}

func TestStartControlChannel_RejectsBootstrapCertStore(t *testing.T) {
	// Valid endpoint, but the cert store is in Bootstrap mode so
	// ClientTLSConfig returns nil → startControlChannel must refuse
	// to dial rather than silently connect plaintext.
	cfg := &config.Config{
		Control: config.ControlConfig{
			Enabled:           true,
			PanelEndpoint:     "panel.example.com:8443",
			HeartbeatInterval: "15s",
			HeartbeatTimeout:  "5s",
			EventOutboxSize:   10,
		},
		State: config.StateConfig{IdempotencyTTL: "24h"},
	}

	workers := startAgentWorkers(context.Background(), nil, "", 0)
	defer workers.Stop()
	err := startControlChannel(
		workers,
		cfg,
		server.NewCertStore(tls.Certificate{}), // Bootstrap mode
		"node-id",
		nil,
		time.Now(),
		nil,
		nil,
		nil,
		"",
	)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not yet registered")
}

func TestRunMaildirMigrationNoLegacyMaildirs(t *testing.T) {
	// Smoke test: with no legacy maildirs on the host, the migration
	// pass completes cleanly even when the state store has tenant
	// identity rows. We can't exercise the moving path here because
	// /var/mail/vhosts is owned by root; the migrate package's own
	// table-driven tests cover the move logic.
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	defer store.Close() //nolint:errcheck

	require.NoError(t, store.SaveTenantIdentity(state.TenantIdentity{
		TenantID: "tenant-1", Username: "alice", HomeDir: "/home/alice",
		UID: 1001, GID: 1001, ResolvedAt: time.Now().UTC(),
	}))

	// nil platform.Platform exercises the no-reload path; the migration
	// runner survives with no reloader wired and produces no output for
	// a host with no legacy /var/mail/vhosts. The test relies on the
	// expected absence of /var/mail/vhosts on CI macOS/Linux hosts.
	runMaildirMigration(context.Background(), store, nil)
}

func TestRunMaildirMigrationNilStoreIsNoOp(t *testing.T) {
	// nil store must not panic.
	runMaildirMigration(context.Background(), nil, nil)
}

func TestMaildirMailboxKeyFromAddress(t *testing.T) {
	tests := []struct {
		name    string
		address string
		want    maildirMailboxKey
		wantErr bool
	}{
		{
			name:    "canonicalizes case",
			address: "Alice@Example.com",
			want:    maildirMailboxKey{domain: "example.com", local: "alice"},
		},
		{name: "missing at", address: "alice.example.com", wantErr: true},
		{name: "surrounding whitespace", address: " alice@example.com ", wantErr: true},
		{name: "slash encoded local", address: "a%2fb@example.com", wantErr: true},
		{name: "path segment", address: "alice@../example.com", wantErr: true},
		{name: "space", address: "alice @example.com", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := maildirMailboxKeyFromAddress(tt.address)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestRunMaildirMigrationUsesDesiredStateOwnership(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	defer store.Close() //nolint:errcheck

	legacy := t.TempDir()
	aliceHome := filepath.Join(t.TempDir(), "alice")
	bobHome := filepath.Join(t.TempDir(), "bob")
	saveAgentTenantIdentity(t, store, "tenant-1", "alice", aliceHome)
	saveAgentTenantIdentity(t, store, "tenant-2", "bob", bobHome)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{
				Id:       "tenant-1",
				Username: "alice",
				Status:   "active",
				Emails: []*agentv1.EmailAccount{
					{Address: "alice@example.com"},
				},
			},
			{
				Id:       "tenant-2",
				Username: "bob",
				Status:   "active",
				Emails: []*agentv1.EmailAccount{
					{Address: "bob@example.net"},
				},
			},
		},
	}))
	seedAgentLegacyMaildir(t, legacy, "example.com", "alice", "cur/alice.eml", "alice")
	seedAgentLegacyMaildir(t, legacy, "example.net", "bob", "cur/bob.eml", "bob")

	runMaildirMigrationWithRunner(context.Background(), store, migrate.New(nil).WithLegacyRoot(legacy))

	assert.FileExists(t, filepath.Join(aliceHome, "Maildir", "example.com", "alice", "Maildir", "cur", "alice.eml"))
	assert.NoFileExists(t, filepath.Join(aliceHome, "Maildir", "example.net", "bob", "Maildir", "cur", "bob.eml"))
	assert.FileExists(t, filepath.Join(bobHome, "Maildir", "example.net", "bob", "Maildir", "cur", "bob.eml"))
	assert.NoDirExists(t, filepath.Join(legacy, "example.com", "alice", "Maildir"))
	assert.NoDirExists(t, filepath.Join(legacy, "example.net", "bob", "Maildir"))
}

func TestRunMaildirMigrationRefusesDuplicateDesiredMailboxOwners(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	defer store.Close() //nolint:errcheck

	legacy := t.TempDir()
	aliceHome := filepath.Join(t.TempDir(), "alice")
	bobHome := filepath.Join(t.TempDir(), "bob")
	saveAgentTenantIdentity(t, store, "tenant-1", "alice", aliceHome)
	saveAgentTenantIdentity(t, store, "tenant-2", "bob", bobHome)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{
				Id:       "tenant-1",
				Username: "alice",
				Status:   "active",
				Emails: []*agentv1.EmailAccount{
					{Address: "Shared@Example.com"},
				},
			},
			{
				Id:       "tenant-2",
				Username: "bob",
				Status:   "active",
				Emails: []*agentv1.EmailAccount{
					{Address: "shared@example.com"},
				},
			},
		},
	}))
	seedAgentLegacyMaildir(t, legacy, "example.com", "shared", "cur/message.eml", "body")

	runMaildirMigrationWithRunner(context.Background(), store, migrate.New(nil).WithLegacyRoot(legacy))

	assert.FileExists(t, filepath.Join(legacy, "example.com", "shared", "Maildir", "cur", "message.eml"))
	assert.NoFileExists(t, filepath.Join(aliceHome, "Maildir", "example.com", "shared", "Maildir", "cur", "message.eml"))
	assert.NoFileExists(t, filepath.Join(bobHome, "Maildir", "example.com", "shared", "Maildir", "cur", "message.eml"))
}

func TestRunMaildirMigrationRefusesDuplicateTenantIDs(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	defer store.Close() //nolint:errcheck

	legacy := t.TempDir()
	aliceHome := filepath.Join(t.TempDir(), "alice")
	saveAgentTenantIdentity(t, store, "tenant-1", "alice", aliceHome)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{
				Id:       "tenant-1",
				Username: "alice",
				Status:   "active",
				Emails: []*agentv1.EmailAccount{
					{Address: "alice@example.com"},
				},
			},
			{
				Id:       "tenant-1",
				Username: "bob",
				Status:   "active",
				Emails: []*agentv1.EmailAccount{
					{Address: "bob@example.net"},
				},
			},
		},
	}))
	seedAgentLegacyMaildir(t, legacy, "example.com", "alice", "cur/alice.eml", "alice")
	seedAgentLegacyMaildir(t, legacy, "example.net", "bob", "cur/bob.eml", "bob")

	runMaildirMigrationWithRunner(context.Background(), store, migrate.New(nil).WithLegacyRoot(legacy))

	assert.FileExists(t, filepath.Join(legacy, "example.com", "alice", "Maildir", "cur", "alice.eml"))
	assert.FileExists(t, filepath.Join(legacy, "example.net", "bob", "Maildir", "cur", "bob.eml"))
	assert.NoFileExists(t, filepath.Join(aliceHome, "Maildir", "example.com", "alice", "Maildir", "cur", "alice.eml"))
	assert.NoFileExists(t, filepath.Join(aliceHome, "Maildir", "example.net", "bob", "Maildir", "cur", "bob.eml"))
}

func TestRunMaildirMigrationSkipsDeprovisionedTenantBeforeActiveDuplicateID(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	defer store.Close() //nolint:errcheck

	legacy := t.TempDir()
	aliceHome := filepath.Join(t.TempDir(), "alice")
	saveAgentTenantIdentity(t, store, "tenant-1", "alice", aliceHome)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{
				Id:       "tenant-1",
				Username: "old-alice",
				Status:   "deprovisioned",
				Emails: []*agentv1.EmailAccount{
					{Address: "old@example.com"},
				},
			},
			{
				Id:       "tenant-1",
				Username: "alice",
				Status:   "active",
				Emails: []*agentv1.EmailAccount{
					{Address: "alice@example.com"},
				},
			},
		},
	}))
	seedAgentLegacyMaildir(t, legacy, "example.com", "alice", "cur/alice.eml", "alice")

	runMaildirMigrationWithRunner(context.Background(), store, migrate.New(nil).WithLegacyRoot(legacy))

	assert.FileExists(t, filepath.Join(aliceHome, "Maildir", "example.com", "alice", "Maildir", "cur", "alice.eml"))
	assert.NoDirExists(t, filepath.Join(legacy, "example.com", "alice", "Maildir"))
}

func TestRunMaildirMigrationReloadFailureIsNonFatal(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	defer store.Close() //nolint:errcheck

	legacy := t.TempDir()
	home := filepath.Join(t.TempDir(), "alice")
	saveAgentTenantIdentity(t, store, "tenant-1", "alice", home)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "tenant-1",
			Username: "alice",
			Status:   "active",
			Emails: []*agentv1.EmailAccount{
				{Address: "alice@example.com"},
			},
		}},
	}))
	seedAgentLegacyMaildir(t, legacy, "example.com", "alice", "cur/message.eml", "body")
	reloader := &failingMailMigrationReloader{err: errors.New("unit not started")}

	runMaildirMigrationWithRunner(context.Background(), store, migrate.New(reloader).WithLegacyRoot(legacy))

	assert.FileExists(t, filepath.Join(home, "Maildir", "example.com", "alice", "Maildir", "cur", "message.eml"))
	assert.Equal(t, 1, reloader.dovecotCalls)
	assert.Equal(t, 1, reloader.postfixCalls)
}

type failingMailMigrationReloader struct {
	err          error
	dovecotCalls int
	postfixCalls int
}

func (f *failingMailMigrationReloader) ReloadDovecot(context.Context) error {
	f.dovecotCalls++
	return f.err
}

func (f *failingMailMigrationReloader) ReloadPostfix(context.Context) error {
	f.postfixCalls++
	return f.err
}

func saveAgentTenantIdentity(t *testing.T, store *state.Store, tenantID, username, home string) {
	t.Helper()
	uid := os.Getuid()
	if uid == 0 {
		uid = 1
	}
	gid := os.Getgid()
	if gid == 0 {
		gid = 1
	}
	require.NoError(t, store.SaveTenantIdentity(state.TenantIdentity{
		TenantID:   tenantID,
		Username:   username,
		HomeDir:    home,
		UID:        uid,
		GID:        gid,
		ResolvedAt: time.Now().UTC(),
	}))
}

func seedAgentLegacyMaildir(t *testing.T, root, domain, local, name, body string) {
	t.Helper()
	for _, subdir := range []string{"cur", "new", "tmp"} {
		require.NoError(t, os.MkdirAll(filepath.Join(root, domain, local, "Maildir", subdir), 0700))
	}
	path := filepath.Join(root, domain, local, "Maildir", name)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
	require.NoError(t, os.WriteFile(path, []byte(body), 0600))
}

func TestResolveCoreSchedulingOffWhenNotRequested(t *testing.T) {
	nsjailProbed := false
	enabled, reason := resolveCoreScheduling(false, yes, func() bool { nsjailProbed = true; return true })
	require.False(t, enabled)
	require.Empty(t, reason)
	// The nsjail probe forks a process; a node that never asked for core
	// scheduling must not pay for it on every start.
	require.False(t, nsjailProbed)
}

func TestResolveCoreSchedulingOnWhenKernelAndNsjailSupportIt(t *testing.T) {
	enabled, reason := resolveCoreScheduling(true, yes, yes)
	require.True(t, enabled)
	require.Empty(t, reason)
}

func TestResolveCoreSchedulingOffWhenKernelLacksSupport(t *testing.T) {
	nsjailProbed := false
	enabled, reason := resolveCoreScheduling(true, no, func() bool { nsjailProbed = true; return true })
	require.False(t, enabled)
	require.Contains(t, reason, "kernel")
	require.False(t, nsjailProbed)
}

func TestResolveCoreSchedulingOffWhenNsjailLacksSupport(t *testing.T) {
	enabled, reason := resolveCoreScheduling(true, yes, no)
	require.False(t, enabled)
	require.Contains(t, reason, "nsjail")
}

func TestNsjailHelpSupportsCoreScheduling(t *testing.T) {
	tests := []struct {
		name   string
		output string
		want   bool
	}{
		{
			name:   "supported option",
			output: "  --use_core_scheduling  Enable Linux core scheduling\n",
			want:   true,
		},
		{
			name:   "bare field name in prose",
			output: "this build does not support use_core_scheduling\n",
			want:   false,
		},
		{
			name:   "unrelated help",
			output: "Usage: nsjail [options]\n",
			want:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, nsjailHelpSupportsCoreScheduling([]byte(tt.output)))
		})
	}
}

func TestNsjailSupportsCoreSchedulingUsesCompleteHelpOutput(t *testing.T) {
	tests := []struct {
		name    string
		script  string
		timeout time.Duration
		want    bool
	}{
		{
			name:   "supported option on stdout with zero exit",
			script: "printf '%s\\n' '  --use_core_scheduling  Enable Linux core scheduling'\n",
			want:   true,
		},
		{
			name:   "supported option on stderr with zero exit",
			script: "printf '%s\\n' '  --use_core_scheduling  Enable Linux core scheduling' >&2\n",
			want:   true,
		},
		{
			name:   "supported option with nonzero exit",
			script: "printf '%s\\n' '  --use_core_scheduling  Enable Linux core scheduling'\nexit 1\n",
			want:   false,
		},
		{
			name:   "unsupported option",
			script: "printf '%s\\n' 'Usage: nsjail [options]'\n",
			want:   false,
		},
		{
			name:    "partial output before timeout",
			script:  "printf '%s\\n' '  --use_core_scheduling  Enable Linux core scheduling'\nexec /bin/sleep 5\n",
			timeout: 100 * time.Millisecond,
			want:    false,
		},
		{
			name:   "partial output before signal",
			script: "printf '%s\\n' '  --use_core_scheduling  Enable Linux core scheduling'\nkill -TERM $$\n",
			want:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			binary := filepath.Join(dir, "nsjail")
			require.NoError(t, os.WriteFile(binary, []byte("#!/bin/sh\n"+tt.script), 0755))
			t.Setenv("PATH", dir)

			ctx := context.Background()
			if tt.timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tt.timeout)
				defer cancel()
			}

			assert.Equal(t, tt.want, nsjailSupportsCoreScheduling(ctx))
		})
	}
}

func TestNsjailSupportsCoreSchedulingWithoutBinary(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	assert.False(t, nsjailSupportsCoreScheduling(context.Background()))
}

// yes and no are capability probes with a fixed answer.
func yes() bool { return true }
func no() bool  { return false }

func TestHostCapabilities(t *testing.T) {
	tests := []struct {
		name         string
		webProvider  string
		dnsProvider  string
		platformID   string
		wafReady     bool
		staticsReady bool
		want         []string
	}{
		{name: "nginx with a converged WAF tree", webProvider: "nginx", wafReady: true, want: []string{"waf", "page_cache_v1"}},
		{name: "nginx without the WAF tree", webProvider: "nginx", wafReady: false, want: []string{"page_cache_v1"}},
		{name: "provider spelling is normalised", webProvider: "  NGINX ", wafReady: true, want: []string{"waf", "page_cache_v1"}},
		// Only the nginx provisioner renders ModSecurity directives, so no
		// other web provider can serve a per-domain WAF however ready the
		// host tree looks.
		{name: "non-nginx web provider", webProvider: "none", wafReady: true, want: nil},
		// The DNS cluster token means the RPC is supported, not that the
		// node is ready, so it follows configuration alone.
		{name: "knot provisioner", webProvider: "nginx", dnsProvider: "knot", wafReady: true, want: []string{"waf", "dns_cluster_v1", "page_cache_v1"}},
		{name: "knot spelling is normalised", dnsProvider: " Knot ", want: []string{"dns_cluster_v1"}},
		{name: "no dns provisioner", webProvider: "nginx", dnsProvider: "", wafReady: true, want: []string{"waf", "page_cache_v1"}},
		// Static sites need the nginx provisioner, a node of the Debian
		// family and an nginx that refuses control bytes in an address.
		{name: "static sites", webProvider: "nginx", platformID: "debian", staticsReady: true, want: []string{"static_sites_v1", "static_revisions_v1", "page_cache_v1"}},
		{name: "static sites, provider spelling", webProvider: " Nginx ", platformID: "debian", staticsReady: true, want: []string{"static_sites_v1", "static_revisions_v1", "page_cache_v1"}},
		{name: "static sites on an old nginx", webProvider: "nginx", platformID: "debian", want: []string{"page_cache_v1"}},
		{name: "static sites on rhel", webProvider: "nginx", platformID: "rhel", staticsReady: true, want: []string{"page_cache_v1"}},
		{name: "static sites on an unknown platform", webProvider: "nginx", staticsReady: true, want: []string{"page_cache_v1"}},
		{name: "static sites without nginx", webProvider: "none", platformID: "debian", staticsReady: true, want: nil},
		{name: "everything", webProvider: "nginx", dnsProvider: "knot", platformID: "debian", wafReady: true, staticsReady: true, want: []string{"waf", "static_sites_v1", "static_revisions_v1", "dns_cluster_v1", "page_cache_v1"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := hostCapabilities(tt.webProvider, tt.dnsProvider, tt.platformID, false,
				func() bool { return tt.wafReady }, func() bool { return tt.staticsReady })
			require.Equal(t, tt.want, got)
		})
	}
}

// The probe runs once per heartbeat, so it must not be consulted when the
// web provider rules the capability out anyway.
func TestHostCapabilitiesSkipsProbeForNonNginx(t *testing.T) {
	probed := false
	probe := func() bool { probed = true; return true }
	hostCapabilities("none", "knot", "debian", false, probe, probe)
	require.False(t, probed)
}

func stateEncryptorTestConfig(t *testing.T) *config.Config {
	t.Helper()
	dir := t.TempDir()
	return &config.Config{
		CertsDir: filepath.Join(dir, "certs"),
		State: config.StateConfig{
			Path:    filepath.Join(dir, "lib", "agent.state"),
			KeyPath: filepath.Join(dir, "etc", "state.key"),
		},
	}
}

func stateEncryptorTestEmitter(t *testing.T, st *state.Store) (*state.Outbox, *control.Emitter) {
	t.Helper()
	outbox, err := state.NewOutbox(st, 10)
	require.NoError(t, err)
	eventEmitter, err := control.NewEmitter(outbox, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)
	return outbox, eventEmitter
}

func TestOpenStateEncryptorCreatesStateKeyOnFreshNode(t *testing.T) {
	cfg := stateEncryptorTestConfig(t)
	st, err := state.Open(cfg.State.Path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	outbox, eventEmitter := stateEncryptorTestEmitter(t, st)

	enc, err := openStateEncryptor(st, cfg, eventEmitter)
	require.NoError(t, err)
	require.NotNil(t, enc)

	info, err := os.Lstat(cfg.State.KeyPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	entries, err := outbox.Drain(10)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

// A data key that cannot be unwrapped keeps the agent running with the
// sealed-secret features off, and the panel hears about it.
func TestOpenStateEncryptorReportsUnavailableKeyToPanel(t *testing.T) {
	cfg := stateEncryptorTestConfig(t)
	st, err := state.Open(cfg.State.Path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	outbox, eventEmitter := stateEncryptorTestEmitter(t, st)

	_, err = openStateEncryptor(st, cfg, eventEmitter)
	require.NoError(t, err)
	require.NoError(t, os.Remove(cfg.State.KeyPath))

	enc, err := openStateEncryptor(st, cfg, eventEmitter)
	require.ErrorIs(t, err, state.ErrStateKeyMissing)
	assert.Nil(t, enc)

	entries, err := outbox.Drain(10)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	var got panelv1.Event
	require.NoError(t, proto.Unmarshal(entries[0].Data, &got))
	assert.Equal(t, "state_key_unavailable", got.EventType)
	assert.Equal(t, "error", got.Severity)
	assert.Contains(t, got.Message, cfg.State.KeyPath)
}

func TestOpenStateEncryptorWithoutEmitterStillReturnsError(t *testing.T) {
	cfg := stateEncryptorTestConfig(t)
	st, err := state.Open(cfg.State.Path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	_, err = openStateEncryptor(st, cfg, nil)
	require.NoError(t, err)
	require.NoError(t, os.Remove(cfg.State.KeyPath))

	enc, err := openStateEncryptor(st, cfg, nil)
	require.ErrorIs(t, err, state.ErrStateKeyMissing)
	assert.Nil(t, enc)
}

func TestBuildDAVExtraRoutesMountsUnavailableDraftHandlerWithoutStateEncryptor(t *testing.T) {
	cfg := &config.Config{}
	cfg.DAV.Draft.Enabled = true

	routes, err := buildDAVExtraRoutes(context.Background(), cfg, nil, nil, nil, nil, func(context.Context, *config.Config, *state.Store, *state.Encryptor, *control.Emitter) (http.Handler, error) {
		return nil, fmt.Errorf("draft route: %w", errStateEncryptorUnavailable)
	})
	require.NoError(t, err)
	require.Contains(t, routes, drafthttp.RoutePrefix)

	req := httptest.NewRequest(http.MethodGet, drafthttp.RoutePrefix+uuid.NewString(), nil)
	req = req.WithContext(backend.ContextWithAuth(req.Context(), state.TenantIdentity{
		TenantID: "tenant-1",
		Username: "alice@example.org",
	}))
	rec := httptest.NewRecorder()
	routes[drafthttp.RoutePrefix].ServeHTTP(rec, req)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

func TestBuildDraftIMAPManagerWithoutStateEncryptorIsUnavailable(t *testing.T) {
	orig := detectDraftPlatform
	t.Cleanup(func() {
		detectDraftPlatform = orig
	})
	detectDraftPlatform = func() (platform.Platform, error) {
		return platform.NewDebianProvider("debian", "12", platform.NewMockExecutor()), nil
	}

	mgr, err := buildDraftIMAPManager(context.Background(), &config.Config{}, nil, nil, nil)
	require.ErrorIs(t, err, errStateEncryptorUnavailable)
	assert.Nil(t, mgr)
	assert.True(t, draftBackendUnavailable(err), "the webmail import path must degrade instead of failing startup")
}

// Without the ACL manager the engine offers Redis with no per-tenant user,
// so a node that cannot seal ACL passwords must not offer Redis at all.
func TestWireRedisACLWithholdsRedisWithoutStateEncryptor(t *testing.T) {
	engine := &apps.Engine{Redis: apps.RedisConfig{Enabled: true, Host: "127.0.0.1", Port: 6379}}

	wireRedisACL(engine, config.RedisAppCfg{Enabled: true, Host: "127.0.0.1", Port: 6379}, nil, nil, state.ErrLegacyKeyLost)

	assert.Nil(t, engine.RedisACL)
	assert.False(t, engine.Redis.Enabled, "Redis must be withheld from installs when tenant ACL users cannot be provisioned")
	assert.False(t, apps.DefaultRedisProbe(engine.Redis))
}

func TestWireRedisACLInstallsManagerWithStateEncryptor(t *testing.T) {
	cfg := stateEncryptorTestConfig(t)
	st, err := state.Open(cfg.State.Path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	enc, err := openStateEncryptor(st, cfg, nil)
	require.NoError(t, err)
	engine := &apps.Engine{Redis: apps.RedisConfig{Enabled: true, Host: "127.0.0.1", Port: 6379}}

	wireRedisACL(engine, config.RedisAppCfg{Enabled: true, Host: "127.0.0.1", Port: 6379}, st, enc, nil)

	assert.NotNil(t, engine.RedisACL)
	assert.True(t, engine.Redis.Enabled)
}

// With a named admin and no shared password the probe must log in as that
// admin, or every install on the node goes without Redis.
func TestWireRedisACLProbesWithAdminCredentials(t *testing.T) {
	cfg := stateEncryptorTestConfig(t)
	st, err := state.Open(cfg.State.Path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	enc, err := openStateEncryptor(st, cfg, nil)
	require.NoError(t, err)
	engine := &apps.Engine{}

	wireRedisACL(engine, config.RedisAppCfg{Enabled: true, Host: "127.0.0.1", Port: 6379,
		ACLAdminUser: "phpanel", ACLAdminPassword: "secret"}, st, enc, nil)

	assert.Equal(t, apps.RedisConfig{Enabled: true, Host: "127.0.0.1", Port: 6379,
		ACLAdminUser: "phpanel", Password: "secret"}, engine.Redis)
}

// Runs against a disposable server, see AGENTS.md.
func TestTenantRedisPasswordReplacesOldOneWithLiveRedis(t *testing.T) {
	port, err := strconv.Atoi(os.Getenv("PHPANEL_TEST_REDIS_PORT"))
	if err != nil {
		t.Skip("PHPANEL_TEST_REDIS_PORT is not set")
	}
	cfg := stateEncryptorTestConfig(t)
	st, err := state.Open(cfg.State.Path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	enc, err := openStateEncryptor(st, cfg, nil)
	require.NoError(t, err)
	engine := &apps.Engine{}
	wireRedisACL(engine, config.RedisAppCfg{Enabled: true, Host: "127.0.0.1", Port: port, Password: os.Getenv("PHPANEL_TEST_REDIS_PASSWORD")}, st, enc, nil)
	require.NoError(t, st.PutRedisQuota("dave", 1))
	creds, err := engine.RedisACL.Ensure(t.Context(), "dave")
	require.NoError(t, err)
	_, err = apps.RedisDo(engine.Redis, "ACL", "SETUSER", creds.User, ">earlier")
	require.NoError(t, err)
	login := func(password string) apps.RedisConfig {
		return apps.RedisConfig{Enabled: true, Host: "127.0.0.1", Port: port, ACLAdminUser: creds.User, Password: password}
	}
	require.True(t, apps.DefaultRedisProbe(login("earlier")))

	_, err = engine.RedisACL.Ensure(t.Context(), "dave")
	require.NoError(t, err)

	assert.False(t, apps.DefaultRedisProbe(login("earlier")), "an old password must stop working")
	assert.True(t, apps.DefaultRedisProbe(login(creds.Password)))

	// The production wiring refuses a first login for an account that is gone.
	require.NoError(t, apps.RemoveRedisTenant(t.Context(), st, engine.Redis, "dave"))
	_, err = engine.RedisACL.Ensure(t.Context(), "dave")
	require.Error(t, err)
}

func TestLoadAgentKeyPreservesIdentityOnMigrationFailure(t *testing.T) {
	for _, registered := range []bool{false, true} {
		t.Run(fmt.Sprintf("registered=%t", registered), func(t *testing.T) {
			cfg := stateEncryptorTestConfig(t)
			cfg.Registered = registered
			require.NoError(t, os.MkdirAll(cfg.CertsDir, 0o700))
			keyPath := filepath.Join(cfg.CertsDir, "agent-key.pem")
			_, err := identity.GenerateAndSaveKey(keyPath)
			require.NoError(t, err)
			before, err := os.ReadFile(keyPath)
			require.NoError(t, err)
			st, err := state.Open(cfg.State.Path)
			require.NoError(t, err)
			defer st.Close()
			// An unreadable legacy wrapping is still recovery material.
			require.NoError(t, st.Set("encryption", "encrypted_dek", []byte("corrupt")))
			_, encErr := openStateEncryptor(st, cfg, nil)
			require.ErrorIs(t, encErr, state.ErrLegacyMigrationPending)
			key, err := loadAgentKey(cfg, encErr)
			require.ErrorIs(t, err, state.ErrLegacyMigrationPending)
			assert.Nil(t, key)
			after, err := os.ReadFile(keyPath)
			require.NoError(t, err)
			assert.Equal(t, before, after, "startup must stop before bootstrap or renewal can replace recovery material")
		})
	}
}

func TestLoadAgentKeyStillRotatesUnregisteredIdentity(t *testing.T) {
	for _, encErr := range []error{nil, state.ErrStateKeyMissing, state.ErrStateKeyMismatch} {
		t.Run(fmt.Sprint(encErr), func(t *testing.T) {
			cfg := stateEncryptorTestConfig(t)
			first, err := loadAgentKey(cfg, nil)
			require.NoError(t, err)
			second, err := loadAgentKey(cfg, encErr)
			require.NoError(t, err)
			assert.False(t, first.Equal(second), "bootstrap restarts must still invalidate the old CSR after migration")
			cfg.Registered = true
			loaded, err := loadAgentKey(cfg, encErr)
			require.NoError(t, err)
			assert.True(t, second.Equal(loaded))
		})
	}
}

func TestWaitForLegacyMigration(t *testing.T) {
	for _, recoverKey := range []bool{false, true} {
		t.Run(fmt.Sprintf("recover=%t", recoverKey), func(t *testing.T) {
			dir := t.TempDir()
			st, err := state.Open(filepath.Join(dir, "agent.state"))
			require.NoError(t, err)
			defer st.Close()
			files := state.KeyFiles{
				StateKey: filepath.Join(dir, "state.key"), LegacyAgentKey: filepath.Join(dir, "agent-key.pem"), LegacyMachineID: filepath.Join(dir, "machine-id"),
			}
			// The pre-migration golden fixture also used by internal/state tests.
			require.NoError(t, os.WriteFile(files.LegacyAgentKey, []byte("legacy-agent-key-test-vector\n"), 0o600))
			require.NoError(t, os.WriteFile(files.LegacyMachineID, []byte("0123456789abcdef0123456789abcdef\n"), 0o600))
			wrapped, err := hex.DecodeString("d4790573d8476b6460498bd8a26ff6dbc90c435d95333a1411169b1b860377f80612f9757c54940e66ea8a4ed191963aff44c4a3d5844b2784013a28")
			require.NoError(t, err)
			require.NoError(t, st.Set("encryption", "encrypted_dek", wrapped))
			require.NoError(t, os.WriteFile(files.StateKey, make([]byte, 32), 0o600))
			require.NoError(t, os.Chmod(files.StateKey, 0o640))
			open := func() (*state.Encryptor, error) { return state.NewEncryptor(st, files) }
			_, err = open()
			require.ErrorIs(t, err, state.ErrLegacyMigrationPending)

			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				var enc *state.Encryptor
				var waitErr error
				done := make(chan struct{})
				go func() {
					enc, waitErr = waitForLegacyMigration(ctx, open)
					close(done)
				}()
				time.Sleep(time.Minute)
				synctest.Wait()
				select {
				case <-done:
					t.Fatal("a pending migration must wait, not trigger automatic rollback")
				default:
				}
				if recoverKey {
					require.NoError(t, os.Chmod(files.StateKey, 0o600))
				} else {
					cancel()
				}
				<-done
				if !recoverKey {
					require.ErrorIs(t, waitErr, context.Canceled)
					return
				}
				require.NoError(t, waitErr)
				sealed, err := hex.DecodeString("9b8b966ff722f88cdc9208bb3ce546a3a957a2a7cc272e3a3484b7ae77711ec78bea4fea0d63169a0f8d7a479c19353b")
				require.NoError(t, err)
				plain, err := enc.Open(sealed)
				require.NoError(t, err)
				assert.Equal(t, "legacy-sealed-secret", string(plain))
			})
		})
	}
}

// SetFleetConfig stores the panel's ACME email in the fleet store; the ACME
// client must read it from there on every use, falling back to agent.yaml,
// so a push takes effect without restarting the agent.
func TestNewACMEClientFollowsFleetEmail(t *testing.T) {
	st, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	defer st.Close()
	fleet, err := fleetcfg.Open(st)
	require.NoError(t, err)
	cfg := &config.Config{}

	client, err := newACMEClient(nil, fleet, cfg)
	require.NoError(t, err)
	assert.False(t, client.Ready(), "no fleet and no local email")

	require.NoError(t, fleet.Set(fleetcfg.Settings{ACMEEmail: "fleet@example.com"}))
	assert.True(t, client.Ready())
	assert.Equal(t, "fleet@example.com", client.Email())

	cfg.SSL.ACME.Email = "local@example.com"
	require.NoError(t, fleet.Set(fleetcfg.Settings{}))
	assert.Equal(t, "local@example.com", client.Email(), "an empty fleet value falls back to agent.yaml")
}

// A custom provider's CA bundle is read at start; an unusable bundle stops
// the agent instead of falling back to the system roots.
func TestNewACMEClientCustomProviderReadsCABundle(t *testing.T) {
	st, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	defer st.Close()
	fleet, err := fleetcfg.Open(st)
	require.NoError(t, err)
	bundle := filepath.Join(t.TempDir(), "root.pem")
	require.NoError(t, os.WriteFile(bundle, []byte("not a certificate\n"), 0o600))
	cfg := &config.Config{}
	cfg.SSL.ACME.Provider = "custom"
	cfg.SSL.ACME.DirectoryURL = "https://192.0.2.10:14000/dir"
	cfg.SSL.ACME.CABundle = bundle

	_, err = newACMEClient(nil, fleet, cfg)
	require.ErrorContains(t, err, "ssl.acme.ca_bundle")

	cfg.SSL.ACME.CABundle = ""
	client, err := newACMEClient(nil, fleet, cfg)
	require.NoError(t, err)
	require.NoError(t, fleet.Set(fleetcfg.Settings{ACMEEmail: "fleet@example.com"}))
	assert.Equal(t, "fleet@example.com", client.Email(), "the custom client follows the fleet email too")
}

func TestRunHostCertLoopRefreshesOnACMEEmailChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		changed := make(chan struct{}, 1)
		var initial, later atomic.Int64
		done := make(chan struct{})
		go func() {
			defer close(done)
			runHostCertLoop(ctx, changed, func(_ context.Context, first bool) {
				if first {
					initial.Add(1)
				} else {
					later.Add(1)
				}
			})
		}()

		synctest.Wait()
		assert.Zero(t, initial.Load()+later.Load(), "the first attempt waits for nginx and mail to start")
		time.Sleep(hostCertStartDelay)
		synctest.Wait()
		assert.Equal(t, int64(1), initial.Load())

		changed <- struct{}{}
		synctest.Wait()
		assert.Equal(t, int64(1), later.Load(), "an ACME email push retries without waiting for the next tick")

		time.Sleep(hostCertInterval)
		synctest.Wait()
		assert.Equal(t, int64(2), later.Load())

		cancel()
		<-done
	})
}

func TestRuntimeHealthEmitterConfirmsEnqueue(t *testing.T) {
	for _, closed := range []bool{false, true} {
		t.Run(fmt.Sprintf("closed=%t", closed), func(t *testing.T) {
			store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
			require.NoError(t, err)
			defer store.Close()
			outbox, err := state.NewOutbox(store, 10)
			require.NoError(t, err)
			emitter, err := control.NewEmitter(outbox, slog.Default())
			require.NoError(t, err)
			if closed {
				require.NoError(t, store.Close())
			}
			accepted := runtimeProgressEmitterFor(emitter).EmitRuntimeHealth(phpruntime.HealthEvent{
				Type: phpruntime.EventRuntimeRecovered, TenantID: "tenant-1",
			})
			assert.Equal(t, !closed, accepted)
			if !closed {
				entries, err := outbox.Drain(10)
				require.NoError(t, err)
				require.Len(t, entries, 1)
				var event panelv1.Event
				require.NoError(t, proto.Unmarshal(entries[0].Data, &event))
				assert.Equal(t, "runtime_recovered", event.EventType)
			}
		})
	}
}

// The page cache needs the nginx provisioner and CacheService, which the
// static profile refuses.
func TestHostCapabilitiesPageCache(t *testing.T) {
	for _, tt := range []struct {
		name          string
		webProvider   string
		staticProfile bool
		want          bool
	}{
		{name: "nginx", webProvider: "nginx", want: true},
		{name: "provider spelling", webProvider: " NGINX ", want: true},
		{name: "static profile", webProvider: "nginx", staticProfile: true, want: false},
		{name: "no web provider", webProvider: "none", want: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := hostCapabilities(tt.webProvider, "", "debian", tt.staticProfile, no, no)
			require.Equal(t, tt.want, slices.Contains(got, capabilityPageCache), got)
		})
	}
}
