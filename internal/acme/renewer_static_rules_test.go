package acme_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/acme"
	"github.com/pidginhost/ph-panel-agent/internal/acme/solver"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
)

// TestRenewalPutsBackMissingStaticRules proves a renewal's nginx -t does not
// fail on a static site's missing rules file: the guarded web provisioner
// puts it back first, even in a new process that has not provisioned yet.
func TestRenewalPutsBackMissingStaticRules(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "sites-enabled")
	staticDir := filepath.Join(root, "static")
	require.NoError(t, os.MkdirAll(configDir, 0o755))
	rulesPath := filepath.Join(staticDir, "static.example.conf")
	include := "include " + rulesPath + ";"
	require.NoError(t, os.WriteFile(filepath.Join(configDir, "static.example.conf"),
		[]byte("server {\n    server_name static.example;\n    "+include+"\n}\n"), 0o644))
	web := nginx.NewProvisioner(configDir, "/run/phpanel", filepath.Join(root, "certs"), nil).WithStaticDir(staticDir)
	t.Cleanup(web.GuardStaticRules())

	store := openTestStore(t)
	bundles := acme.NewBundleStore(store)
	require.NoError(t, bundles.Put(&acme.BundleRecord{
		BundleID: "bundle", TenantID: "tenant", Domains: []string{"site.example"},
		ChallengeType: "http-01", ExpiresAt: time.Now().Add(time.Hour),
	}))
	data, err := proto.Marshal(&agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "tenant", Username: "alice", Domains: []*agentv1.Domain{{Name: "site.example", SslEnabled: true}},
	}}})
	require.NoError(t, err)
	require.NoError(t, store.Set("desired_state", "current", data))
	cert, key := makeTestCert(t, time.Now().Add(90*24*time.Hour), "site.example")
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("nginx", func([]string) (platform.CmdResult, error) {
		vhost, err := os.ReadFile(filepath.Join(configDir, "static.example.conf"))
		require.NoError(t, err)
		if strings.Contains(string(vhost), include) && !fileExists(rulesPath) {
			return platform.CmdResult{ExitCode: 1, Stderr: "open() " + rulesPath + " failed"}, nil
		}
		return platform.CmdResult{}, nil
	})
	exec.Register("systemctl", platform.CmdResult{}, nil)
	r := acme.NewRenewer(acme.RenewerConfig{
		BundleStore: bundles, StateStore: store, CertDir: t.TempDir(), HomeBase: t.TempDir(),
		Platform:  platform.NewDebianProvider("debian", "13", exec),
		SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider { return nil },
		Issuer:    &acme.MockIssuer{CertPEM: cert, KeyPEM: key},
	})
	count, err := r.CheckAndRenew(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, count)
	assert.FileExists(t, rulesPath)
	assert.True(t, web.StaticStatus("static.example").Loaded, "the renewal's reload loaded the vhost")
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
