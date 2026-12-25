package ssl_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/ssl"
)

// A subdomain can inherit a domain's certificate. After the obsolete
// bundle is gone, the final withdrawal is the only cleanup opportunity.
func TestDroppedSiteCertificates(t *testing.T) {
	for _, action := range []string{"provision", "suspend", "delete"} {
		t.Run(action, func(t *testing.T) {
			certs, conf := t.TempDir(), t.TempDir()
			p := ssl.NewProvisioner(certs, conf, t.TempDir(), nil)
			ctx := provisioner.WithKeptSites(t.Context(), provisioner.KeptSites{
				VHosts: map[string]string{"kept.example": "b"},
			})
			tenant := &provisioner.TenantInfo{ID: "a"}
			for _, name := range []string{"gone.example", "moved.example", "kept.example"} {
				require.NoError(t, os.Mkdir(filepath.Join(certs, name), 0700))
				tenant.RemovedSubdomains = append(tenant.RemovedSubdomains, provisioner.SubdomainInfo{Name: name, SSLEnabled: true})
			}
			require.NoError(t, os.WriteFile(filepath.Join(conf, "moved.example.conf"), []byte("server {}"), 0600))
			var err error
			switch action {
			case "provision":
				_, err = p.Provision(ctx, tenant)
			case "suspend":
				_, err = p.Suspend(ctx, tenant)
			case "delete":
				tenant.Subdomains, tenant.RemovedSubdomains = tenant.RemovedSubdomains, nil
				_, err = p.Deprovision(ctx, tenant)
			}
			require.NoError(t, err)
			assert.NoDirExists(t, filepath.Join(certs, "gone.example"))
			assert.DirExists(t, filepath.Join(certs, "moved.example"))
			assert.DirExists(t, filepath.Join(certs, "kept.example"))
		})
	}
}

func TestDroppedSitePreflight(t *testing.T) {
	certs := t.TempDir()
	p := ssl.NewProvisioner(certs, t.TempDir(), t.TempDir(), nil)
	require.NoError(t, os.Mkdir(filepath.Join(certs, "old.example"), 0700))
	tenant := &provisioner.TenantInfo{
		RemovedDomains:    []provisioner.DomainInfo{{Name: "old.example"}},
		RemovedSubdomains: []provisioner.SubdomainInfo{{Name: ".."}},
	}
	_, err := p.Provision(t.Context(), tenant)
	assert.Error(t, err)
	assert.DirExists(t, filepath.Join(certs, "old.example"))
}
