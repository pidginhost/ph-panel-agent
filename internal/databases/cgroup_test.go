package databases

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

func TestDatabaseAccessBindsTenantCgroup(t *testing.T) {
	svc := newCredentialTestService(t).WithTenantCgroupBase(t.TempDir())
	desired, err := orchestrator.LoadDesiredState(svc.store)
	require.NoError(t, err)
	desired.Tenants[0].Username = "alice"
	require.NoError(t, orchestrator.SaveDesiredState(svc.store, desired))
	_, cred, err := svc.databaseAccess("tenant-1", "app_db")
	require.NoError(t, err)
	out, _, err := tenantcmd.Run(context.Background(), tenantcmd.Spec{Timeout: time.Second, Credential: cred}, "/bin/sh", "-c", "printf reached")
	require.Error(t, err)
	assert.Empty(t, out)
}

func TestCpanelImportBindsTenantCgroup(t *testing.T) {
	svc := NewService(nil).WithTenantCgroupBase(t.TempDir())
	svc.runImport = runCpanelImportCommand
	cred := &tenantcmd.Credential{UID: 1001, GID: 1001}
	err := svc.ImportCpanelDump(context.Background(), cred, "alice", "mariadb", "app_db", "app_user", "", strings.NewReader("SELECT 1;"))
	require.ErrorContains(t, err, "cgroup")
}
