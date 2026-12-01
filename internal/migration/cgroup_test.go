package migration

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/databases"
)

func TestDatabaseImporterRequiresTenantCgroup(t *testing.T) {
	svc := databases.NewService(nil).WithTenantCgroupBase(t.TempDir())
	err := NewDatabaseImporter(svc).ImportDump(context.Background(), Tenant{Username: "alice", UID: 1001, GID: 1001},
		"mariadb", "app_db", "app_user", "", strings.NewReader("SELECT 1;"))
	require.ErrorContains(t, err, "cgroup")
	require.NotContains(t, err.Error(), "account", "the system account must reach the cgroup binding")
}
