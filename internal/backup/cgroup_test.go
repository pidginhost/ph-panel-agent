package backup

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

func TestDatabaseClientBindsTenantCgroup(t *testing.T) {
	r := NewRunner(nil, nil, t.TempDir()).WithTenantCgroupBase(t.TempDir())
	r.credential = func(string) (*tenantcmd.Credential, error) {
		return &tenantcmd.Credential{UID: 1001, GID: 1001}, nil
	}
	client, err := r.databaseClient("alice", DatabaseRef{Engine: "mariadb", Name: "app_db", Username: "app_user", Password: "fixture"})
	require.NoError(t, err)
	out, _, err := tenantcmd.Run(context.Background(), client.spec(time.Second), "/bin/sh", "-c", "printf reached")
	require.Error(t, err)
	assert.Empty(t, out)
}
