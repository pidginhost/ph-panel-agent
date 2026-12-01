package systemd_test

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The rollback unit runs from OnFailure=. It must consume the previous
// binary, so a broken .prev cannot be restored again on every failure, and
// must not block on starting the unit whose failure triggered it.
func TestRollbackConsumesPreviousBinaryAndDoesNotBlock(t *testing.T) {
	data, err := os.ReadFile("phpanel-agent-rollback.service")
	require.NoError(t, err)
	unit := string(data)
	assert.Contains(t, unit, "mv -f /var/lib/phpanel/bin/phpanel-agent.prev /var/lib/phpanel/bin/phpanel-agent")
	assert.NotContains(t, unit, "cp /var/lib/phpanel/bin/phpanel-agent.prev")
	assert.Contains(t, unit, "systemctl --no-block start phpanel-agent.service")
}

// An agent older than 1.2.0 cannot read DNS cluster state, so the unit asks
// the operator tool before it restores the previous binary.
func TestRollbackChecksDNSClusterFloorFirst(t *testing.T) {
	data, err := os.ReadFile("phpanel-agent-rollback.service")
	require.NoError(t, err)
	unit := string(data)
	check := strings.Index(unit, "/var/lib/phpanel/bin/phpanel-agent-tool check-rollback --binary /var/lib/phpanel/bin/phpanel-agent.prev")
	restore := strings.Index(unit, "mv -f /var/lib/phpanel/bin/phpanel-agent.prev")
	require.GreaterOrEqual(t, check, 0)
	assert.Less(t, check, restore)
}
