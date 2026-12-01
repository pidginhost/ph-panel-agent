//go:build !linux

package runtime_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/runtime"
)

// Core scheduling is a Linux prctl. Everywhere else the probe must report
// no support so the agent never renders the field into a jail config.
func TestCoreSchedulingSupportedIsFalseOffLinux(t *testing.T) {
	assert.False(t, runtime.CoreSchedulingSupported())
}
