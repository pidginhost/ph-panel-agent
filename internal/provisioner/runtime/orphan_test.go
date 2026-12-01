package runtime

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestOrphanKillPatternsMatchMasterAndWorkerProcesses(t *testing.T) {
	assert.Equal(t, []string{
		"/phsmoke752b7115\\.conf",
		"php-fpm: pool phsmoke752b7115($|[[:space:]])",
	}, orphanKillPatterns("phsmoke752b7115"))
}

func TestOrphanKillPatternsEscapeUsernameForRegex(t *testing.T) {
	assert.Equal(t, []string{
		"/tenant\\.one\\.conf",
		"php-fpm: pool tenant\\.one($|[[:space:]])",
	}, orphanKillPatterns("tenant.one"))
}
