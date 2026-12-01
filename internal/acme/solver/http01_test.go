package solver_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/acme/solver"
)

func TestHTTP01Present(t *testing.T) {
	webroot := t.TempDir()
	s := solver.NewHTTP01(map[string]solver.Webroot{
		"example.com": {Base: webroot, Dir: webroot},
	})

	err := s.Present(context.Background(), "example.com", "test-token", "test-token.thumbprint")
	require.NoError(t, err)

	challengeDir := filepath.Join(webroot, ".well-known", "acme-challenge")
	data, err := os.ReadFile(filepath.Join(challengeDir, "test-token"))
	require.NoError(t, err)
	assert.Equal(t, "test-token.thumbprint", string(data))
}

func TestHTTP01CleanUp(t *testing.T) {
	webroot := t.TempDir()
	s := solver.NewHTTP01(map[string]solver.Webroot{
		"example.com": {Base: webroot, Dir: webroot},
	})

	require.NoError(t, s.Present(context.Background(), "example.com", "test-token", "test-token.thumbprint"))
	require.NoError(t, s.CleanUp(context.Background(), "example.com", "test-token", "test-token.thumbprint"))

	challengeFile := filepath.Join(webroot, ".well-known", "acme-challenge", "test-token")
	_, err := os.Stat(challengeFile)
	assert.True(t, os.IsNotExist(err))
}

func TestHTTP01PresentUnknownDomain(t *testing.T) {
	s := solver.NewHTTP01(map[string]solver.Webroot{})

	err := s.Present(context.Background(), "unknown.com", "token", "keyAuth")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "no webroot configured")
}
