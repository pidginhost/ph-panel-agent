package platform_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

func TestDetectDebian(t *testing.T) {
	dir := t.TempDir()
	osRelease := filepath.Join(dir, "os-release")
	require.NoError(t, os.WriteFile(osRelease, []byte(`ID=debian
VERSION_ID="12"
`), 0644))

	p, err := platform.DetectFromFile(osRelease)
	require.NoError(t, err)
	assert.Equal(t, "debian", p.ID())
	assert.Equal(t, "debian-12", p.String())
}

func TestDetectUbuntu(t *testing.T) {
	dir := t.TempDir()
	osRelease := filepath.Join(dir, "os-release")
	require.NoError(t, os.WriteFile(osRelease, []byte(`ID=ubuntu
VERSION_ID="24.04"
`), 0644))

	p, err := platform.DetectFromFile(osRelease)
	require.NoError(t, err)
	assert.Equal(t, "debian", p.ID()) // Ubuntu uses DebianProvider
}

func TestDetectRHEL(t *testing.T) {
	dir := t.TempDir()
	osRelease := filepath.Join(dir, "os-release")
	require.NoError(t, os.WriteFile(osRelease, []byte(`ID=almalinux
VERSION_ID="9.3"
ID_LIKE="rhel centos fedora"
`), 0644))

	p, err := platform.DetectFromFile(osRelease)
	require.NoError(t, err)
	assert.Equal(t, "rhel", p.ID())
}

func TestDetectUnsupported(t *testing.T) {
	dir := t.TempDir()
	osRelease := filepath.Join(dir, "os-release")
	require.NoError(t, os.WriteFile(osRelease, []byte(`ID=archlinux
`), 0644))

	_, err := platform.DetectFromFile(osRelease)
	assert.Error(t, err)
}
