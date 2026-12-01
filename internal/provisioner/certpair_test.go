package provisioner_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// The public paths remain available to certificate status readers.
func readPair(t *testing.T, dir string) (cert, key string) {
	t.Helper()
	c, err := os.ReadFile(filepath.Join(dir, "cert.pem"))
	require.NoError(t, err)
	k, err := os.ReadFile(filepath.Join(dir, "key.pem"))
	require.NoError(t, err)
	return string(c), string(k)
}

// assertOneSwitch proves cert.pem and key.pem resolve through the same
// link, so one rename moves both to a new pair.
func assertOneSwitch(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{"cert.pem", "key.pem"} {
		target, err := os.Readlink(filepath.Join(dir, name))
		require.NoError(t, err, "%s must be a link through the live pair", name)
		assert.Equal(t, filepath.Join("live", name), target)
	}
	live, err := os.Readlink(filepath.Join(dir, "live"))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(live, "pair-"), live)
	info, err := os.Stat(filepath.Join(dir, "key.pem"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())
	info, err = os.Stat(filepath.Join(dir, "cert.pem"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
}

func TestInstallCertPairSwitchesBothFilesAtOnce(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "example.com")
	first, err := provisioner.InstallCertPair(dir, []byte("cert-1"), []byte("key-1"))
	require.NoError(t, err)
	require.NotNil(t, first)
	assertOneSwitch(t, dir)

	unchanged, err := provisioner.InstallCertPair(dir, []byte("cert-1"), []byte("key-1"))
	require.NoError(t, err)
	assert.Nil(t, unchanged, "an identical pair is not switched")

	second, err := provisioner.InstallCertPair(dir, []byte("cert-2"), []byte("key-2"))
	require.NoError(t, err)
	require.NotNil(t, second)
	assertOneSwitch(t, dir)
	cert, key := readPair(t, dir)
	assert.Equal(t, "cert-2", cert)
	assert.Equal(t, "key-2", key)

	require.NoError(t, second.Undo())
	cert, key = readPair(t, dir)
	assert.Equal(t, "cert-1", cert)
	assert.Equal(t, "key-1", key)
	require.NoError(t, second.Redo())
	cert, key = readPair(t, dir)
	assert.Equal(t, "cert-2", cert)
	assert.Equal(t, "key-2", key)

	_, err = provisioner.InstallCertPair(dir, []byte("cert-3"), []byte("key-3"))
	require.NoError(t, err)
	pairs, err := filepath.Glob(filepath.Join(dir, "pair-*"))
	require.NoError(t, err)
	assert.Len(t, pairs, 3, "an asynchronous reader can still need any published generation")
	for _, pair := range pairs {
		assert.FileExists(t, filepath.Join(pair, "cert.pem"))
		assert.FileExists(t, filepath.Join(pair, "key.pem"))
		assert.FileExists(t, filepath.Join(pair, "ssl_certificate.conf"))
	}
}

func TestInstallCertPairAdoptsRegularFiles(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "cert.pem"), []byte("old-cert"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "key.pem"), []byte("old-key"), 0o640))

	swap, err := provisioner.InstallCertPair(dir, []byte("new-cert"), []byte("new-key"))
	require.NoError(t, err)
	assertOneSwitch(t, dir)
	cert, key := readPair(t, dir)
	assert.Equal(t, "new-cert", cert)
	assert.Equal(t, "new-key", key)

	require.NoError(t, swap.Undo())
	cert, key = readPair(t, dir)
	assert.Equal(t, "old-cert", cert)
	assert.Equal(t, "old-key", key)
}

func TestInstallCertPairUndoWithdrawsFirstPair(t *testing.T) {
	dir := t.TempDir()
	swap, err := provisioner.InstallCertPair(dir, []byte("cert"), []byte("key"))
	require.NoError(t, err)
	require.NoError(t, swap.Undo())
	_, err = os.Stat(filepath.Join(dir, "cert.pem"))
	assert.ErrorIs(t, err, os.ErrNotExist, "nginx must see no certificate after the first pair is withdrawn")
}

func TestInstallCertPairPreservesLegacyLinks(t *testing.T) {
	for _, linkedNames := range [][]string{{"cert"}, {"key"}, {"cert", "key"}} {
		t.Run(strings.Join(linkedNames, "+"), func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range []string{"cert", "key"} {
				require.NoError(t, os.WriteFile(filepath.Join(dir, name+".pem"), []byte("old-"+name), 0o600))
			}
			for _, name := range linkedNames {
				path := filepath.Join(dir, name+".pem")
				require.NoError(t, os.Rename(path, path+".saved"))
				require.NoError(t, os.Symlink(filepath.Base(path)+".saved", path))
			}
			swap, err := provisioner.InstallCertPair(dir, []byte("new-cert"), []byte("new-key"))
			require.NoError(t, err)
			require.NotNil(t, swap)
			require.NoError(t, swap.Undo())
			cert, key := readPair(t, dir)
			assert.Equal(t, "old-cert", cert)
			assert.Equal(t, "old-key", key)
			require.NoError(t, swap.Redo())
			cert, key = readPair(t, dir)
			assert.Equal(t, "new-cert", cert)
			assert.Equal(t, "new-key", key)
		})
	}
}

func TestInstallCertPairRefusesUnreadableLegacyEntries(t *testing.T) {
	for _, invalid := range []string{"cert", "key"} {
		t.Run(invalid, func(t *testing.T) {
			dir := t.TempDir()
			valid := "key"
			if invalid == valid {
				valid = "cert"
			}
			require.NoError(t, os.Mkdir(filepath.Join(dir, invalid+".pem"), 0o700))
			path := filepath.Join(dir, valid+".pem")
			require.NoError(t, os.WriteFile(path, []byte("old-"+valid), 0o600))
			swap, err := provisioner.InstallCertPair(dir, []byte("new-cert"), []byte("new-key"))
			require.Error(t, err)
			assert.Nil(t, swap)
			info, err := os.Lstat(path)
			require.NoError(t, err)
			assert.True(t, info.Mode().IsRegular(), "a refused adoption must not replace either public entry")
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, "old-"+valid, string(got))
		})
	}
}

func TestInstallCertPairAdoptsBeforePruningLegacyTarget(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "pair-legacy")
	require.NoError(t, os.Mkdir(legacy, 0o700))
	for _, name := range []string{"cert", "key"} {
		require.NoError(t, os.WriteFile(filepath.Join(legacy, name+".pem"), []byte("old-"+name), 0o600))
		require.NoError(t, os.Symlink(filepath.Join("pair-legacy", name+".pem"), filepath.Join(dir, name+".pem")))
	}
	swap, err := provisioner.InstallCertPair(dir, []byte("new-cert"), []byte("new-key"))
	require.NoError(t, err)
	require.NotNil(t, swap)
	require.NoError(t, swap.Undo())
	cert, key := readPair(t, dir)
	assert.Equal(t, "old-cert", cert)
	assert.Equal(t, "old-key", key)
}
