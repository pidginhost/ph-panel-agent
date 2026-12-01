package provisioner_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func TestCertPairReaderSurvivesPublicationAndReversal(t *testing.T) {
	for _, action := range []string{"publish", "undo", "redo", "prune"} {
		t.Run(action, func(t *testing.T) {
			dir := t.TempDir()
			_, err := provisioner.InstallCertPair(dir, []byte("cert-1"), []byte("key-1"))
			require.NoError(t, err)
			swap, err := provisioner.InstallCertPair(dir, []byte("cert-2"), []byte("key-2"))
			require.NoError(t, err)
			if action == "redo" {
				require.NoError(t, swap.Undo())
			}
			include, err := provisioner.CertPairConfigPath(dir)
			require.NoError(t, err)
			require.NotEmpty(t, include)
			config, err := os.ReadFile(include)
			require.NoError(t, err)
			fields := strings.Fields(string(config))
			require.Len(t, fields, 4)
			certPath := strings.TrimSuffix(fields[1], ";")
			keyPath := strings.TrimSuffix(fields[3], ";")
			assert.Equal(t, "ssl_certificate", fields[0])
			assert.Equal(t, "ssl_certificate_key", fields[2])
			assert.Equal(t, filepath.Dir(certPath), filepath.Dir(keyPath))
			cert, err := os.ReadFile(certPath)
			require.NoError(t, err)

			// The master may pause between opens after ServiceReload returns.
			switch action {
			case "undo":
				require.NoError(t, swap.Undo())
			case "redo":
				require.NoError(t, swap.Redo())
			default:
				for i := 3; i <= 5; i++ {
					_, err = provisioner.InstallCertPair(dir, fmt.Appendf(nil, "cert-%d", i), fmt.Appendf(nil, "key-%d", i))
					require.NoError(t, err)
					if action == "publish" {
						break
					}
				}
			}
			key, err := os.ReadFile(keyPath)
			require.NoError(t, err)
			assert.Equal(t, strings.Replace(string(cert), "cert-", "key-", 1), string(key))
			unchanged, err := os.ReadFile(filepath.Join(filepath.Dir(certPath), "ssl_certificate.conf"))
			require.NoError(t, err)
			assert.Equal(t, config, unchanged, "a config already opened by nginx must remain immutable")
		})
	}
}

func TestCertPairUpgradeAddsReaderConfig(t *testing.T) {
	dir := t.TempDir()
	_, err := provisioner.InstallCertPair(dir, []byte("cert"), []byte("key"))
	require.NoError(t, err)
	include, err := provisioner.CertPairConfigPath(dir)
	require.NoError(t, err)
	require.NotEmpty(t, include)
	require.NoError(t, os.Remove(include))
	swap, err := provisioner.InstallCertPair(dir, []byte("cert"), []byte("key"))
	require.NoError(t, err)
	require.NotNil(t, swap, "unchanged certificate bytes must still upgrade the reader layout")
	include, err = provisioner.CertPairConfigPath(dir)
	require.NoError(t, err)
	assert.FileExists(t, include)
	swap, err = provisioner.InstallCertPair(dir, []byte("cert"), []byte("key"))
	require.NoError(t, err)
	assert.Nil(t, swap)
}

func TestPrepareCertPairRepairsReaderPaths(t *testing.T) {
	for _, change := range []string{"moved directory", "changed include", "legacy links"} {
		t.Run(change, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "certs")
			_, err := provisioner.InstallCertPair(dir, []byte("cert"), []byte("key"))
			require.NoError(t, err)
			include, err := provisioner.CertPairConfigPath(dir)
			require.NoError(t, err)
			switch change {
			case "moved directory":
				require.NoError(t, os.Rename(dir, dir+"-moved"))
				dir += "-moved"
			case "changed include":
				require.NoError(t, os.WriteFile(include, []byte("# missing directives\n"), 0o644))
			case "legacy links":
				require.NoError(t, os.Remove(filepath.Join(dir, "cert.pem")))
				require.NoError(t, os.WriteFile(filepath.Join(dir, "cert.pem"), []byte("legacy-cert"), 0o644))
			}
			swap, err := provisioner.PrepareCertPairConfig(dir)
			require.NoError(t, err)
			require.NotNil(t, swap, "reader repairs must report pending validation and activation")
			include, err = provisioner.CertPairConfigPath(dir)
			require.NoError(t, err)
			config, err := os.ReadFile(include)
			require.NoError(t, err)
			fields := strings.Fields(string(config))
			require.Len(t, fields, 4)
			for i, name := range []string{"cert.pem", "key.pem"} {
				path := strings.TrimSuffix(fields[2*i+1], ";")
				assert.True(t, strings.HasPrefix(path, dir+string(os.PathSeparator)))
				pinned, err := os.ReadFile(path)
				require.NoError(t, err)
				public, err := os.ReadFile(filepath.Join(dir, name))
				require.NoError(t, err)
				assert.Equal(t, public, pinned)
			}
			before, err := os.Readlink(filepath.Join(dir, "live"))
			require.NoError(t, err)
			swap, err = provisioner.PrepareCertPairConfig(dir)
			require.NoError(t, err)
			assert.Nil(t, swap, "a converged reader must not trigger activation")
			after, err := os.Readlink(filepath.Join(dir, "live"))
			require.NoError(t, err)
			assert.Equal(t, before, after, "preparation must converge without another generation")
		})
	}
}

func TestCertPairRefusesNginxSyntaxInDirectory(t *testing.T) {
	for _, name := range []string{"has space", "has\nnewline", "$variable", "semi;colon", "quote\"", "brace{", "back\\slash", "glob*", "glob?", "glob[ab]", "hash#"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), name)
			swap, err := provisioner.InstallCertPair(dir, []byte("cert"), []byte("key"))
			require.Error(t, err)
			assert.Nil(t, swap)
			assert.NoDirExists(t, dir)
		})
	}
}
