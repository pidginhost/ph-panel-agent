package provisioner

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCertPairPublicationSyncFailures(t *testing.T) {
	for _, phase := range []string{"pair", "before switch", "after switch"} {
		t.Run(phase, func(t *testing.T) {
			dir := t.TempDir()
			_, err := InstallCertPair(dir, []byte("old-cert"), []byte("old-key"))
			require.NoError(t, err)
			previous, err := os.Readlink(filepath.Join(dir, certPairLink))
			require.NoError(t, err)
			fault := errors.New("directory sync failed")
			pairSynced, failed := false, false
			syncDir := func(path string) error {
				isNewPair := filepath.Dir(path) == dir && strings.HasPrefix(filepath.Base(path), certPairPrefix) && filepath.Base(path) != previous
				live, err := os.Readlink(filepath.Join(dir, certPairLink))
				require.NoError(t, err)
				shouldFail := (phase == "pair" && isNewPair) ||
					(phase == "before switch" && path == dir && pairSynced && live == previous) ||
					(phase == "after switch" && path == dir && live != previous)
				if !failed && shouldFail {
					failed = true
					return fault
				}
				if isNewPair {
					for _, name := range []string{CertFileName, KeyFileName, certPairConfigName} {
						assert.FileExists(t, filepath.Join(path, name))
					}
					pairSynced = true
				}
				return syncCertPairDir(path)
			}
			swap, err := installCertPair(dir, []byte("new-cert"), []byte("new-key"), syncDir)
			require.ErrorIs(t, err, fault)
			require.True(t, failed)
			want := "old"
			if phase == "after switch" {
				want = "new"
				require.NotNil(t, swap, "published bytes still need activation after a sync error")
			} else {
				assert.Nil(t, swap)
			}
			for _, name := range []string{"cert", "key"} {
				got, err := os.ReadFile(filepath.Join(dir, name+".pem"))
				require.NoError(t, err)
				assert.Equal(t, want+"-"+name, string(got))
			}
			_, err = InstallCertPair(dir, []byte("new-cert"), []byte("new-key"))
			require.NoError(t, err)
			for _, name := range []string{"cert", "key"} {
				got, err := os.ReadFile(filepath.Join(dir, name+".pem"))
				require.NoError(t, err)
				assert.Equal(t, "new-"+name, string(got))
			}
		})
	}
}

func TestCertPairDurabilityPrecedesLinkPublication(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(map[bool]string{false: "new", true: "legacy"}[legacy], func(t *testing.T) {
			dir := t.TempDir()
			if legacy {
				require.NoError(t, os.WriteFile(filepath.Join(dir, CertFileName), []byte("old-cert"), 0o644))
				require.NoError(t, os.WriteFile(filepath.Join(dir, KeyFileName), []byte("old-key"), 0o640))
			}
			synced := make(map[string]bool)
			published := make(map[string]bool)
			syncDir := func(path string) error {
				if path == dir {
					live, err := os.Readlink(filepath.Join(dir, certPairLink))
					if err == nil {
						assert.True(t, synced[filepath.Join(dir, live)], "pair entries must be durable before live names them")
						assert.True(t, published[live], "pair directory must be durable before live names it")
					} else {
						require.ErrorIs(t, err, os.ErrNotExist)
					}
					entries, err := os.ReadDir(dir)
					require.NoError(t, err)
					for _, entry := range entries {
						if strings.HasPrefix(entry.Name(), certPairPrefix) {
							published[entry.Name()] = true
						}
					}
				}
				synced[path] = true
				return syncCertPairDir(path)
			}
			swap, err := installCertPair(dir, []byte("new-cert"), []byte("new-key"), syncDir)
			require.NoError(t, err)
			require.NotNil(t, swap)
			for path := dir; ; path = filepath.Dir(path) {
				assert.True(t, synced[path], "new directory ancestry must be durable: %s", path)
				if filepath.Dir(path) == path {
					break
				}
			}
			require.NoError(t, swap.Undo())
			require.NoError(t, swap.Redo())
		})
	}
}

func TestCertPairFailedStagingDoesNotAccumulate(t *testing.T) {
	dir := t.TempDir()
	_, err := InstallCertPair(dir, []byte("old-cert"), []byte("old-key"))
	require.NoError(t, err)
	current, err := os.Readlink(filepath.Join(dir, certPairLink))
	require.NoError(t, err)
	fault := errors.New("pair sync failed")
	for i := 0; i < 3; i++ {
		swap, err := installCertPair(dir, []byte("new-cert"), []byte("new-key"), func(path string) error {
			if filepath.Dir(path) == dir && filepath.Base(path) != current {
				return fault
			}
			return syncCertPairDir(path)
		})
		require.ErrorIs(t, err, fault)
		assert.Nil(t, swap)
		pairs, err := filepath.Glob(filepath.Join(dir, certPairPrefix+"*"))
		require.NoError(t, err)
		assert.Equal(t, []string{filepath.Join(dir, current)}, pairs,
			"an unpublished include cannot have a reader that needs retention")
	}
}
