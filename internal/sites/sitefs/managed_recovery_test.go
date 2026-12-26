package sitefs

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestManagedLegacyRollbackInterrupted(t *testing.T) {
	dir := t.TempDir()
	home := openHome(t, dir)
	m := managedSite{home: home, store: openHome(t, t.TempDir()), domain: testDomain}
	for _, id := range []string{rid(1), rid(2)} {
		addVersion(t, dir, id, deployTime, "")
		_, err := Activate(home, testDomain, id)
		require.NoError(t, err)
	}
	_, err := m.switchTo(rid(1), 0, nil, true)
	require.NoError(t, err)
	// Simulate a crash after the first commit rename.
	s, err := openSite(home, testDomain)
	require.NoError(t, err)
	require.NoError(t, m.previous(s, rid(2)))
	s.close()
	require.NoError(t, m.recover())
	_, err = m.prune()
	require.NoError(t, err)
	require.Equal(t, "releases/"+rid(2), linkOf(t, dir, "current"))
	require.Equal(t, "releases/"+rid(1), linkOf(t, dir, "previous"))
	require.DirExists(t, filepath.Join(releasesDir(dir), rid(1)))
}

func TestManagedRestoreDuplicate(t *testing.T) {
	for _, name := range []string{"current", "previous"} {
		t.Run(name, func(t *testing.T) {
			dir, external := t.TempDir(), t.TempDir()
			home := openHome(t, dir)
			m := managedSite{home: home, store: openHome(t, external), domain: testDomain}
			addVersion(t, dir, rid(1), deployTime, "")
			_, err := Activate(home, testDomain, rid(1))
			require.NoError(t, err)
			addVersion(t, external, rid(2), deployTime, "")
			_, err = m.switchTo(rid(2), 0, nil, name == "current")
			require.NoError(t, err)
			require.Equal(t, "managed/"+rid(1), linkOf(t, dir, name))
			addVersionFiles(t, dir, rid(1), deployTime, "", map[string]string{"index.html": "x"})
			if name == "current" {
				_, err = LiveBytes(home, "", "")
				require.Error(t, err, "cannot charge the stale local copy as live")
			} else {
				_, err = m.prune()
				requireCode(t, err, CodePathConflict)
				_, err = m.prune()
				requireCode(t, err, CodePathConflict)
				require.DirExists(t, filepath.Join(releasesDir(dir), rid(1)))
			}
			data, err := os.ReadFile(filepath.Join(siteDir(dir), name, "index.html"))
			require.NoError(t, err)
			require.Equal(t, rid(1), string(data))
		})
	}
}
