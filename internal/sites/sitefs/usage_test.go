package sitefs

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLiveBytes(t *testing.T) {
	dir := t.TempDir()
	home := openHome(t, dir)
	used, err := LiveBytes(home, "", "")
	require.NoError(t, err)
	require.Zero(t, used)
	addVersionFiles(t, dir, rid(1), time.Now(), "", map[string]string{"index.html": "old"})
	addVersionFiles(t, dir, rid(2), time.Now(), "spa = true", map[string]string{"index.html": "newer", "js/app.js": "js"})
	addVersionFiles(t, dir, rid(3), time.Now(), "", map[string]string{"index.html": "staged"})
	_, err = Activate(home, testDomain, rid(1))
	require.NoError(t, err)
	_, err = Activate(home, testDomain, rid(2))
	require.NoError(t, err)
	other := filepath.Join(dir, "sites", "second.example", "releases", rid(1))
	require.NoError(t, os.MkdirAll(other, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(other, "index.html"), []byte("second"), 0600))
	_, err = Activate(home, "second.example", rid(1))
	require.NoError(t, err)
	for _, tc := range []struct {
		name, domain, id string
		want             uint64
	}{
		{"current", "", "", 23}, {"rollback", testDomain, rid(1), 9}, {"candidate", testDomain, rid(3), 12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := LiveBytes(home, tc.domain, tc.id)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
	_, err = LiveBytes(home, testDomain, rid(99))
	require.Error(t, err)
	require.NoError(t, os.Symlink("../other", filepath.Join(other, "alias")))
	_, err = LiveBytes(home, "", "")
	require.Error(t, err)
}

func TestLiveBytesRejectsTruncation(t *testing.T) {
	dir := t.TempDir()
	home := openHome(t, dir)
	addVersionFiles(t, dir, rid(1), time.Now(), "", map[string]string{"index.html": "x", "nested/file": "y"})
	_, err := Activate(home, testDomain, rid(1))
	require.NoError(t, err)
	_, err = liveBytes(home, "", "", 2)
	require.Error(t, err)
	got, err := liveBytes(home, "", "", 3)
	require.NoError(t, err)
	require.Equal(t, uint64(2), got)
}
