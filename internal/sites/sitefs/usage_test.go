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
	_, err = liveBytes(home, "", "", 2, false)
	require.Error(t, err)
	got, err := liveBytes(home, "", "", 3, false)
	require.NoError(t, err)
	require.Equal(t, uint64(2), got)
}

// A site already moved into the home must not stop one still on the volume,
// whatever the customer did to the assets it keeps for open pages.
func TestManagedAccountingPassesBrokenAssets(t *testing.T) {
	home, volume := managedPair(t)
	asOther(t, home, func() { versions(t, home, 1, 2) })
	other := filepath.Join(home, "sites", otherDomain)
	require.NoError(t, os.RemoveAll(filepath.Join(other, assetsFolder)))
	require.NoError(t, os.WriteFile(filepath.Join(other, assetsFolder), nil, 0o644))
	require.NoError(t, os.RemoveAll(filepath.Join(other, linkPrevious)))
	require.NoError(t, os.Symlink(assetsFolder+"/"+rid(1), filepath.Join(other, linkPrevious)))
	req := Request{Op: OpPrepare, Domain: testDomain, ReleaseID: rid(1), LiveLimit: 1 << 20}
	resp, err := RunManaged(openHome(t, home), openHome(t, volume), req, nil, at(5))
	require.NoError(t, err)
	require.NotNil(t, resp.Error, "as ever without the setting")
	require.Equal(t, CodePathConflict, resp.Error.Code)
	keep := 5
	req.Keep = &keep
	onVolume(t, home, volume, req)
}
