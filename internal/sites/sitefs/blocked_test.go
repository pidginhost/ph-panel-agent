package sitefs

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A file of the customer where a folder of ours belongs stops every settling.
// Publishing goes on, so the versions must not add up until he moves it, and
// each answer has to say why.
func TestFileInPlaceOfAFolder(t *testing.T) {
	for _, name := range []string{assetsFolder, revisionsFolder} {
		for _, keep := range []int{0, 2} {
			t.Run(fmt.Sprint(name, " ", keep), func(t *testing.T) {
				home := t.TempDir()
				for n := 1; n <= 3; n++ {
					publish(t, home, keep, n, map[string]string{"a.css": fmt.Sprint(n), "same.css": "same", fmt.Sprintf("assets/app-3f9a1c2%d.js", n): "js"})
				}
				mine := filepath.Join(siteDir(home), name)
				require.NoError(t, os.RemoveAll(mine))
				require.NoError(t, os.WriteFile(mine, []byte("mine"), 0o644))
				why := `"sites/` + testDomain + "/" + name + `" in the home is a file or a link`
				for n := 4; n <= 12; n++ {
					resp := publishing(t, home, keep, n, at(n), numbered(n))
					require.Nil(t, resp.Error)
					assert.Contains(t, resp.Unfinished, why)
					finished(t, home, keep, at(n), Request{Op: OpActivate, ReleaseID: rid(n)})
					resp = answered(t, home, keep, at(n), Request{Op: OpSettle}, nil)
					require.NotNil(t, resp.Error)
					assert.Contains(t, resp.Error.Message, why)
					assert.Contains(t, finished(t, home, keep, at(n), Request{Op: OpList}).Unfinished, why)

					// The live one, the one before, and one each hour for the two
					// a version waits.
					kept := folders(t, releasesDir(home))
					assert.LessOrEqual(t, len(kept), 4, "%v", kept)
					assert.Contains(t, kept, rid(n))
					assert.Contains(t, kept, rid(n-1), "it is not settled")
					assert.Equal(t, "mine", bodyOf(t, mine))
				}
				// The hourly round finds no publish.
				answered(t, home, keep, at(20), Request{Op: OpSettle}, nil)
				assert.Equal(t, []string{rid(11), rid(12)}, folders(t, releasesDir(home)))

				require.NoError(t, os.Remove(mine))
				require.Empty(t, finished(t, home, keep, at(21), Request{Op: OpSettle}).Unfinished)
				checkSite(t, home, keep)
				assert.Equal(t, []string{rid(12)}, folders(t, releasesDir(home)))
			})
		}
	}
}

// The version a call is about to make live waits for no settling, and only what
// the customer has to mend gives up old versions.
func TestBlockedSettlingKeepsWhatIsAskedFor(t *testing.T) {
	home := t.TempDir()
	published(t, home, 5, 1, numbered(1))
	addVersion(t, home, rid(7), at(1), "")
	addVersion(t, home, rid(8), at(1), "")
	settleStep = func(string) error { return errStopped }
	t.Cleanup(func() { settleStep = func(string) error { return nil } })
	_, err := settle(openHome(t, home), testDomain, 5, at(9))
	require.ErrorIs(t, err, errStopped)
	settleStep = func(string) error { return nil }
	assert.Len(t, folders(t, releasesDir(home)), 3)

	require.NoError(t, os.WriteFile(revisionsDir(home), nil, 0o644))
	done, err := settle(openHome(t, home), testDomain, 5, at(9), rid(7))
	requireCode(t, err, CodePathConflict)
	require.NotNil(t, done)
	assert.True(t, done.cleared)
	assert.Equal(t, []string{rid(1), rid(7)}, folders(t, releasesDir(home)))

	// Without a live version all of them may be all the site has.
	require.NoError(t, os.Remove(filepath.Join(siteDir(home), linkCurrent)))
	_, err = settle(openHome(t, home), testDomain, 5, at(9).Add(99*time.Hour))
	require.NoError(t, err)
	assert.True(t, slices.Contains(folders(t, releasesDir(home)), rid(7)))
}
