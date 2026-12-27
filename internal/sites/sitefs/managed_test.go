package sitefs

import (
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestManagedReleaseCycle(t *testing.T) {
	dir, external := t.TempDir(), t.TempDir()
	home, store := openHome(t, dir), openHome(t, external)
	addVersionFiles(t, dir, rid(1), deployTime, "", map[string]string{"index.html": "old", "a.css": "css"})
	_, err := Activate(home, testDomain, rid(1))
	require.NoError(t, err)
	run := func(op, id string, limit uint64, file *os.File) *Response {
		resp, err := RunManaged(home, store, Request{Op: op, Domain: testDomain, ReleaseID: id, LiveLimit: limit}, file, time.Now())
		require.NoError(t, err)
		return resp
	}
	require.True(t, run(OpExtract, rid(2), 7, deltaFile(t, rid(1), "a.css", "css")).Done)
	require.NoDirExists(t, filepath.Join(releasesDir(dir), rid(2)))
	require.DirExists(t, filepath.Join(releasesDir(external), rid(2)))
	require.Equal(t, CodeQuotaExceeded, run(OpActivate, rid(2), 6, nil).Error.Code)
	require.Equal(t, "releases/"+rid(1), linkOf(t, dir, "current"))
	require.Equal(t, &Links{Current: rid(1)}, run(OpActivate, rid(2), 7, nil).Links)
	require.True(t, run(OpPrune, "", 7, nil).Done)
	require.NoDirExists(t, filepath.Join(releasesDir(dir), rid(1)))
	require.NoDirExists(t, filepath.Join(releasesDir(external), rid(2)))
	require.Len(t, run(OpList, "", 7, nil).Releases, 2)
	require.True(t, run(OpInspect, rid(1), 7, nil).Release.Previous)
	require.True(t, run(OpInspect, "", 7, nil).Release.Live)
	require.True(t, run(OpInventory, "", 7, nil).Inventory.Complete)
	read := func(link string) string {
		data, err := os.ReadFile(filepath.Join(siteDir(dir), link, "index.html"))
		require.NoError(t, err)
		return string(data)
	}
	require.Equal(t, "old", read("previous"))
	require.Equal(t, "next", read("current"))
	require.NoError(t, os.WriteFile(filepath.Join(siteDir(dir), "current", "index.html"), []byte("edit"), 0644))
	require.True(t, run(OpActivate, rid(1), 7, nil).Done)
	require.True(t, run(OpPrune, "", 7, nil).Done)
	require.Equal(t, "old", read("current"))
	require.Equal(t, "edit", read("previous"))
	require.True(t, run(OpActivate, rid(2), 7, nil).Done)
	require.Equal(t, "edit", read("current"))
	before := Links{Current: rid(1), Previous: rid(2)}
	resp, err := RunManaged(home, store, Request{Op: OpSetLinks, Domain: testDomain, Links: &before}, nil, time.Now())
	require.NoError(t, err)
	require.True(t, resp.Done)
	require.Equal(t, "old", read("current"))
	require.Equal(t, "edit", read("previous"))
}

func TestManagedPreparedSwitch(t *testing.T) {
	dir, external := t.TempDir(), t.TempDir()
	home, store := openHome(t, dir), openHome(t, external)
	addVersion(t, dir, rid(1), deployTime, "")
	_, err := Activate(home, testDomain, rid(1))
	require.NoError(t, err)
	addVersion(t, external, rid(2), deployTime, "")
	run := func(op string, undo *Links) *Response {
		resp, err := RunManaged(home, store, Request{Op: op, Domain: testDomain, ReleaseID: rid(2), Links: undo}, nil, time.Now())
		require.NoError(t, err)
		require.True(t, resp.Done, "%+v", resp)
		return resp
	}
	for _, commit := range []bool{false, true} {
		before := run(OpPrepare, nil).Links
		require.Equal(t, rid(1), before.Current)
		require.Equal(t, "managed/"+rid(1), linkOf(t, dir, "current"))
		require.DirExists(t, filepath.Join(releasesDir(dir), rid(2)))
		require.Equal(t, rid(1), run(OpList, nil).Releases[1].ID)
		if commit {
			run(OpCommit, nil)
			require.Equal(t, "releases/"+rid(2), linkOf(t, dir, "current"))
			run(OpUndo, before)
		}
		run(OpRecover, nil)
		require.Equal(t, "releases/"+rid(1), linkOf(t, dir, "current"))
		require.NoDirExists(t, filepath.Join(releasesDir(dir), rid(2)))
	}
}

func TestManagedFailedRollbackKeepsBoth(t *testing.T) {
	dir, external := t.TempDir(), t.TempDir()
	home, store := openHome(t, dir), openHome(t, external)
	addVersion(t, dir, rid(1), deployTime, "")
	_, err := Activate(home, testDomain, rid(1))
	require.NoError(t, err)
	addVersion(t, external, rid(2), deployTime, "")
	m := managedSite{home: home, store: store, domain: testDomain}
	_, err = m.switchTo(rid(2), 0, nil, false)
	require.NoError(t, err)
	_, err = m.prune()
	require.NoError(t, err)
	before, err := m.switchTo(rid(1), 0, nil, true)
	require.NoError(t, err)
	_, err = m.move(rid(1), nil, false)
	require.NoError(t, err)
	_, err = m.move("", &before, true)
	require.NoError(t, err)
	require.NoError(t, m.recover())
	_, err = m.prune()
	require.NoError(t, err)
	for name, id := range map[string]string{"current": rid(2), "previous": rid(1)} {
		b, err := os.ReadFile(filepath.Join(siteDir(dir), name, "index.html"))
		require.NoError(t, err)
		require.Equal(t, id, string(b))
	}
}

func TestManagedProviderFull(t *testing.T) {
	dir, external := t.TempDir(), t.TempDir()
	home, store := openHome(t, dir), openHome(t, external)
	addVersion(t, dir, rid(1), deployTime, "")
	_, err := Activate(home, testDomain, rid(1))
	require.NoError(t, err)
	addVersion(t, external, rid(2), deployTime, "")
	zero := uint64(0)
	r, err := RunManaged(home, store, Request{Op: OpPrepare, Domain: testDomain, ReleaseID: rid(2), Spare: &zero}, nil, deployTime)
	require.NoError(t, err)
	require.True(t, r.NodeFull)
	require.Equal(t, "releases/"+rid(1), linkOf(t, dir, "current"))
	require.NoFileExists(t, filepath.Join(siteDir(dir), managedPending))
}

func TestManagedRestartBeforePrune(t *testing.T) {
	dir, external := t.TempDir(), t.TempDir()
	home, store := openHome(t, dir), openHome(t, external)
	addVersion(t, dir, rid(1), deployTime, "")
	_, err := Activate(home, testDomain, rid(1))
	require.NoError(t, err)
	addVersion(t, external, rid(2), deployTime, "")
	m := managedSite{home: home, store: store, domain: testDomain}
	_, err = m.switchTo(rid(2), 0, nil, true)
	require.NoError(t, err)
	_, err = m.prune()
	require.NoError(t, err)
	require.Equal(t, "releases/"+rid(1), linkOf(t, dir, "current"))
	require.NoFileExists(t, filepath.Join(siteDir(dir), managedPending))
}

func TestManagedCopyFailure(t *testing.T) {
	for _, tc := range []struct {
		name     string
		fail     int
		cause    error
		want     Code
		nodeFull bool
	}{
		{"provider quota", 1, syscall.EDQUOT, "", true},
		{"home quota", 2, syscall.EDQUOT, CodeQuotaExceeded, false},
		{"home full", 2, syscall.ENOSPC, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, external := t.TempDir(), t.TempDir()
			home, store := openHome(t, dir), openHome(t, external)
			addVersion(t, dir, rid(1), deployTime, "")
			_, err := Activate(home, testDomain, rid(1))
			require.NoError(t, err)
			addVersion(t, external, rid(2), deployTime, "")
			calls := 0
			saved := copyBody
			t.Cleanup(func() { copyBody = saved })
			copyBody = func(w io.Writer, r io.Reader) (int64, error) {
				calls++
				if calls == tc.fail {
					return 0, tc.cause
				}
				return io.Copy(w, r)
			}
			r, err := RunManaged(home, store, Request{Op: OpPrepare, Domain: testDomain, ReleaseID: rid(2)}, nil, deployTime)
			require.NoError(t, err)
			require.False(t, r.Done)
			require.Equal(t, tc.nodeFull, r.NodeFull)
			if tc.want != "" {
				require.NotNil(t, r.Error)
				require.Equal(t, tc.want, r.Error.Code)
			}
			m := managedSite{home: home, store: store, domain: testDomain}
			require.NoError(t, m.recover())
			data, err := os.ReadFile(filepath.Join(siteDir(dir), "current", "index.html"))
			require.NoError(t, err)
			require.Equal(t, rid(1), string(data))
			require.NoDirExists(t, filepath.Join(releasesDir(dir), rid(2)))
			require.NoDirExists(t, filepath.Join(releasesDir(external), tmpPrefix+rid(1)))
		})
	}
}

func TestManagedInterruptedLinkReplacement(t *testing.T) {
	dir, external := t.TempDir(), t.TempDir()
	home, store := openHome(t, dir), openHome(t, external)
	addVersion(t, dir, rid(1), deployTime, "")
	_, err := Activate(home, testDomain, rid(1))
	require.NoError(t, err)
	addVersion(t, external, rid(2), deployTime, "")
	m := managedSite{home: home, store: store, domain: testDomain}
	_, err = m.switchTo(rid(2), 0, nil, false)
	require.NoError(t, err)
	_, err = m.prune()
	require.NoError(t, err)
	addVersion(t, external, rid(3), deployTime, "")
	_, err = m.switchTo(rid(3), 0, nil, true)
	require.NoError(t, err)
	s, err := openSite(home, testDomain)
	require.NoError(t, err)
	require.NoError(t, m.previous(s, rid(2)))
	s.close()
	require.NoError(t, m.recover())
	require.Equal(t, "releases/"+rid(2), linkOf(t, dir, "current"))
	require.Equal(t, "managed/"+rid(1), linkOf(t, dir, "previous"))
}

func TestManagedDisableWhileServing(t *testing.T) {
	dir, external := t.TempDir(), t.TempDir()
	home, store := openHome(t, dir), openHome(t, external)
	addVersion(t, dir, rid(1), deployTime, "")
	_, err := Activate(home, testDomain, rid(1))
	require.NoError(t, err)
	addVersion(t, external, rid(2), deployTime, "")
	m := managedSite{home: home, store: store, domain: testDomain}
	_, err = m.switchTo(rid(2), 0, nil, true)
	require.NoError(t, err)
	_, err = Run(home, Request{Op: OpPrune, Domain: testDomain}, nil, deployTime)
	require.Error(t, err, "legacy worker cannot mutate a managed site")
}

func TestManagedReleaseKeepsInternalLinks(t *testing.T) {
	dir, external := t.TempDir(), t.TempDir()
	home, store := openHome(t, dir), openHome(t, external)
	run := func(op, id string, archive *os.File) *Response {
		resp, err := RunManaged(home, store, Request{Op: op, Domain: testDomain, ReleaseID: id, LiveLimit: 1 << 20}, archive, time.Now())
		require.NoError(t, err)
		return resp
	}
	for i := 1; i <= 2; i++ {
		name := filepath.Join(t.TempDir(), "site.tgz")
		require.NoError(t, os.WriteFile(name, tarGzOf(t, file("index.html", "home"), file("docs/v2/a.html", "a"),
			symlink("docs/latest", "v2"), symlink("docs/home.html", "../index.html")), 0o600))
		archive, err := os.Open(name)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, archive.Close()) })
		for _, op := range []string{OpExtract, OpActivate} {
			resp := run(op, rid(i), archive)
			require.True(t, resp.Done, "%s: %+v", op, resp.Error)
		}
	}
	for _, version := range []string{filepath.Join(siteDir(dir), "current"), filepath.Join(releasesDir(external), rid(1))} {
		for p, want := range map[string]string{"docs/latest/a.html": "a", "docs/home.html": "home"} {
			body, err := os.ReadFile(filepath.Join(version, p))
			require.NoError(t, err)
			require.Equal(t, want, string(body))
		}
	}
	target, err := os.Readlink(filepath.Join(releasesDir(external), rid(1), "docs", "latest"))
	require.NoError(t, err)
	require.Equal(t, "v2", target)
}

func TestManagedReleaseRefusesLinksThatLeadOut(t *testing.T) {
	for name, target := range map[string]string{
		"parent": "../../../..", "absolute": "/etc/passwd", "through a link": "up/../../..", "missing": "gone", "loop": "alias",
	} {
		t.Run(name, func(t *testing.T) {
			dir, external := t.TempDir(), t.TempDir()
			home, store := openHome(t, dir), openHome(t, external)
			addVersion(t, external, rid(1), deployTime, "")
			version := filepath.Join(releasesDir(external), rid(1))
			require.NoError(t, os.Symlink(".", filepath.Join(version, "up")))
			require.NoError(t, os.Symlink(target, filepath.Join(version, "alias")))
			_, err := siteBytes(store, testDomain, rid(1), MaxEntries, false)
			require.Error(t, err)
			resp, err := RunManaged(home, store, Request{Op: OpActivate, Domain: testDomain, ReleaseID: rid(1)}, nil, time.Now())
			require.NoError(t, err)
			require.Equal(t, CodePathConflict, resp.Error.Code)

			src, dst := openHome(t, version), openHome(t, t.TempDir())
			require.Error(t, copyTree(src, dst))
		})
	}
}
