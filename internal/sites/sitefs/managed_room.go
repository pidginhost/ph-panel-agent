package sitefs

import (
	"errors"
	"io/fs"
	"os"
	"time"
)

// makeRoom is OpMakeRoom, for a publish that the quota of the home refused. The
// site itself is left as it is: what its home may have of history is the rest
// of a stopped adoption, which the refused switch took back already.
func makeRoom(home, store *os.Root, req Request, now time.Time) (*Response, error) {
	if req.Keep == nil {
		return nil, errors.New("site operation make-room is for accounts with revisions")
	}
	if err := CheckSite(req.Domain, req.ReleaseID); err != nil {
		return nil, err
	}
	r := &revisionRun{home: home, req: req, keep: *req.Keep, now: now}
	return r.finish(r.makeRoom(managedSite{home: home, store: store, domain: req.Domain, keeps: true, note: r.note}))
}

func (r *revisionRun) makeRoom(m managedSite) error {
	s, err := m.open()
	if err != nil {
		return err
	}
	defer s.close()
	id := r.req.ReleaseID
	if local, err := s.version(id); err != nil || local {
		return err // it takes no more room
	}
	// History does not count in the limit of the live sites, so none of it
	// may go for a version over that.
	if err := m.checkCandidate(s, id, r.req.LiveLimit); err != nil {
		return err
	}
	volume, err := openSite(m.store, m.domain)
	if err != nil {
		return err
	}
	defer volume.close()
	need, err := volume.versionDisk(id)
	if err != nil {
		return err
	}
	need += manifestRoom // for what the numbers do not tell
	// The live version leaves the home before the new one comes.
	var have uint64
	if s.current.exists {
		if have, err = s.versionGives(s.current.id); err != nil {
			return err
		}
	}
	if r.req.QuotaFree != nil {
		have += *r.req.QuotaFree // at most MaxUsageBytes
	}
	if need <= have {
		return nil
	}
	return r.withHistory(func(history *room) error {
		history.planned = plannedOwn
		return history.cover(need - have)
	})
}

// versionDisk is about what a copy of version id takes on disk, as in
// plan.diskBytes.
func (s *site) versionDisk(id string) (uint64, error) {
	blocks := uint64(1) // its own folder
	config, err := s.settings(id)
	if err != nil {
		return 0, err
	}
	blocks += diskBlocks(uint64(len(config)))
	err = s.eachOfVersion(id, func(info fs.FileInfo) error {
		if info.Mode().IsRegular() {
			blocks += diskBlocks(uint64(info.Size())) // #nosec G115 -- a file size is never negative
		} else {
			blocks++
		}
		return nil
	})
	return blocks * diskBlock, err
}

// versionGives is what the disk gets back when version id goes.
func (s *site) versionGives(id string) (uint64, error) {
	gone := lastNames{}
	err := s.eachOfVersion(id, func(info fs.FileInfo) error {
		if !info.Mode().IsRegular() {
			return nil
		}
		return gone.drop(info)
	})
	return gone.bytes(), err
}

// eachOfVersion calls visit for everything in the folder of version id.
func (s *site) eachOfVersion(id string, visit func(fs.FileInfo) error) error {
	v, err := openFolder(s.releases, id, s.path+"/releases/"+id)
	if err != nil {
		return err
	}
	if v == nil {
		return releaseMissing(id)
	}
	defer v.Close() //nolint:errcheck // read-only
	dirs, left := []string{"."}, MaxEntries
	for i := 0; i < len(dirs); i++ {
		err := visitFolder(v, dirs[i], left, func(e fs.DirEntry) error {
			left--
			info, err := e.Info()
			if err != nil {
				return err
			}
			if info.IsDir() {
				dirs = append(dirs, dirs[i]+"/"+e.Name())
			}
			return visit(info)
		})
		if err != nil {
			return err
		}
	}
	return nil
}
