package sitefs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"syscall"
)

const (
	// historyName lists the last versions that were live, one id a line, the
	// newest last. It is kept without revisions too.
	historyName    = ".history"
	maxHistory     = 50
	maxHistoryFile = 64 << 10
)

// remember notes that version id was live.
func (s *site) remember(id string) error {
	ids, err := s.readHistory()
	if err != nil {
		return err
	}
	if len(ids) > 0 && ids[len(ids)-1] == id {
		return nil
	}
	ids = append(slices.DeleteFunc(ids, func(was string) bool { return was == id }), id)
	return s.writeHistory(ids[max(0, len(ids)-maxHistory):])
}

// writeHistory replaces the history, whole or not at all.
func (s *site) writeHistory(ids []string) error {
	tmp := tmpPrefix + historyName
	if err := removeFile(s.dir, tmp); err != nil {
		return err
	}
	if err := writeSynced(s.dir, tmp, []byte(strings.Join(ids, "\n")+"\n")); err != nil {
		return errors.Join(fmt.Errorf("write %s/%s: %w", s.path, historyName, err), removeFile(s.dir, tmp))
	}
	if err := rename(s.dir, tmp, historyName); err != nil {
		return fmt.Errorf("replace %s/%s: %w", s.path, historyName, err)
	}
	return syncDirectory(s.dir, ".")
}

// readHistory returns the ids of the history, the newest last. Lines that are
// no ids are the customer's and count for nothing.
func (s *site) readHistory() ([]string, error) {
	if s.dir == nil {
		return nil, nil
	}
	shown := s.path + "/" + historyName
	info, err := s.dir.Lstat(historyName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", shown, err)
	}
	if !info.Mode().IsRegular() {
		return nil, notAFile(shown)
	}
	// Without blocking: a pipe swapped in meanwhile must not hang the
	// worker.
	f, err := s.dir.OpenFile(historyName, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", shown, err)
	}
	defer f.Close() //nolint:errcheck // read-only
	raw, err := io.ReadAll(io.LimitReader(f, maxHistoryFile))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", shown, err)
	}
	ids := slices.DeleteFunc(strings.Split(string(raw), "\n"), func(id string) bool { return !ValidReleaseID(id) })
	return ids[max(0, len(ids)-maxHistory):], nil
}

// wasLive reports whether version id is among the last ones that were live
// and then replaced.
func (s *site) wasLive(id string) (bool, error) {
	ids, err := s.readHistory()
	return slices.Contains(ids, id), err
}
