package usage

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/ph-panel-agent/internal/domlogs"
	"github.com/pidginhost/ph-panel-agent/internal/files"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
)

// File names and inodes change under logrotate and gzip. Match the
// uncompressed prefix, keeping enough generations for the full rotation.
// Read .1 again even after reaching EOF: workers can append until USR1.
type trafficCursor struct {
	fileState
	Ignored bool   `json:"ignored,omitempty"`
	Archive string `json:"archive,omitempty"`
}

const (
	retainedLogs    = 14
	maxMeteredSites = 64
)

func (st *tenantState) consume(dir string, budget int64, legacy fileState) error {
	// Discover newest first. During upgrade, never replay older archives
	// already reflected in the legacy accumulator.
	// Even if the live log uses the entire budget, seed every legacy
	// fingerprint now. A later pass no longer has the old cursor.
	migrating := legacy.Initialized || len(legacy.Fingerprint) > 0
	for i := 0; i <= retainedLogs && (budget > 0 || migrating); i++ {
		name := domlogs.BandwidthLogName
		if i > 0 {
			name += "." + strconv.Itoa(i)
		}
		n, found, err := st.scanTraffic(dir, name, budget, &legacy)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if i > 0 && !found {
			n, _, err = st.scanTraffic(dir, name+".gz", budget, &legacy)
			if err != nil {
				return fmt.Errorf("%s.gz: %w", name, err)
			}
		}
		budget -= n
	}
	return nil
}

func (st *tenantState) scanTraffic(dir, name string, budget int64, legacy *fileState) (int64, bool, error) {
	f, info, err := files.OpenConfinedRegular(dir, name)
	if errors.Is(err, os.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = f.Close() }()
	if info.Size() == 0 {
		return 0, true, nil
	}
	compressed := strings.HasSuffix(name, ".gz")
	input := io.LimitReader(f, info.Size())
	if compressed {
		gz, e := gzip.NewReader(input)
		if e != nil {
			return 0, true, e
		}
		defer func() { _ = gz.Close() }()
		input = gz
	}
	buf := make([]byte, fingerprintSize)
	size, e := io.ReadFull(input, buf)
	if e != nil && !errors.Is(e, io.ErrUnexpectedEOF) && !errors.Is(e, io.EOF) {
		return 0, true, e
	}
	head := buf[:size]
	if len(head) == 0 {
		return 0, true, nil
	}

	var prev trafficCursor
	at := -1
	for i, c := range st.Cursors {
		if len(c.Fingerprint) > 0 && bytes.HasPrefix(head, c.Fingerprint) {
			prev = c
			at = i
			break
		}
	}
	if legacy.Initialized || len(legacy.Fingerprint) > 0 {
		if len(legacy.Fingerprint) > 0 && bytes.HasPrefix(head, legacy.Fingerprint) {
			prev.fileState = *legacy
			*legacy = fileState{Initialized: true}
		} else if len(legacy.Fingerprint) == 0 && name != domlogs.BandwidthLogName {
			// The old reader already included earlier generations. Record their
			// fingerprints so subsequent renames cannot replay them.
			prev.Ignored = true
		}
	}
	if prev.Ignored || budget <= 0 {
		prev.Fingerprint = head
		st.track(prev, at)
		return 0, true, nil
	}
	if prev.Offset > math.MaxInt64 {
		return 0, true, errors.New("invalid log offset")
	}
	var bad bool
	count := func(line []byte) {
		if !st.recordLine(line) {
			bad = true
		}
	}
	var next fileState
	var stamp string
	if compressed {
		stamp = fmt.Sprintf("%d:%d", info.Size(), info.ModTime().UnixNano())
		if prev.Archive == stamp {
			return 0, true, nil
		}
		stream := io.MultiReader(bytes.NewReader(head), input)
		if _, err = io.CopyN(io.Discard, stream, int64(prev.Offset)); err != nil {
			return 0, true, err
		}
		limited := &io.LimitedReader{R: stream, N: budget}
		next, err = readLogWindow(limited, prev.Offset, prev.DiscardLine, head, count)
		if limited.N == 0 {
			stamp = ""
		}
	} else {
		next, err = readAppendedLines(f, info.Size(), prev.fileState, budget, count)
	}
	if err != nil {
		return 0, true, err
	}
	if bad {
		return 0, true, errors.New("traffic exceeds signed byte counter")
	}
	if next.Offset < prev.Offset || !bytes.HasPrefix(next.Fingerprint, head) {
		return 0, true, errors.New("log changed during read")
	}
	st.track(trafficCursor{fileState: next, Archive: stamp}, at)
	return int64(next.Offset - prev.Offset), true, nil // #nosec G115 -- bounded by the signed read budget
}

func (st *tenantState) track(c trafficCursor, at int) {
	if at >= 0 {
		st.Cursors[at] = c
		return
	}
	st.Cursors = append(st.Cursors, c)
	if len(st.Cursors) > 2*(retainedLogs+1) {
		st.Cursors = st.Cursors[1:]
	}
}

// Both nginx formats end with bytes_sent. Older logs have no site name.
// Unattributed bytes still count towards the subscription.
func (st *tenantState) recordLine(line []byte) bool {
	epoch, rest, ok := bytes.Cut(line, []byte("|"))
	if !ok {
		return true
	}
	sec, _, _ := bytes.Cut(epoch, []byte("."))
	ts, err := strconv.ParseInt(string(sec), 10, 64)
	if err != nil || ts <= 0 {
		return true
	}
	host, amount, named := bytes.Cut(rest, []byte("|"))
	if !named {
		amount = rest
	}
	n, err := strconv.ParseUint(string(bytes.TrimSpace(amount)), 10, 63)
	if err != nil {
		return true
	}
	switch time.Unix(ts, 0).UTC().Format("2006-01") {
	case st.Month:
		if st.TotalBytes > math.MaxInt64-n {
			return false
		}
		st.TotalBytes += n
		if named && len(host) >= 2 && len(host) <= 253 && sitefs.ValidDomain(string(host)) {
			if st.Sites == nil {
				st.Sites = map[string]uint64{}
			}
			key := strings.ToLower(string(host))
			if _, exists := st.Sites[key]; exists || len(st.Sites) < maxMeteredSites {
				st.Sites[key] += n
			}
		}
	case st.PriorMonth:
		if st.PriorBytes > math.MaxInt64-n {
			return false
		}
		st.PriorBytes += n
	}
	return true
}
