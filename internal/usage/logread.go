package usage

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
)

// maxLogReadBytes bounds how much of one log file a single collection pass
// reads. A pass that reaches it stops on a line boundary and the next pass
// continues from there, so a large or hostile file cannot pin the pass
// (and the reporter's lock) for long. It must exceed maxLogLineBytes so a
// capped pass always either consumes a complete line or skips an oversized
// one, and therefore always makes progress.
const maxLogReadBytes = 64 << 20

// maxLogLineBytes bounds the memory held for one log line. Longer lines are
// skipped whole.
const maxLogLineBytes = 1 << 20

// readAppendedLines calls fn for every complete line appended to f since
// the pass that recorded prev, and returns the state to persist: the offset
// just past the last complete line consumed and the file's current head
// fingerprint. f must be a regular file whose size was taken from the same
// descriptor. The offset resets to zero when the file shrank or its head no
// longer matches prev.Fingerprint (rotation or rewrite). At most maxBytes
// are read; an unterminated final line is left for a later pass unless it
// is already too long to ever be accepted. fn must not retain the line
// slice.
func readAppendedLines(f *os.File, size int64, prev fileState, maxBytes int64, fn func(line []byte)) (fileState, error) {
	fileSize := uint64(size) // #nosec G115 -- size comes from fstat of a regular file and is never negative
	currentFP, err := readHead(f, fingerprintSize)
	if err != nil {
		return fileState{}, err
	}

	offset := prev.Offset
	discard := prev.DiscardLine
	if fileSize < offset {
		// copytruncate: the file shrank in place.
		offset = 0
		discard = false
	} else if fpLen := len(prev.Fingerprint); fpLen > 0 {
		// After append-only growth the bytes fingerprinted last time are
		// still the file's head. A mismatch, or a file now shorter than
		// that fingerprint, means an in-place rewrite.
		if len(currentFP) < fpLen || !bytes.Equal(prev.Fingerprint, currentFP[:fpLen]) {
			offset = 0
			discard = false
		}
	}

	window := fileSize - offset
	if maxBytes > 0 && window > uint64(maxBytes) {
		window = uint64(maxBytes)
	}
	if window == 0 {
		return fileState{Offset: offset, Fingerprint: currentFP, DiscardLine: discard, Initialized: true}, nil
	}

	// #nosec G115 -- offset and window are bounded by the fstat size, which fits in int64
	section := io.NewSectionReader(f, int64(offset), int64(window))
	return readLogWindow(section, offset, discard, currentFP, fn)
}

func readLogWindow(section io.Reader, offset uint64, discard bool, currentFP []byte, fn func([]byte)) (fileState, error) {
	br := bufio.NewReaderSize(section, 64*1024)
	next := offset
	var (
		line      []byte
		lineBytes uint64
		oversized = discard
	)
	for {
		fragment, err := br.ReadSlice('\n')
		lineBytes += uint64(len(fragment))
		if !oversized {
			if len(line)+len(fragment) > maxLogLineBytes {
				oversized, line = true, line[:0]
			} else {
				line = append(line, fragment...)
			}
		}
		switch {
		case err == nil:
			if !oversized {
				fn(bytes.TrimRight(line, "\r\n"))
			}
			next += lineBytes
			line, lineBytes, oversized = line[:0], 0, false
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			// An unterminated tail is an append still in flight or a line
			// that continues past this pass's window; it is read again next
			// time. One that is already too long can never be accepted, so
			// it is skipped rather than re-read forever.
			if oversized {
				next += lineBytes
			}
			return fileState{Offset: next, Fingerprint: currentFP, DiscardLine: oversized, Initialized: true}, nil
		default:
			return fileState{}, err
		}
	}
}

// readHead returns up to n bytes from the start of f. ReadAt leaves the
// file position untouched.
func readHead(f *os.File, n int) ([]byte, error) {
	buf := make([]byte, n)
	got, err := f.ReadAt(buf, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf[:got], nil
}
