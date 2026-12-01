package files

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// The write worker receives its upload on stdin as frames, so that it can
// tell a finished upload from one cut short. A frame is a uvarint length
// followed by that many bytes, and a zero length ends the upload. When stdin
// ends without that end frame, whether the client went away, the agent
// stopped the upload or the agent itself died, the worker discards what it
// received and the file it would have replaced stays as it was.

// errUploadIncomplete reports an upload stream that ended before its end
// frame.
var errUploadIncomplete = errors.New("upload ended before it was complete")

// uploadWriter frames an upload for the write worker.
type uploadWriter struct {
	w io.Writer
}

// WriteChunk sends p as one frame. An empty chunk sends nothing, since a
// zero length is the end frame.
func (u uploadWriter) WriteChunk(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	var header [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(header[:], uint64(len(p)))
	if _, err := u.w.Write(header[:n]); err != nil {
		return err
	}
	_, err := u.w.Write(p)
	return err
}

// Finish sends the end frame. Only a finished upload replaces its target.
func (u uploadWriter) Finish() error {
	_, err := u.w.Write([]byte{0})
	return err
}

// uploadReader decodes an upload framed by uploadWriter. It returns io.EOF
// only after the end frame, and errUploadIncomplete when the stream stops
// before it.
type uploadReader struct {
	r         *bufio.Reader
	remaining uint64
	done      bool
}

func newUploadReader(r io.Reader) *uploadReader {
	return &uploadReader{r: bufio.NewReader(r)}
}

func (u *uploadReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for u.remaining == 0 {
		if u.done {
			return 0, io.EOF
		}
		size, err := binary.ReadUvarint(u.r)
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, errUploadIncomplete
		}
		if err != nil {
			return 0, fmt.Errorf("read upload frame: %w", err)
		}
		if size == 0 {
			if err := u.requireEnd(); err != nil {
				return 0, err
			}
			u.done = true
			return 0, io.EOF
		}
		u.remaining = size
	}
	if uint64(len(p)) > u.remaining {
		p = p[:u.remaining]
	}
	n, err := u.r.Read(p)
	u.remaining -= uint64(n) // #nosec G115 -- io.Reader returns 0 <= n <= len(p), so the count is never negative
	if errors.Is(err, io.EOF) {
		return n, errUploadIncomplete
	}
	return n, err
}

// requireEnd checks that nothing follows the end frame, which would mean
// the two sides disagree about the protocol.
func (u *uploadReader) requireEnd() error {
	_, err := u.r.ReadByte()
	switch {
	case errors.Is(err, io.EOF):
		return nil
	case err == nil:
		return errors.New("upload continues after the end frame")
	default:
		return fmt.Errorf("read upload end: %w", err)
	}
}
