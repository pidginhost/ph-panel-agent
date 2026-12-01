package logs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/files"
)

const (
	// maxTailLines bounds the lines one tail returns.
	maxTailLines = 10000
	// Leave room for LogEntry's protobuf tags and timestamp within gRPC's
	// default 4 MiB receive limit, even when the window is one long line.
	tailMaxBytes = (4 << 20) - 64
)

// TailFileConfined returns the last n lines of relPath beneath baseDir,
// oldest first, at most maxTailLines of them. The file is opened through
// files.OpenConfinedRegular, so a symlink, FIFO, or other non-regular file is
// refused without blocking. Only the last tailMaxBytes present at open time
// are retained, with one extra byte read to check the first line boundary:
// the tenant decides how large its logs grow, so neither the read nor the
// memory it takes may grow with them.
func TailFileConfined(baseDir, relPath string, n int) ([]string, error) {
	if n <= 0 {
		return nil, nil
	}
	f, info, err := files.OpenConfinedRegular(baseDir, relPath)
	if err != nil {
		return nil, fmt.Errorf("open confined %s: %w", relPath, err)
	}
	defer f.Close()

	return tailWindow(f, info.Size(), n)
}

// tailWindow returns the last n lines, at most maxTailLines, of the first
// size bytes of r, reading no more than tailMaxBytes plus one boundary byte.
// Lines split like bufio.ScanLines. A window that starts inside a line drops
// that partial line.
func tailWindow(r io.ReaderAt, size int64, n int) ([]string, error) {
	if n <= 0 {
		return nil, nil
	}
	if n > maxTailLines {
		n = maxTailLines
	}
	start := max(size-tailMaxBytes, 0)
	// Read the boundary byte together with the window. A second read could
	// fail or describe a different line after a concurrent truncation.
	readStart := max(start-1, 0)
	buf := make([]byte, size-readStart)
	read, err := r.ReadAt(buf, readStart)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("read log: %w", err)
	}
	// The log may have been truncated since it was opened.
	buf = buf[:read]
	if len(buf) == 0 {
		return nil, nil
	}
	if start > 0 {
		prev := buf[0]
		buf = buf[1:]
		if prev != '\n' {
			cut := bytes.IndexByte(buf, '\n')
			if cut < 0 {
				return nil, nil
			}
			buf = buf[cut+1:]
		}
	}
	if len(buf) == 0 {
		return nil, nil
	}
	// Select the requested suffix before allocating string headers. A
	// window of blank lines must not allocate millions of unused entries.
	buf = bytes.TrimSuffix(buf, []byte{'\n'})
	cut := len(buf)
	for range n {
		cut = bytes.LastIndexByte(buf[:cut], '\n')
		if cut < 0 {
			break
		}
	}
	lines := strings.Split(string(buf[cut+1:]), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimSuffix(line, "\r")
	}
	return lines, nil
}
