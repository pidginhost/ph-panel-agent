package logs

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeLog(t *testing.T, body string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app.log"), []byte(body), 0o600))
	return dir, "app.log"
}

// A tenant controls how much it writes to its own logs. Tailing one reads a
// bounded window from the end, so a huge log costs the agent neither memory
// nor a full read, and the first, partial line of the window is dropped.
func TestTailFileConfinedReadsOnlyTheEnd(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "app.log"))
	require.NoError(t, err)
	// A sparse 64 MiB run with no line break, then two lines.
	require.NoError(t, f.Truncate(64<<20))
	_, err = f.WriteAt([]byte("\nlast-1\nlast-2\n"), 64<<20)
	require.NoError(t, err)
	require.NoError(t, f.Close())

	lines, err := TailFileConfined(dir, "app.log", 10)
	require.NoError(t, err)
	assert.Equal(t, []string{"last-1", "last-2"}, lines)
}

// A line longer than bufio.Scanner's default token must not fail the tail.
func TestTailFileConfinedReturnsLongLines(t *testing.T) {
	long := strings.Repeat("x", 100<<10)
	dir, name := writeLog(t, "first\n"+long+"\n")

	lines, err := TailFileConfined(dir, name, 5)
	require.NoError(t, err)
	assert.Equal(t, []string{"first", long}, lines)
}

// The panel asks for a line count; the agent returns at most maxTailLines.
func TestTailFileConfinedCapsTheLineCount(t *testing.T) {
	var b strings.Builder
	for i := range 2 * maxTailLines {
		fmt.Fprintf(&b, "line-%d\n", i)
	}
	dir, name := writeLog(t, b.String())

	lines, err := TailFileConfined(dir, name, 1<<30)
	require.NoError(t, err)
	require.Len(t, lines, maxTailLines)
	assert.Equal(t, fmt.Sprintf("line-%d", 2*maxTailLines-1), lines[len(lines)-1])
}

// Line splitting matches bufio.ScanLines: CRLF endings lose the CR, a final
// line without a newline counts, and blank lines are kept.
func TestTailFileConfinedSplitsLikeScanLines(t *testing.T) {
	dir, name := writeLog(t, "a\r\n\nb\nc")

	lines, err := TailFileConfined(dir, name, 10)
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "", "b", "c"}, lines)
}

func TestTailWindowAfterTruncation(t *testing.T) {
	for _, tt := range []struct {
		name string
		size int64
	}{
		{name: "empty", size: 0},
		{name: "before window", size: tailMaxBytes - 1},
		{name: "at window", size: tailMaxBytes},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, err := os.CreateTemp(t.TempDir(), "log")
			require.NoError(t, err)
			defer f.Close()
			require.NoError(t, f.Truncate(2*tailMaxBytes))
			info, err := f.Stat()
			require.NoError(t, err)
			require.NoError(t, f.Truncate(tt.size))

			lines, err := tailWindow(f, info.Size(), 10)
			require.NoError(t, err)
			assert.Empty(t, lines)
		})
	}
}

// Rotation after the window read must not invalidate the bytes already read.
func TestTailWindowTruncatedDuringRead(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "log")
	require.NoError(t, err)
	defer f.Close()
	const prefix = "old\n"
	require.NoError(t, f.Truncate(int64(len(prefix)+tailMaxBytes)))
	_, err = f.WriteAt([]byte(prefix+strings.Repeat("\n", tailMaxBytes-5)+"last\n"), 0)
	require.NoError(t, err)
	info, err := f.Stat()
	require.NoError(t, err)

	r := &truncateAfterRead{file: f}
	lines, err := tailWindow(r, info.Size(), 1)
	require.NoError(t, err)
	assert.Equal(t, []string{"last"}, lines)
}

type truncateAfterRead struct {
	file *os.File
}

func (r *truncateAfterRead) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.file.ReadAt(p, off)
	if truncateErr := r.file.Truncate(0); truncateErr != nil {
		return n, truncateErr
	}
	return n, err
}

func TestTailWindowBoundsLineAllocations(t *testing.T) {
	body := bytes.Repeat([]byte{'\n'}, tailMaxBytes)
	for _, n := range []int{1, maxTailLines} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			r := bytes.NewReader(body)
			result := testing.Benchmark(func(b *testing.B) {
				for b.Loop() {
					lines, err := tailWindow(r, int64(len(body)), n)
					if err != nil || len(lines) != n {
						b.Fatalf("tail returned %d lines, error %v", len(lines), err)
					}
				}
			})
			// A byte window, a string copy, and the bounded result slice fit
			// comfortably; one string header per newline in the file does not.
			assert.Less(t, result.AllocedBytesPerOp(), int64(3*tailMaxBytes))
		})
	}
}

func TestTailWindowBoundaries(t *testing.T) {
	long := strings.Repeat("x", tailMaxBytes-len("first\n"))
	for _, tt := range []struct {
		name string
		body string
		size int64
		want []string
	}{
		{name: "complete first line", body: "old\nfirst\n" + long, size: tailMaxBytes + 4, want: []string{"first", long}},
		{name: "one byte before window", body: "\nfirst\n" + long, size: tailMaxBytes + 1, want: []string{"first", long}},
		{name: "partial first line", body: "old first\n" + long, size: tailMaxBytes + 4, want: []string{long}},
		{name: "partial line only", body: strings.Repeat("x", tailMaxBytes+1), size: tailMaxBytes + 1},
		{name: "empty"},
		{name: "blank lines", body: "\n\n\n", size: 3, want: []string{"", ""}},
		{name: "ignore appended bytes", body: "before\nafter\n", size: 7, want: []string{"before"}},
		{name: "partial read", body: "before\n", size: 20, want: []string{"before"}},
		{name: "bare carriage return", body: "\r", size: 1, want: []string{""}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			lines, err := tailWindow(strings.NewReader(tt.body), tt.size, 2)
			require.NoError(t, err)
			assert.Equal(t, tt.want, lines)
		})
	}
}

func TestTailWindowReportsReadError(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "log")
	require.NoError(t, err)
	require.NoError(t, f.Close())
	_, err = tailWindow(f, 1, 1)
	require.ErrorIs(t, err, os.ErrClosed)
}

func TestTailWindowNonpositiveCount(t *testing.T) {
	for _, n := range []int{0, -1} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			lines, err := tailWindow(strings.NewReader("line\n"), 5, n)
			require.NoError(t, err)
			assert.Empty(t, lines)
		})
	}
}
