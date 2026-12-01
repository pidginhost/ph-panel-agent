package files

import (
	"bytes"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func encodeUpload(t *testing.T, finish bool, chunks ...[]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	upload := uploadWriter{w: &buf}
	for _, chunk := range chunks {
		require.NoError(t, upload.WriteChunk(chunk))
	}
	if finish {
		require.NoError(t, upload.Finish())
	}
	return buf.Bytes()
}

func TestUploadFramingRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name   string
		chunks [][]byte
		want   string
	}{
		{"empty upload", nil, ""},
		{"empty chunks are skipped", [][]byte{{}, []byte("a"), {}}, "a"},
		{"several chunks", [][]byte{[]byte("hello "), []byte("world")}, "hello world"},
		{"large chunk", [][]byte{bytes.Repeat([]byte("x"), 3*chunkSize+7)}, string(bytes.Repeat([]byte("x"), 3*chunkSize+7))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := io.ReadAll(newUploadReader(bytes.NewReader(encodeUpload(t, true, tc.chunks...))))
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(got))
		})
	}
}

// TestUploadReaderRejectsUnfinishedUpload is the property atomic uploads
// rest on: however the stream stops, the worker sees an error rather than
// the end of a file, unless the agent sent the end frame.
func TestUploadReaderRejectsUnfinishedUpload(t *testing.T) {
	complete := encodeUpload(t, true, []byte("hello"), []byte("world"))
	for _, tc := range []struct {
		name  string
		input []byte
	}{
		{"nothing", nil},
		{"no end frame", encodeUpload(t, false, []byte("hello"), []byte("world"))},
		{"cut inside a chunk", complete[:4]},
		{"cut inside a length", []byte{0x80}},
		{"raw bytes", []byte("worker data")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := io.ReadAll(newUploadReader(bytes.NewReader(tc.input)))
			require.ErrorIs(t, err, errUploadIncomplete)
		})
	}
}

func TestUploadReaderRejectsDataAfterEnd(t *testing.T) {
	input := append(encodeUpload(t, true, []byte("hello")), 'x')
	_, err := io.ReadAll(newUploadReader(bytes.NewReader(input)))
	require.Error(t, err)
	assert.NotErrorIs(t, err, errUploadIncomplete)
	assert.Contains(t, err.Error(), "after the end")
}
