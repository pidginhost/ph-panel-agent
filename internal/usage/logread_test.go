package usage

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadAppendedLinesSkipsOversizedLineAcrossPasses(t *testing.T) {
	for _, appendLater := range []bool{false, true} {
		t.Run(map[bool]string{false: "window boundary", true: "append boundary"}[appendLater], func(t *testing.T) {
			f, err := os.CreateTemp(t.TempDir(), "log")
			require.NoError(t, err)
			defer f.Close()
			body := strings.Repeat("x", maxLogLineBytes+20)
			require.NoError(t, os.WriteFile(f.Name(), []byte(body), 0600))
			if !appendLater {
				_, err = f.WriteAt([]byte("123|999\n123|7\n"), int64(len(body)))
				require.NoError(t, err)
			}
			info, err := f.Stat()
			require.NoError(t, err)
			var lines []string
			collect := func(line []byte) { lines = append(lines, string(line)) }
			state, err := readAppendedLines(f, info.Size(), fileState{}, int64(len(body)), collect)
			require.NoError(t, err)
			assert.Empty(t, lines)
			// State must retain the discard flag through a reporter restart.
			encoded, err := json.Marshal(state)
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(encoded, &state))
			if appendLater {
				_, err = f.WriteAt([]byte("123|999\n123|7\n"), int64(len(body)))
				require.NoError(t, err)
			}
			info, err = f.Stat()
			require.NoError(t, err)
			_, err = readAppendedLines(f, info.Size(), state, maxLogReadBytes, collect)
			require.NoError(t, err)
			assert.Equal(t, []string{"123|7"}, lines, "the suffix of a discarded line is not a new record")
		})
	}
}
