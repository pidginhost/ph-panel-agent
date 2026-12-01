package files

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUploadPreservesFilesWithTemporaryNames(t *testing.T) {
	for _, tc := range []struct {
		name       string
		target     bool
		incomplete bool
	}{
		{"unrelated file during success", false, false},
		{"unrelated file during abort", false, true},
		{"target during abort", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			name := uploadTempPrefix + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
			path := filepath.Join(home, name)
			require.NoError(t, os.WriteFile(path, []byte("tenant data"), 0o640))
			old := time.Now().Add(-24 * time.Hour)
			require.NoError(t, os.Chtimes(path, old, old))
			target := "upload.txt"
			if tc.target {
				target = name
			}
			input := FramedUpload([]byte("replacement"))
			if tc.incomplete {
				input = input[:len(input)-1]
			}
			err := RunWorker(bytes.NewReader(input), io.Discard, "write", home, target, "", "", 0, "", "", 0, 0, false)
			if tc.incomplete {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			body, err := os.ReadFile(path)
			require.NoError(t, err, "a filename and age do not prove worker ownership")
			assert.Equal(t, "tenant data", string(body))
		})
	}
}
