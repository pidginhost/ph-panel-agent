package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAttachCgroupRejectsNonCgroupFiles(t *testing.T) {
	for _, kind := range []string{"missing", "regular", "symlink", "directory"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "cgroup.procs")
			const original = "unchanged\n"
			target := filepath.Join(dir, "target")
			switch kind {
			case "regular":
				require.NoError(t, os.WriteFile(path, []byte(original), 0o600))
			case "symlink":
				require.NoError(t, os.WriteFile(target, []byte(original), 0o600))
				require.NoError(t, os.Symlink(target, path))
			case "directory":
				require.NoError(t, os.Mkdir(path, 0o700))
			}

			require.Error(t, (osSystem{}).AttachCgroup(path, os.Getpid()))
			switch kind {
			case "missing":
				assert.NoFileExists(t, path, "an attach must never create cgroup.procs")
			case "regular", "symlink":
				body, err := os.ReadFile(path)
				require.NoError(t, err)
				assert.Equal(t, original, string(body), "rejected targets must not be written")
			}
		})
	}
}
