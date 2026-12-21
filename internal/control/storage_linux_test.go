package control

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Exercise two real Linux filesystems without writing or filling either one.
func TestStaticStorageLinuxFilesystems(t *testing.T) {
	root, _, err := readStorage(t.Context(), "/")
	require.NoError(t, err)
	shm, usage, err := readStorage(t.Context(), "/dev/shm")
	if err != nil || shm == root {
		t.Skip("no distinct shared memory mount")
	}
	got := sampleStorage(t.Context(), []string{"/", "/", "/dev/shm", "/"}, readStorage)
	require.Len(t, got, 2)
	require.Equal(t, []string{"system", "homes", "uploads"}, got[0].Roles)
	require.Equal(t, []string{"releases"}, got[1].Roles)
	require.False(t, got[1].Unavailable)
	require.Positive(t, usage.AvailableBytes+usage.UsedBytes)
	require.Positive(t, got[1].AvailableBytes+got[1].UsedBytes)
}
