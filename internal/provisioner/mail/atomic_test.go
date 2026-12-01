package mail

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepairManagedFileOwnershipRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	path := filepath.Join(dir, "passwd")
	require.NoError(t, os.WriteFile(victim, []byte("do not touch\n"), 0o640))
	require.NoError(t, os.Symlink(victim, path))

	info, err := os.Stat(victim)
	require.NoError(t, err)
	stat, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)

	changed, err := repairManagedFileOwnership(path, int(stat.Uid), int(stat.Gid))
	require.Error(t, err)
	assert.False(t, changed)
	assert.Contains(t, err.Error(), "open managed file")
	body, readErr := os.ReadFile(victim)
	require.NoError(t, readErr)
	assert.Equal(t, "do not touch\n", string(body))
}

func TestRepairFileOwnership(t *testing.T) {
	path := t.TempDir() + "/passwd"
	require.NoError(t, os.WriteFile(path, []byte("user:hash\n"), 0o640))
	info, err := os.Stat(path)
	require.NoError(t, err)
	stat, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)

	tests := []struct {
		name      string
		ownerUID  int
		groupGID  int
		chownErr  error
		wantWrite bool
		wantErr   bool
	}{
		{
			name:     "already desired",
			ownerUID: int(stat.Uid), groupGID: int(stat.Gid),
		},
		{
			name:     "fresh passwd requests root and dovecot ids",
			ownerUID: 0, groupGID: int(stat.Gid) + 1, wantWrite: true,
		},
		{
			name:     "wrong owner with correct group",
			ownerUID: int(stat.Uid) + 1, groupGID: int(stat.Gid), wantWrite: true,
		},
		{
			name:     "wrong group",
			ownerUID: int(stat.Uid), groupGID: int(stat.Gid) + 1, wantWrite: true,
		},
		{
			name:     "chown failure",
			ownerUID: int(stat.Uid) + 1, groupGID: int(stat.Gid),
			chownErr: errors.New("permission denied"), wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			called := false
			changed, err := repairFileOwnership(path, info, tt.ownerUID, tt.groupGID,
				func(gotPath string, gotUID, gotGID int) error {
					called = true
					assert.Equal(t, path, gotPath)
					assert.Equal(t, tt.ownerUID, gotUID)
					assert.Equal(t, tt.groupGID, gotGID)
					return tt.chownErr
				})
			if tt.wantErr {
				require.Error(t, err)
				assert.ErrorIs(t, err, tt.chownErr)
				assert.False(t, changed)
				assert.True(t, called, "the real chown error must not be masked")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantWrite, changed)
			assert.Equal(t, tt.wantWrite, called)
		})
	}
}
