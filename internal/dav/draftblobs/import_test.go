package draftblobs

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/dav/store"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func writeBlobTestIdentity(t *testing.T, home string) state.TenantIdentity {
	t.Helper()
	uid := os.Getuid()
	if uid == 0 {
		uid = 1
	}
	gid := os.Getgid()
	if gid == 0 {
		gid = 1
	}
	return state.TenantIdentity{
		TenantID:   "tenant-1",
		Username:   "alice@example.org",
		HomeDir:    home,
		UID:        uid,
		GID:        gid,
		ResolvedAt: time.Now().UTC(),
	}
}

func TestWriteBlobCreatesFreshFile(t *testing.T) {
	home := t.TempDir()
	id := writeBlobTestIdentity(t, home)
	paths, err := store.PathsFor(home)
	require.NoError(t, err)

	body := []byte("hello blob world")
	hash := sha256Hex(body)

	existed, written, err := WriteBlob(context.Background(), paths, id, hash, bytes.NewReader(body), 0)
	require.NoError(t, err)
	assert.False(t, existed)
	assert.Equal(t, int64(len(body)), written)

	got, err := os.ReadFile(filepath.Join(paths.DraftBlobsDir, hash))
	require.NoError(t, err)
	assert.Equal(t, body, got)
}

func TestWriteBlobIdempotentOnMatchingHash(t *testing.T) {
	home := t.TempDir()
	id := writeBlobTestIdentity(t, home)
	paths, err := store.PathsFor(home)
	require.NoError(t, err)

	body := []byte("idempotent")
	hash := sha256Hex(body)

	_, _, err = WriteBlob(context.Background(), paths, id, hash, bytes.NewReader(body), 0)
	require.NoError(t, err)

	existed, _, err := WriteBlob(context.Background(), paths, id, hash, bytes.NewReader(body), 0)
	require.NoError(t, err)
	assert.True(t, existed, "second write of same hash must report already_existed=true")
}

func TestWriteBlobRejectsHashMismatch(t *testing.T) {
	home := t.TempDir()
	id := writeBlobTestIdentity(t, home)
	paths, err := store.PathsFor(home)
	require.NoError(t, err)

	body := []byte("payload one")
	claimedHash := sha256Hex([]byte("payload two"))

	_, _, err = WriteBlob(context.Background(), paths, id, claimedHash, bytes.NewReader(body), 0)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrBlobHashMismatch)

	_, statErr := os.Stat(filepath.Join(paths.DraftBlobsDir, claimedHash))
	assert.True(t, os.IsNotExist(statErr), "mismatched body must not leave a file on disk")
}

func TestWriteBlobRejectsSizeOverflow(t *testing.T) {
	home := t.TempDir()
	id := writeBlobTestIdentity(t, home)
	paths, err := store.PathsFor(home)
	require.NoError(t, err)

	body := bytes.Repeat([]byte("a"), 1024)
	hash := sha256Hex(body)
	_, _, err = WriteBlob(context.Background(), paths, id, hash, bytes.NewReader(body), 64)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrBlobSizeOverflow)
}

func TestWriteBlobRejectsBadHash(t *testing.T) {
	home := t.TempDir()
	id := writeBlobTestIdentity(t, home)
	paths, err := store.PathsFor(home)
	require.NoError(t, err)

	_, _, err = WriteBlob(context.Background(), paths, id, "not-a-hash", bytes.NewReader([]byte("x")), 0)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid blob hash")
}

func TestWriteBlobReplacesCorruptExistingBlob(t *testing.T) {
	home := t.TempDir()
	id := writeBlobTestIdentity(t, home)
	paths, err := store.PathsFor(home)
	require.NoError(t, err)

	body := []byte("fresh body")
	hash := sha256Hex(body)

	// Plant a corrupt file at the deterministic path.
	require.NoError(t, os.MkdirAll(paths.DraftBlobsDir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(paths.DraftBlobsDir, hash), []byte("corrupt"), 0600))

	existed, written, err := WriteBlob(context.Background(), paths, id, hash, bytes.NewReader(body), 0)
	require.NoError(t, err)
	assert.False(t, existed)
	assert.Equal(t, int64(len(body)), written)

	got, err := os.ReadFile(filepath.Join(paths.DraftBlobsDir, hash))
	require.NoError(t, err)
	assert.Equal(t, body, got)
}
