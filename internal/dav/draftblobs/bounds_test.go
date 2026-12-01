package draftblobs

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type growingBlobResponse struct {
	*httptest.ResponseRecorder
	grow func()
}

func (w growingBlobResponse) WriteHeader(code int) {
	w.ResponseRecorder.WriteHeader(code)
	w.grow()
}

func TestHandlerGetBoundsGrowingBlob(t *testing.T) {
	id, paths := testIdentity(t)
	body := []byte("original blob")
	hash := sha256Hex(body)
	require.NoError(t, os.MkdirAll(paths.DraftBlobsDir, 0o700))
	path := filepath.Join(paths.DraftBlobsDir, hash)
	require.NoError(t, os.WriteFile(path, body, 0o600))
	rec := httptest.NewRecorder()
	w := growingBlobResponse{rec, func() {
		// Grow the already-open file after Content-Length is committed.
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		require.NoError(t, err)
		_, err = f.Write([]byte("unannounced bytes"))
		require.NoError(t, err)
		require.NoError(t, f.Close())
	}}
	New().ServeHTTP(w, newAuthedRequest(http.MethodGet, RoutePrefix+hash, nil, id))
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, fmt.Sprint(len(body)), rec.Header().Get("Content-Length"))
	assert.Equal(t, body, rec.Body.Bytes(), "GET must stop at the opened file's size")
}

func TestHandlerReadsRejectOversizedBlob(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		t.Run(method, func(t *testing.T) {
			id, paths := testIdentity(t)
			require.NoError(t, os.MkdirAll(paths.DraftBlobsDir, 0o700))
			hash := sha256Hex([]byte("oversized"))
			f, err := os.Create(filepath.Join(paths.DraftBlobsDir, hash))
			require.NoError(t, err)
			require.NoError(t, f.Truncate(maxBlobBytes+1))
			require.NoError(t, f.Close())
			rec := httptest.NewRecorder()
			New().ServeHTTP(rec, newAuthedRequest(method, RoutePrefix+hash, nil, id))
			assert.Equal(t, http.StatusInternalServerError, rec.Code)
			assert.Less(t, rec.Body.Len(), 1024, "must not stream an oversized tenant file")
		})
	}
}

// Use a real independently opened flock, as another upload or a tenant
// process could. Releasing it on failure also lets the old implementation
// finish, so a failed regression does not leak a goroutine or hang the suite.
func TestBlobOperationsCancelLockWait(t *testing.T) {
	for _, tc := range []struct {
		operation string
		lock      string
	}{
		{"put", "sweep"}, {"put", "blob"},
		{"import", "sweep"}, {"import", "blob"},
		{"sweep", "sweep"},
	} {
		t.Run(tc.operation+"/"+tc.lock, func(t *testing.T) {
			id, paths := testIdentity(t)
			require.NoError(t, os.MkdirAll(paths.DraftBlobsDir, 0o700))
			body := []byte("cancelled upload")
			hash := sha256Hex(body)
			name := ".sweep.lock"
			if tc.lock == "blob" {
				name = hash + ".lock"
			}
			lock, err := os.OpenFile(filepath.Join(paths.DraftBlobsDir, name), os.O_CREATE|os.O_RDWR, 0o600)
			require.NoError(t, err)
			defer lock.Close()
			fd, err := safeFD(lock)
			require.NoError(t, err)
			require.NoError(t, syscall.Flock(fd, syscall.LOCK_EX))
			defer func() { require.NoError(t, syscall.Flock(fd, syscall.LOCK_UN)) }()

			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				switch tc.operation {
				case "put":
					req := newAuthedRequest(http.MethodPut, RoutePrefix+hash, bytes.NewReader(body), id)
					requestCtx, stop := context.WithCancel(req.Context())
					defer stop()
					unregister := context.AfterFunc(ctx, stop)
					defer unregister()
					rec := httptest.NewRecorder()
					New().ServeHTTP(rec, req.WithContext(requestCtx))
					if rec.Code == http.StatusOK {
						done <- fmt.Errorf("cancelled PUT succeeded")
						return
					}
					done <- nil
				case "import":
					_, _, err := WriteBlob(ctx, paths, id, hash, bytes.NewReader(body), 0)
					done <- err
				case "sweep":
					j, err := NewJanitor(JanitorConfig{Tenants: &fakeLister{}, RefIndex: &fakeRefIndex{}})
					if err == nil {
						err = j.sweepTenant(ctx, id, time.Now())
					}
					done <- err
				}
			}()
			select {
			case err := <-done:
				if tc.operation == "put" {
					assert.NoError(t, err)
				} else {
					assert.ErrorIs(t, err, context.DeadlineExceeded)
				}
			case <-time.After(2 * time.Second):
				assert.Fail(t, "operation ignored cancellation while waiting for a lock")
				require.NoError(t, syscall.Flock(fd, syscall.LOCK_UN))
				_ = <-done
			}
			assert.NoFileExists(t, filepath.Join(paths.DraftBlobsDir, hash))
		})
	}
}

type cancellingBlobBody struct {
	cancel context.CancelFunc
	body   []byte
}

func (r cancellingBlobBody) Read(p []byte) (int, error) {
	r.cancel()
	return copy(p, r.body), io.EOF
}

func TestWriteBlobCancellationPreservesExistingFile(t *testing.T) {
	for _, existing := range []string{"", "corrupt", "complete body"} {
		t.Run("existing="+existing, func(t *testing.T) {
			id, paths := testIdentity(t)
			require.NoError(t, os.MkdirAll(paths.DraftBlobsDir, 0o700))
			body := []byte("complete body")
			hash := sha256Hex(body)
			path := filepath.Join(paths.DraftBlobsDir, hash)
			if existing != "" {
				require.NoError(t, os.WriteFile(path, []byte(existing), 0o600))
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			_, _, err := WriteBlob(ctx, paths, id, hash, cancellingBlobBody{cancel, body}, 0)
			assert.ErrorIs(t, err, context.Canceled)
			if existing == "" {
				assert.NoFileExists(t, path)
			} else {
				got, err := os.ReadFile(path)
				require.NoError(t, err)
				assert.Equal(t, existing, string(got))
			}
			temps, err := filepath.Glob(filepath.Join(paths.DraftBlobsDir, "blob-.tmp-*"))
			require.NoError(t, err)
			assert.Empty(t, temps)
		})
	}
}

func TestWriteBlobMaximumLimit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		size    int
		wantErr error
	}{
		{"small body", 10, nil},
		{"over service limit", int(maxBlobBytes) + 1, ErrBlobSizeOverflow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, paths := testIdentity(t)
			body := bytes.Repeat([]byte("x"), tc.size)
			hash := sha256Hex(body)
			existed, written, err := WriteBlob(context.Background(), paths, id, hash, bytes.NewReader(body), math.MaxInt64)
			if tc.wantErr != nil {
				assert.ErrorIs(t, err, tc.wantErr)
				assert.NoFileExists(t, filepath.Join(paths.DraftBlobsDir, hash))
				return
			}
			require.NoError(t, err)
			assert.False(t, existed)
			assert.Equal(t, int64(len(body)), written)
			existed, written, err = WriteBlob(context.Background(), paths, id, hash, bytes.NewReader(body), math.MaxInt64)
			require.NoError(t, err)
			assert.True(t, existed)
			assert.Equal(t, int64(len(body)), written)
		})
	}
}
