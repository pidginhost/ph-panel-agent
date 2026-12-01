package draftblobs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/dav/backend"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/listener"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/store"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// testIdentity returns a tenant identity rooted in a fresh tempdir so
// each test gets an isolated .draft-blobs/ tree.
func testIdentity(t *testing.T) (state.TenantIdentity, store.Paths) {
	t.Helper()
	home := t.TempDir()
	uid := os.Getuid()
	if uid == 0 {
		uid = 1
	}
	gid := os.Getgid()
	if gid == 0 {
		gid = 1
	}
	id := state.TenantIdentity{
		TenantID:   "tenant-1",
		Username:   "alice@example.com",
		HomeDir:    home,
		UID:        uid,
		GID:        gid,
		ResolvedAt: time.Now().UTC(),
	}
	paths, err := store.PathsFor(home)
	require.NoError(t, err)
	return id, paths
}

func newAuthedRequest(method, target string, body io.Reader, id state.TenantIdentity) *http.Request {
	r := httptest.NewRequest(method, target, body)
	return r.WithContext(backend.ContextWithAuth(r.Context(), id))
}

func sha256Hex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// TestHandlerPutHappyPath verifies a 64-char hex hash + matching body
// lands in `.draft-blobs/<hash>` with mode 0600.
func TestHandlerPutHappyPath(t *testing.T) {
	id, paths := testIdentity(t)
	h := New()

	body := []byte("hello draft attachment")
	hash := sha256Hex(body)

	req := newAuthedRequest(http.MethodPut, RoutePrefix+hash, bytes.NewReader(body), id)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)

	blobPath := filepath.Join(paths.DraftBlobsDir, hash)
	info, err := os.Stat(blobPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
	assert.Equal(t, int64(len(body)), info.Size())

	got, err := os.ReadFile(blobPath) // #nosec G304 -- test path
	require.NoError(t, err)
	assert.Equal(t, body, got)
}

// TestHandlerPutHashMismatchLeavesNoFile asserts that a body that
// hashes to something other than the URL segment is rejected (400)
// and no file ends up in `.draft-blobs/`.
func TestHandlerPutHashMismatchLeavesNoFile(t *testing.T) {
	id, paths := testIdentity(t)
	h := New()

	body := []byte("real body bytes")
	// Use a different body's hash for the URL.
	claimedHash := sha256Hex([]byte("totally different body"))

	req := newAuthedRequest(http.MethodPut, RoutePrefix+claimedHash, bytes.NewReader(body), id)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)

	// No blob file with the claimed hash should exist.
	_, err := os.Stat(filepath.Join(paths.DraftBlobsDir, claimedHash))
	require.True(t, errors.Is(err, os.ErrNotExist), "expected no file at claimed hash, got %v", err)

	// No leftover temp files either.
	entries, err := os.ReadDir(paths.DraftBlobsDir)
	if err == nil {
		for _, e := range entries {
			assert.False(t, strings.HasPrefix(e.Name(), "blob-.tmp-"), "stale temp file %s left after mismatch", e.Name())
		}
	}
}

// TestHandlerPutIdempotent asserts that a second PUT of the same
// hash + body returns 200 without rewriting the file. Mtime is
// expected to stay the same (handler does NOT bump mtime on the
// idempotent path; documented).
func TestHandlerPutIdempotent(t *testing.T) {
	id, paths := testIdentity(t)
	h := New()

	body := []byte("idempotency check body")
	hash := sha256Hex(body)
	blobPath := filepath.Join(paths.DraftBlobsDir, hash)

	req1 := newAuthedRequest(http.MethodPut, RoutePrefix+hash, bytes.NewReader(body), id)
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	require.Equal(t, http.StatusOK, rec1.Code)

	info1, err := os.Stat(blobPath)
	require.NoError(t, err)
	mtime1 := info1.ModTime()

	// Force at least one filesystem-tick gap so a bumped mtime would
	// be visible. Many filesystems have ms-level resolution; sleep
	// long enough to overshoot.
	time.Sleep(20 * time.Millisecond)

	req2 := newAuthedRequest(http.MethodPut, RoutePrefix+hash, bytes.NewReader(body), id)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	require.Equal(t, http.StatusOK, rec2.Code)

	info2, err := os.Stat(blobPath)
	require.NoError(t, err)
	assert.Equal(t, info1.Size(), info2.Size())
	assert.True(t, info2.ModTime().Equal(mtime1),
		"mtime must not advance on idempotent PUT (so repeated PUTs cannot keep an abandoned blob alive forever); was %s now %s",
		mtime1, info2.ModTime())
}

func TestHandlerPutExistingBlobStillValidatesBody(t *testing.T) {
	id, paths := testIdentity(t)
	h := New()

	body := []byte("already stored body")
	hash := sha256Hex(body)
	blobPath := filepath.Join(paths.DraftBlobsDir, hash)
	require.NoError(t, os.MkdirAll(paths.DraftBlobsDir, 0700))
	require.NoError(t, os.WriteFile(blobPath, body, 0600))

	req := newAuthedRequest(http.MethodPut, RoutePrefix+hash, bytes.NewReader([]byte("wrong bytes")), id)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	got, err := os.ReadFile(blobPath) // #nosec G304 -- test path
	require.NoError(t, err)
	assert.Equal(t, body, got, "mismatched idempotent PUT must not acknowledge or replace the existing blob")
}

func TestHandlerPutRepairsCorruptExistingBlob(t *testing.T) {
	id, paths := testIdentity(t)
	h := New()

	body := []byte("correct repair body")
	hash := sha256Hex(body)
	blobPath := filepath.Join(paths.DraftBlobsDir, hash)
	require.NoError(t, os.MkdirAll(paths.DraftBlobsDir, 0700))
	require.NoError(t, os.WriteFile(blobPath, []byte("corrupt existing bytes"), 0600))

	req := newAuthedRequest(http.MethodPut, RoutePrefix+hash, bytes.NewReader(body), id)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	got, err := os.ReadFile(blobPath) // #nosec G304 -- test path
	require.NoError(t, err)
	assert.Equal(t, body, got, "PUT with the correct body should restore content-address integrity")
}

func TestHandlerGetHappyPath(t *testing.T) {
	id, paths := testIdentity(t)
	h := New()

	body := []byte("get-me bytes")
	hash := sha256Hex(body)
	require.NoError(t, os.MkdirAll(paths.DraftBlobsDir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(paths.DraftBlobsDir, hash), body, 0600))

	req := newAuthedRequest(http.MethodGet, RoutePrefix+hash, nil, id)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, body, rec.Body.Bytes())
}

func TestHandlerGetMissingIs404(t *testing.T) {
	id, _ := testIdentity(t)
	h := New()
	missing := sha256Hex([]byte("never written"))

	req := newAuthedRequest(http.MethodGet, RoutePrefix+missing, nil, id)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestHandlerHeadHappyPathHasNoBody(t *testing.T) {
	id, paths := testIdentity(t)
	h := New()

	body := []byte("HEAD me")
	hash := sha256Hex(body)
	require.NoError(t, os.MkdirAll(paths.DraftBlobsDir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(paths.DraftBlobsDir, hash), body, 0600))

	req := newAuthedRequest(http.MethodHead, RoutePrefix+hash, nil, id)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, 0, rec.Body.Len(), "HEAD must not write a body")
	assert.NotEmpty(t, rec.Header().Get("Content-Length"))
}

func TestHandlerHeadMissingIs404(t *testing.T) {
	id, _ := testIdentity(t)
	h := New()
	missing := sha256Hex([]byte("absent"))

	req := newAuthedRequest(http.MethodHead, RoutePrefix+missing, nil, id)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Equal(t, 0, rec.Body.Len())
}

// TestHandlerPutRejectsBadHash asserts a malformed hash returns 400
// with a rejection reason that does NOT echo the path back into the
// response body (so untrusted input never round-trips).
func TestHandlerPutRejectsBadHash(t *testing.T) {
	id, _ := testIdentity(t)
	h := New()

	req := newAuthedRequest(http.MethodPut, RoutePrefix+"bad-hash", strings.NewReader("body"), id)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.NotContains(t, rec.Body.String(), "bad-hash", "response must not include the rejected hash")
	assert.NotContains(t, rec.Body.String(), "/.draft-blobs", "response must not leak the on-disk path")
}

func TestHandlerGetRejectsBadHash(t *testing.T) {
	id, _ := testIdentity(t)
	h := New()

	req := newAuthedRequest(http.MethodGet, RoutePrefix+"NOTAHASH", nil, id)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.NotContains(t, rec.Body.String(), "NOTAHASH")
}

func TestHandlerRejectsNestedPath(t *testing.T) {
	id, _ := testIdentity(t)
	h := New()

	hash := sha256Hex([]byte("x"))
	req := newAuthedRequest(http.MethodGet, RoutePrefix+hash+"/extra", nil, id)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestHandlerWithoutAuthIs401WhenMountedDirectly(t *testing.T) {
	// When the handler is hit without an auth-stamped context (e.g.,
	// because someone forgot to wire the listener auth middleware) it
	// returns 401, never 500. The integration test below proves the
	// real wiring layers Basic auth on top.
	h := New()
	hash := sha256Hex([]byte("x"))
	req := httptest.NewRequest(http.MethodGet, RoutePrefix+hash, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

// TestHandlerBehindBasicAuthRejectsAnonymous verifies the integration
// with listener.AuthMiddleware: an unauthenticated request returns
// 401 with WWW-Authenticate before the draft-blobs handler runs.
func TestHandlerBehindBasicAuthRejectsAnonymous(t *testing.T) {
	verifier := &stubVerifier{allow: map[string]string{"alice@example.com": "s3cret"}}
	resolver := stubResolver{}
	cache := newCache(t)

	wrapped := listener.AuthMiddleware(verifier, &resolver, cache, New())
	req := httptest.NewRequest(http.MethodGet, RoutePrefix+sha256Hex([]byte("x")), nil)
	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), "Basic")
}

// TestHandlerBehindBasicAuthAcceptsAuthorisedRequest verifies the
// happy-path integration: Basic credentials are accepted and the
// resolved tenant identity is stamped onto the request context for
// the handler.
func TestHandlerBehindBasicAuthAcceptsAuthorisedRequest(t *testing.T) {
	id, paths := testIdentity(t)
	verifier := &stubVerifier{allow: map[string]string{"alice@example.com": "s3cret"}}
	resolver := stubResolver{identities: map[string]state.TenantIdentity{"alice@example.com": id}}
	cache := newCache(t)

	body := []byte("auth-then-put body")
	hash := sha256Hex(body)
	wrapped := listener.AuthMiddleware(verifier, &resolver, cache, New())

	req := httptest.NewRequest(http.MethodPut, RoutePrefix+hash, bytes.NewReader(body))
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("alice@example.com:s3cret")))
	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	_, err := os.Stat(filepath.Join(paths.DraftBlobsDir, hash))
	require.NoError(t, err)
}

func TestHandlerRejectsUnknownMethod(t *testing.T) {
	id, _ := testIdentity(t)
	h := New()
	hash := sha256Hex([]byte("x"))
	req := newAuthedRequest(http.MethodDelete, RoutePrefix+hash, nil, id)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
	assert.Contains(t, rec.Header().Get("Allow"), "PUT")
}

func TestHandlerPutRejectsOversizedBody(t *testing.T) {
	id, _ := testIdentity(t)
	h := New()

	big := make([]byte, maxBlobBytes+1)
	hash := sha256Hex(big)

	req := newAuthedRequest(http.MethodPut, RoutePrefix+hash, bytes.NewReader(big), id)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
}

// TestHandlerPutRejectsExistingSymlinkAtTarget mirrors the
// Stage A3 symlink-rejection pattern: a tenant cannot prime
// `.draft-blobs/<hash>` as a symlink and then hit PUT to overwrite
// some file elsewhere.
func TestHandlerPutRejectsExistingSymlinkAtTarget(t *testing.T) {
	id, paths := testIdentity(t)
	h := New()

	body := []byte("body that should never overwrite the symlink target")
	hash := sha256Hex(body)
	require.NoError(t, os.MkdirAll(paths.DraftBlobsDir, 0700))

	// Plant a symlink at the eventual blob target pointing outside the
	// tree.
	victim := filepath.Join(t.TempDir(), "victim")
	require.NoError(t, os.WriteFile(victim, []byte("keep me"), 0600))
	require.NoError(t, os.Symlink(victim, filepath.Join(paths.DraftBlobsDir, hash)))

	req := newAuthedRequest(http.MethodPut, RoutePrefix+hash, bytes.NewReader(body), id)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	// Either the lock open or the lstat sees the symlink and bails;
	// the important assertion is that the victim file is untouched.
	got, err := os.ReadFile(victim) // #nosec G304 -- test path
	require.NoError(t, err)
	assert.Equal(t, []byte("keep me"), got, "symlink at blob target must not redirect PUT body to the victim file")
	assert.NotEqual(t, http.StatusOK, rec.Code, "symlink target must not surface as a successful upload")
}

// TestHandlerConcurrentPutsOfSameHashConverge proves the per-blob
// flock makes concurrent uploads of the same hash safe (each one
// either takes the fast-path or wins the rename).
func TestHandlerConcurrentPutsOfSameHashConverge(t *testing.T) {
	id, paths := testIdentity(t)
	h := New()

	body := []byte("concurrent body bytes")
	hash := sha256Hex(body)
	const goroutines = 16
	var wg sync.WaitGroup
	var oks atomic.Int32
	ready := make(chan struct{})
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-ready
			req := newAuthedRequest(http.MethodPut, RoutePrefix+hash, bytes.NewReader(body), id)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code == http.StatusOK {
				oks.Add(1)
			}
		}()
	}
	close(ready)
	wg.Wait()

	assert.Equal(t, int32(goroutines), oks.Load())
	info, err := os.Stat(filepath.Join(paths.DraftBlobsDir, hash))
	require.NoError(t, err)
	assert.Equal(t, int64(len(body)), info.Size())
}

func TestHandlerPutWaitsForSweepLock(t *testing.T) {
	id, paths := testIdentity(t)
	h := New()
	require.NoError(t, os.MkdirAll(paths.DraftBlobsDir, 0700))

	dir, err := openBlobsDir(paths)
	require.NoError(t, err)
	defer func() { require.NoError(t, dir.Close()) }()
	lock, err := lockSweep(context.Background(), dir, id)
	require.NoError(t, err)
	lockHeld := true

	body := []byte("sweep lock body")
	hash := sha256Hex(body)
	reader := &blockingBody{
		started: make(chan struct{}),
		release: make(chan struct{}),
		body:    body,
	}
	releasedBody := false
	defer func() {
		if lockHeld {
			require.NoError(t, closeFlock(lock))
		}
		if !releasedBody {
			close(reader.release)
		}
	}()

	done := make(chan int, 1)
	go func() {
		req := newAuthedRequest(http.MethodPut, RoutePrefix+hash, reader, id)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		done <- rec.Code
	}()

	select {
	case <-reader.started:
		t.Fatal("PUT read the request body while the janitor sweep lock was held")
	case <-time.After(100 * time.Millisecond):
	}

	require.NoError(t, closeFlock(lock))
	lockHeld = false
	close(reader.release)
	releasedBody = true

	select {
	case code := <-done:
		assert.Equal(t, http.StatusOK, code)
	case <-time.After(2 * time.Second):
		t.Fatal("PUT did not finish after releasing the sweep lock")
	}
}

type blockingBody struct {
	started chan struct{}
	release chan struct{}
	body    []byte
	off     int
	once    sync.Once
}

func (b *blockingBody) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	<-b.release
	if b.off >= len(b.body) {
		return 0, io.EOF
	}
	n := copy(p, b.body[b.off:])
	b.off += n
	return n, nil
}

// stubs for the integration tests with listener.AuthMiddleware.

type stubVerifier struct {
	allow map[string]string
}

func (s *stubVerifier) Verify(_ context.Context, user, pass string) error {
	want, ok := s.allow[user]
	if !ok || want != pass {
		return errors.New("invalid")
	}
	return nil
}

type stubResolver struct {
	identities map[string]state.TenantIdentity
}

func (s *stubResolver) ResolveMailboxIdentity(_ context.Context, mailbox string) (state.TenantIdentity, string, error) {
	id, ok := s.identities[strings.ToLower(strings.TrimSpace(mailbox))]
	if !ok {
		return state.TenantIdentity{}, "", listener.ErrMailboxIdentityNotFound
	}
	return id, "", nil
}

func newCache(t *testing.T) *listener.CredentialCache {
	t.Helper()
	key := bytes.Repeat([]byte{0xab}, 32)
	c, err := listener.NewCredentialCache(key, 5*time.Minute, 30*time.Minute)
	require.NoError(t, err)
	return c
}
