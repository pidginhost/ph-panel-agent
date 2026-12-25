package listener

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/dav/backend"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

const testEvent = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260101T000000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"

// davTestServer serves one tenant home per mailbox, each with password "pw".
func davTestServer(t *testing.T, mailboxes ...string) (*Server, map[string]string) {
	t.Helper()
	homes, allow := map[string]string{}, map[string]string{}
	var ids []state.TenantIdentity
	for _, mailbox := range mailboxes {
		homes[mailbox], allow[mailbox] = t.TempDir(), "pw"
		ids = append(ids, state.TenantIdentity{TenantID: mailbox, Username: mailbox, HomeDir: homes[mailbox], UID: max(os.Getuid(), 1), GID: max(os.Getgid(), 1)})
	}
	cache := newTestCache(t)
	for _, id := range ids {
		cache.Store(id.Username, "pw", "", id)
	}
	s, err := NewServer(Config{TLSConfig: &tls.Config{}}, backend.New(), &stubVerifier{allow: allow}, resolverFor(ids...), cache)
	require.NoError(t, err)
	return s, homes
}

func davRequest(ctx context.Context, s *Server, mailbox, method, path, contentType string, body io.Reader) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, body).WithContext(ctx)
	r.Header.Set("Authorization", basicHeader(mailbox, "pw"))
	r.Header.Set("Depth", "1")
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

// A tenant owns the sequence lock file, so any process of it can hold the
// lock. That must neither delay other tenants nor its own requests for long.
func TestHeldSequenceLockDoesNotStallOtherTenants(t *testing.T) {
	const holder, other = "a@example.com", "b@example.net"
	s, homes := davTestServer(t, holder, other)
	put := func(ctx context.Context, mailbox string) int {
		return davRequest(ctx, s, mailbox, "PUT", "/dav/calendar/"+mailbox+"/default/x.ics", "text/calendar", strings.NewReader(testEvent)).Code
	}
	require.Equal(t, http.StatusCreated, put(t.Context(), holder))
	require.Equal(t, http.StatusCreated, put(t.Context(), other))
	seqFile := filepath.Join(homes[holder], ".dav/.meta/seq.json")
	before, err := os.ReadFile(seqFile)
	require.NoError(t, err)

	lock, err := os.OpenFile(seqFile+".lock", os.O_RDWR, 0)
	require.NoError(t, err)
	defer lock.Close()
	require.NoError(t, syscall.Flock(int(lock.Fd()), syscall.LOCK_EX))
	blocked := make(chan int, 1)
	go func() { blocked <- put(t.Context(), holder) }()
	time.Sleep(200 * time.Millisecond)

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	assert.Equal(t, http.StatusCreated, put(ctx, other))
	select {
	case code := <-blocked:
		assert.Equal(t, http.StatusInternalServerError, code)
	case <-time.After(20 * time.Second):
		t.Fatal("a request waits without bound for a lock its tenant holds")
	}
	after, err := os.ReadFile(seqFile)
	require.NoError(t, err)
	assert.Equal(t, before, after, "a refused write must not advance the sequence")
	require.NoError(t, syscall.Flock(int(lock.Fd()), syscall.LOCK_UN))
	assert.Equal(t, http.StatusCreated, put(t.Context(), holder))
}
