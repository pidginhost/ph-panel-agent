package logs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
)

// fifoBlockBound separates a pass that finished from one stuck in a FIFO
// open, which never returns on its own. It is generous because a -race run
// on a loaded CI runner can take seconds for the whole pass.
const fifoBlockBound = 30 * time.Second

type staticTenantResolver struct {
	tenant Tenant
	err    error
}

func (r staticTenantResolver) ResolveLogTenant(string) (Tenant, error) {
	if r.err != nil {
		return Tenant{}, r.err
	}
	return r.tenant, nil
}

// newTestService returns a service for tenant alice together with her home
// dir and her root-owned nginx log dir under a temporary domlogs base.
func newTestService(t *testing.T) (*Service, string, string) {
	t.Helper()
	homeDir := t.TempDir()
	base := filepath.Join(t.TempDir(), "domlogs")
	logDir := filepath.Join(base, "alice")
	require.NoError(t, os.MkdirAll(logDir, 0o750))
	svc := NewService(staticTenantResolver{tenant: Tenant{Username: "alice", HomeDir: homeDir}}, base)
	return svc, homeDir, logDir
}

func TestDomainAccessStatsMissingLogReturnsNotPresent(t *testing.T) {
	svc, _, _ := newTestService(t)

	resp, err := svc.DomainAccessStats(context.Background(), &agentv1.DomainAccessStatsRequest{
		TenantId: "tenant-1",
		Domain:   "example.com",
	})

	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.False(t, resp.GetLogPresent())
	assert.Zero(t, resp.GetTotalRequests())
}

func TestDomainAccessStatsParsesConfinedDomainLog(t *testing.T) {
	svc, _, logDir := newTestService(t)
	require.NoError(t, os.WriteFile(filepath.Join(logDir, "example.com-access.log"), []byte(sampleAccessLog), 0644))

	resp, err := svc.DomainAccessStats(context.Background(), &agentv1.DomainAccessStatsRequest{
		TenantId: "tenant-1",
		Domain:   "Example.COM.",
		TopLimit: 2,
	})

	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.True(t, resp.GetLogPresent())
	assert.Equal(t, uint64(5), resp.GetTotalRequests())
	assert.Equal(t, uint64(2), resp.GetUniqueVisitors())
	require.Len(t, resp.GetTopPaths(), 2)
	assert.Equal(t, "/index.html", resp.GetTopPaths()[0].GetKey())
}

func TestDomainAccessStatsRejectsInvalidDomain(t *testing.T) {
	tests := []struct {
		name   string
		domain string
	}{
		{name: "path traversal", domain: "../example.com"},
		{name: "trailing double dot", domain: "example.com.."},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, _, _ := newTestService(t)
			resp, err := svc.DomainAccessStats(context.Background(), &agentv1.DomainAccessStatsRequest{
				TenantId: "tenant-1",
				Domain:   tt.domain,
			})

			require.Error(t, err)
			assert.Nil(t, resp)
		})
	}
}

func TestDomainAccessStatsRejectsEmptyDomain(t *testing.T) {
	svc, _, logDir := newTestService(t)
	require.NoError(t, os.WriteFile(filepath.Join(logDir, "example.com-access.log"), []byte(sampleAccessLog), 0644))

	resp, err := svc.DomainAccessStats(context.Background(), &agentv1.DomainAccessStatsRequest{
		TenantId: "tenant-1",
		Domain:   "",
	})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "domain is required")
	assert.Nil(t, resp)
}

func TestDomainAccessStatsRejectsNonRegularLog(t *testing.T) {
	svc, _, logDir := newTestService(t)
	logPath := filepath.Join(logDir, "example.com-access.log")
	require.NoError(t, os.MkdirAll(logPath, 0755))

	resp, err := svc.DomainAccessStats(context.Background(), &agentv1.DomainAccessStatsRequest{
		TenantId: "tenant-1",
		Domain:   "example.com",
	})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "regular file")
	assert.Nil(t, resp)
}

func TestDomainAccessStatsRejectsFIFOLogWithoutBlocking(t *testing.T) {
	svc, _, logDir := newTestService(t)
	require.NoError(t, syscall.Mkfifo(filepath.Join(logDir, "example.com-access.log"), 0600))

	type result struct {
		resp *agentv1.DomainAccessStatsResponse
		err  error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := svc.DomainAccessStats(context.Background(), &agentv1.DomainAccessStatsRequest{
			TenantId: "tenant-1",
			Domain:   "example.com",
		})
		done <- result{resp: resp, err: err}
	}()

	select {
	case got := <-done:
		require.Error(t, got.err)
		assert.Contains(t, got.err.Error(), "regular file")
		assert.Nil(t, got.resp)
	case <-time.After(500 * time.Millisecond):
		t.Fatal("DomainAccessStats blocked opening FIFO log")
	}
}

func TestDomainAccessStatsPropagatesResolverError(t *testing.T) {
	resolverErr := errors.New("resolver failed")

	resp, err := NewService(staticTenantResolver{err: resolverErr}, t.TempDir()).DomainAccessStats(context.Background(), &agentv1.DomainAccessStatsRequest{
		TenantId: "tenant-1",
		Domain:   "example.com",
	})

	require.ErrorIs(t, err, resolverErr)
	assert.Nil(t, resp)
}

func TestDomainAccessStatsKeepsLineAtTailBoundary(t *testing.T) {
	svc, _, logDir := newTestService(t)

	logPath := filepath.Join(logDir, "example.com-access.log")
	prefix := []byte("outside retained tail\n")
	retainedLine := `203.0.113.9 - - [10/Oct/2024:13:55:36 -0700] "GET /boundary HTTP/1.1" 200 42 "-" "ua"` + "\n"

	f, err := os.Create(logPath)
	require.NoError(t, err)
	_, err = f.Write(prefix)
	require.NoError(t, err)
	_, err = f.WriteString(retainedLine)
	require.NoError(t, err)
	_, err = f.WriteString(strings.Repeat("x", accessStatsMaxBytes-len(retainedLine)))
	require.NoError(t, err)
	require.NoError(t, f.Close())

	resp, err := svc.DomainAccessStats(context.Background(), &agentv1.DomainAccessStatsRequest{
		TenantId: "tenant-1",
		Domain:   "example.com",
	})

	require.NoError(t, err)
	require.True(t, resp.GetTruncated())
	require.Len(t, resp.GetTopPaths(), 1)
	assert.Equal(t, "/boundary", resp.GetTopPaths()[0].GetKey())
	assert.Equal(t, uint64(1), resp.GetParsedLines())
	assert.Equal(t, uint64(1), resp.GetSkippedLines())
}

func TestAccessStatsReaderDoesNotReadDataAppendedAfterStat(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "access.log")
	beforeLine := `203.0.113.9 - - [10/Oct/2024:13:55:36 -0700] "GET /before HTTP/1.1" 200 42 "-" "ua"` + "\n"
	afterLine := `203.0.113.10 - - [10/Oct/2024:13:56:36 -0700] "GET /after HTTP/1.1" 200 42 "-" "ua"` + "\n"
	require.NoError(t, os.WriteFile(logPath, []byte(beforeLine), 0644))

	f, err := os.Open(logPath)
	require.NoError(t, err)
	defer f.Close() //nolint:errcheck
	info, err := f.Stat()
	require.NoError(t, err)

	reader, truncated, err := accessStatsReader(f, info.Size())
	require.NoError(t, err)
	require.False(t, truncated)
	appendHandle, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0)
	require.NoError(t, err)
	_, err = appendHandle.WriteString(afterLine)
	require.NoError(t, err)
	require.NoError(t, appendHandle.Close())

	stats := ParseAccessLog(reader, 10)

	assert.Equal(t, uint64(1), stats.TotalRequests)
	require.Len(t, stats.TopPaths, 1)
	assert.Equal(t, "/before", stats.TopPaths[0].Key)
}

// fakeChunkStream collects ReadLog output.
type fakeChunkStream struct {
	grpc.ServerStream
	data []byte
}

func (s *fakeChunkStream) Send(chunk *agentv1.LogChunk) error {
	s.data = append(s.data, chunk.GetData()...)
	return nil
}

func (s *fakeChunkStream) Context() context.Context { return context.Background() }

// fakeEntryStream collects TailLogs output.
type fakeEntryStream struct {
	grpc.ServerStream
	lines []string
}

func (s *fakeEntryStream) Send(entry *agentv1.LogEntry) error {
	s.lines = append(s.lines, entry.GetLine())
	return nil
}

func (s *fakeEntryStream) Context() context.Context { return context.Background() }

// TestDomainAccessStatsIgnoresTenantHomeLog proves visitor statistics come
// from the root-owned domlogs dir only: a file the tenant plants under the
// old home location is never read.
func TestDomainAccessStatsIgnoresTenantHomeLog(t *testing.T) {
	svc, homeDir, _ := newTestService(t)
	require.NoError(t, os.MkdirAll(filepath.Join(homeDir, "logs"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(homeDir, "logs", "example.com-access.log"), []byte(sampleAccessLog), 0o644))

	resp, err := svc.DomainAccessStats(context.Background(), &agentv1.DomainAccessStatsRequest{
		TenantId: "tenant-1",
		Domain:   "example.com",
	})
	require.NoError(t, err)
	assert.False(t, resp.GetLogPresent())
}

func TestDomainAccessStatsRejectsSymlinkedLog(t *testing.T) {
	svc, _, logDir := newTestService(t)
	target := filepath.Join(logDir, "other.example-access.log")
	require.NoError(t, os.WriteFile(target, []byte(sampleAccessLog), 0o644))
	require.NoError(t, os.Symlink(target, filepath.Join(logDir, "example.com-access.log")))

	resp, err := svc.DomainAccessStats(context.Background(), &agentv1.DomainAccessStatsRequest{
		TenantId: "tenant-1",
		Domain:   "example.com",
	})
	require.Error(t, err)
	assert.Nil(t, resp)
}

func TestReadLogStreamsDomlogsAccessLog(t *testing.T) {
	svc, homeDir, logDir := newTestService(t)
	require.NoError(t, os.WriteFile(filepath.Join(logDir, "example.com-access.log"), []byte("from domlogs\n"), 0o644))
	require.NoError(t, os.MkdirAll(filepath.Join(homeDir, "logs"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(homeDir, "logs", "example.com-access.log"), []byte("planted in home\n"), 0o644))

	stream := &fakeChunkStream{}
	require.NoError(t, svc.ReadLog(&agentv1.ReadLogRequest{TenantId: "tenant-1", LogType: "access", Domain: "example.com"}, stream))
	assert.Equal(t, "from domlogs\n", string(stream.data))
}

func TestTailLogsReadsDomlogsErrorLog(t *testing.T) {
	svc, _, logDir := newTestService(t)
	require.NoError(t, os.WriteFile(filepath.Join(logDir, "example.com-error.log"), []byte("one\ntwo\nthree\n"), 0o644))

	stream := &fakeEntryStream{}
	require.NoError(t, svc.TailLogs(&agentv1.TailLogsRequest{TenantId: "tenant-1", LogType: "error", Domain: "example.com", Lines: 2}, stream))
	assert.Equal(t, []string{"two", "three"}, stream.lines)
}

func TestTailLogsWithoutDomainSearchesDomlogs(t *testing.T) {
	svc, homeDir, logDir := newTestService(t)
	require.NoError(t, os.WriteFile(filepath.Join(logDir, "example.com-access.log"), []byte("from domlogs\n"), 0o644))
	require.NoError(t, os.MkdirAll(filepath.Join(homeDir, "logs"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(homeDir, "logs", "aaa.example-access.log"), []byte("planted in home\n"), 0o644))

	stream := &fakeEntryStream{}
	require.NoError(t, svc.TailLogs(&agentv1.TailLogsRequest{TenantId: "tenant-1", LogType: "access", Lines: 10}, stream))
	assert.Equal(t, []string{"from domlogs"}, stream.lines)
}

func TestTailLogsMissingDomainLogIsEmpty(t *testing.T) {
	svc, _, _ := newTestService(t)

	stream := &fakeEntryStream{}
	require.NoError(t, svc.TailLogs(&agentv1.TailLogsRequest{TenantId: "tenant-1", LogType: "access", Domain: "example.com", Lines: 10}, stream))
	assert.Empty(t, stream.lines)
}

func TestReadLogMailStaysInTenantHome(t *testing.T) {
	svc, homeDir, _ := newTestService(t)
	require.NoError(t, os.MkdirAll(filepath.Join(homeDir, "logs"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(homeDir, "logs", "mail.log"), []byte("mail line\n"), 0o644))

	stream := &fakeChunkStream{}
	require.NoError(t, svc.ReadLog(&agentv1.ReadLogRequest{TenantId: "tenant-1", LogType: "mail"}, stream))
	assert.Equal(t, "mail line\n", string(stream.data))
}

// TestLogReadersRejectTenantFIFOWithoutBlocking proves a FIFO planted in the
// tenant-owned home log dir cannot park a LogService handler in open(2).
func TestLogReadersRejectTenantFIFOWithoutBlocking(t *testing.T) {
	svc, homeDir, _ := newTestService(t)
	require.NoError(t, os.MkdirAll(filepath.Join(homeDir, "logs"), 0o755))
	require.NoError(t, syscall.Mkfifo(filepath.Join(homeDir, "logs", "mail.log"), 0o600))

	done := make(chan [2]error, 1)
	go func() {
		readErr := svc.ReadLog(&agentv1.ReadLogRequest{TenantId: "tenant-1", LogType: "mail"}, &fakeChunkStream{})
		tailErr := svc.TailLogs(&agentv1.TailLogsRequest{TenantId: "tenant-1", LogType: "mail", Lines: 5}, &fakeEntryStream{})
		done <- [2]error{readErr, tailErr}
	}()
	select {
	case errs := <-done:
		require.Error(t, errs[0])
		assert.Contains(t, errs[0].Error(), "regular file")
		require.Error(t, errs[1])
		assert.Contains(t, errs[1].Error(), "regular file")
	case <-time.After(fifoBlockBound):
		t.Fatal("log reader blocked opening a tenant FIFO")
	}
}

// gRPC refuses text that is not UTF-8, and a request path in a log can hold
// any byte.
func TestTailLogsSendsLinesThatAreNotUTF8(t *testing.T) {
	svc, _, logDir := newTestService(t)
	require.NoError(t, os.WriteFile(filepath.Join(logDir, "example.com-error.log"), []byte("caf\xe9\nafter\n"), 0o644))

	stream := &fakeEntryStream{}
	require.NoError(t, svc.TailLogs(&agentv1.TailLogsRequest{TenantId: "tenant-1", LogType: "error", Domain: "example.com", Lines: 2}, stream))
	assert.Equal(t, []string{"caf?", "after"}, stream.lines)
}
