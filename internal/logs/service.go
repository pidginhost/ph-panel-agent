package logs

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/domlogs"
	"github.com/pidginhost/ph-panel-agent/internal/files"
)

// accessStatsMaxBytes bounds how much of a (possibly huge) access log is
// read for statistics. Only the most recent tail is parsed.
const accessStatsMaxBytes = 25 * 1024 * 1024

// Tenant identifies where one tenant's logs live: nginx writes access,
// error, and bandwidth logs into the root-owned domlogs tree under the
// username, and tenant-written logs stay under the home dir.
type Tenant struct {
	Username string
	HomeDir  string
}

// TenantResolver maps a tenant_id to the tenant's username and home dir.
type TenantResolver interface {
	ResolveLogTenant(tenantID string) (Tenant, error)
}

// Service implements the LogService gRPC handler.
type Service struct {
	agentv1.UnimplementedLogServiceServer
	resolver   TenantResolver
	domlogsDir string
}

// NewService returns a LogService reading nginx logs below domlogsDir
// (domlogs.DefaultBaseDir when empty).
func NewService(resolver TenantResolver, domlogsDir string) *Service {
	if strings.TrimSpace(domlogsDir) == "" {
		domlogsDir = domlogs.DefaultBaseDir
	}
	return &Service{resolver: resolver, domlogsDir: domlogsDir}
}

// logLocation is a log file named relative to the directory it must stay
// confined beneath.
type logLocation struct {
	baseDir string
	relPath string
}

func (s *Service) TailLogs(req *agentv1.TailLogsRequest, stream agentv1.LogService_TailLogsServer) error {
	loc, err := s.locateLog(req.TenantId, req.LogType, req.Domain)
	if err != nil {
		return err
	}

	lines, err := TailFileConfined(loc.baseDir, loc.relPath, int(req.Lines))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("tail %s: %w", req.LogType, err)
	}

	for _, line := range lines {
		if err := stream.Send(&agentv1.LogEntry{
			// gRPC refuses other text, and one such line would end the stream.
			// "?" never makes a line longer, so it still fits a message.
			Line:      strings.ToValidUTF8(line, "?"),
			Timestamp: timestamppb.Now(),
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) ReadLog(req *agentv1.ReadLogRequest, stream agentv1.LogService_ReadLogServer) error {
	loc, err := s.locateLog(req.TenantId, req.LogType, req.Domain)
	if err != nil {
		return err
	}
	f, info, err := files.OpenConfinedRegular(loc.baseDir, loc.relPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open confined %s: %w", req.LogType, err)
	}
	defer f.Close()

	// Stream what existed when the file was opened; a log that keeps
	// growing must not hold the stream open indefinitely.
	r := io.LimitReader(f, info.Size())
	buf := make([]byte, 64*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			chunk := append([]byte(nil), buf[:n]...)
			if sendErr := stream.Send(&agentv1.LogChunk{Data: chunk}); sendErr != nil {
				return sendErr
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read log: %w", err)
		}
	}
}

// DomainAccessStats parses the tail of a domain's access log and returns
// aggregate visitor statistics. A missing log is reported as
// log_present=false (not an error) so the panel can show "no data yet".
func (s *Service) DomainAccessStats(_ context.Context, req *agentv1.DomainAccessStatsRequest) (*agentv1.DomainAccessStatsResponse, error) {
	tenant, err := s.resolver.ResolveLogTenant(req.GetTenantId())
	if err != nil {
		return nil, fmt.Errorf("resolve tenant: %w", err)
	}
	domain, err := normalizeLogDomain(req.GetDomain())
	if err != nil {
		return nil, err
	}
	loc, err := s.resolveLogPath(tenant, "access", domain)
	if err != nil {
		return nil, err
	}
	f, info, err := files.OpenConfinedRegular(loc.baseDir, loc.relPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &agentv1.DomainAccessStatsResponse{LogPresent: false}, nil
		}
		return nil, fmt.Errorf("open confined access log: %w", err)
	}
	defer f.Close() //nolint:errcheck

	reader, truncated, err := accessStatsReader(f, info.Size())
	if err != nil {
		return nil, err
	}

	stats := ParseAccessLog(reader, int(req.GetTopLimit()))
	return accessStatsToProto(stats, truncated), nil
}

func accessStatsReader(f *os.File, size int64) (io.Reader, bool, error) {
	if size <= accessStatsMaxBytes {
		return io.LimitReader(f, size), false, nil
	}

	offset := size - accessStatsMaxBytes
	if _, err := f.Seek(offset-1, io.SeekStart); err != nil {
		return nil, false, fmt.Errorf("seek access log tail boundary: %w", err)
	}

	var previous [1]byte
	if _, err := io.ReadFull(f, previous[:]); err != nil {
		return nil, false, fmt.Errorf("read access log tail boundary: %w", err)
	}
	tail := &io.LimitedReader{R: f, N: accessStatsMaxBytes}
	if previous[0] == '\n' {
		return tail, true, nil
	}

	br := bufio.NewReader(tail)
	if err := discardAccessLogPartialLine(br); err != nil && !errors.Is(err, io.EOF) {
		return nil, false, fmt.Errorf("discard partial access log line: %w", err)
	}
	return br, true, nil
}

func discardAccessLogPartialLine(r *bufio.Reader) error {
	for {
		_, err := r.ReadSlice('\n')
		switch {
		case err == nil:
			return nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return err
		}
	}
}

func accessStatsToProto(st AccessStats, truncated bool) *agentv1.DomainAccessStatsResponse {
	resp := &agentv1.DomainAccessStatsResponse{
		TotalRequests:  st.TotalRequests,
		UniqueVisitors: st.UniqueVisitors,
		TotalBytes:     st.TotalBytes,
		ParsedLines:    st.ParsedLines,
		SkippedLines:   st.SkippedLines,
		LogPresent:     true,
		Truncated:      truncated,
	}
	for _, p := range st.TopPaths {
		resp.TopPaths = append(resp.TopPaths, &agentv1.AccessStatCount{Key: p.Key, Count: p.Count})
	}
	for _, r := range st.TopReferrers {
		resp.TopReferrers = append(resp.TopReferrers, &agentv1.AccessStatCount{Key: r.Key, Count: r.Count})
	}
	for _, c := range st.StatusClasses {
		resp.StatusClasses = append(resp.StatusClasses, &agentv1.AccessStatCount{Key: c.Key, Count: c.Count})
	}
	for _, d := range st.PerDay {
		resp.PerDay = append(resp.PerDay, &agentv1.AccessStatBandwidth{Key: d.Day, Requests: d.Requests, Bytes: d.Bytes})
	}
	return resp
}

func (s *Service) locateLog(tenantID, logType, domain string) (logLocation, error) {
	tenant, err := s.resolver.ResolveLogTenant(tenantID)
	if err != nil {
		return logLocation{}, fmt.Errorf("resolve tenant: %w", err)
	}
	return s.resolveLogPath(tenant, logType, domain)
}

// resolveLogPath maps a log request to its file. Access and error logs are
// nginx's and come from the tenant's root-owned domlogs dir; the mail log
// is tenant-side and stays under <home>/logs. Every returned location is
// opened through files.OpenConfinedRegular.
func (s *Service) resolveLogPath(tenant Tenant, logType, domain string) (logLocation, error) {
	kind := strings.ToLower(logType)
	if kind == "mail" && domain == "" {
		return logLocation{baseDir: tenant.HomeDir, relPath: filepath.Join("logs", "mail.log")}, nil
	}
	if kind != "access" && kind != "error" {
		return logLocation{}, fmt.Errorf("unknown log type: %s", logType)
	}
	nginxDir, err := domlogs.TenantDir(s.domlogsDir, tenant.Username)
	if err != nil {
		return logLocation{}, fmt.Errorf("resolve tenant log dir: %w", err)
	}
	if domain != "" {
		domain, err := normalizeLogDomain(domain)
		if err != nil {
			return logLocation{}, err
		}
		if kind == "access" {
			return logLocation{baseDir: nginxDir, relPath: domlogs.AccessLogName(domain)}, nil
		}
		return logLocation{baseDir: nginxDir, relPath: domlogs.ErrorLogName(domain)}, nil
	}
	pattern := domlogs.AccessLogName("*")
	if kind == "error" {
		pattern = domlogs.ErrorLogName("*")
	}
	name, err := findLogFile(nginxDir, pattern)
	if err != nil {
		return logLocation{}, err
	}
	return logLocation{baseDir: nginxDir, relPath: name}, nil
}

func normalizeLogDomain(raw string) (string, error) {
	domain := strings.ToLower(strings.TrimSpace(raw))
	if domain == "" {
		return "", fmt.Errorf("domain is required")
	}
	if domain == "." || domain == ".." || strings.Contains(domain, "..") || strings.ContainsAny(domain, `/\`) {
		return "", fmt.Errorf("invalid log domain")
	}
	return strings.TrimSuffix(domain, "."), nil
}

// findLogFile returns the name of the first file in dir matching pattern.
func findLogFile(dir, pattern string) (string, error) {
	matches, err := filepath.Glob(filepath.Join(dir, pattern))
	if err != nil {
		return "", err
	}
	if len(matches) == 0 {
		return "", fmt.Errorf("no log files matching %s in %s", pattern, dir)
	}
	return filepath.Base(matches[0]), nil
}
