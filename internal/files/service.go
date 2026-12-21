package files

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

const (
	chunkSize            = 64 * 1024 // 64KB
	maxFileSearchResults = 10000
)

// tenantResolver resolves a tenant ID to the account its file worker runs
// as. *TenantResolver is the production implementation.
type tenantResolver interface {
	Resolve(tenantID string) (*TenantInfo, error)
}

// Service implements the FileService gRPC handler.
type Service struct {
	agentv1.UnimplementedFileServiceServer
	staticProfile bool
	mutationLocks *state.TenantLocks
	resolver      tenantResolver
	worker        *WorkerClient
}

func NewService(resolver *TenantResolver, worker *WorkerClient) *Service {
	return &Service{resolver: resolver, worker: worker}
}

// WithStaticProfile applies the dedicated node layout to File Manager.
func (s *Service) WithStaticProfile(enabled bool) *Service {
	s.staticProfile = enabled
	return s
}

// WithMutationLocks serializes File Manager edits with release replacement
// and restores in accounts using a managed volume.
func (s *Service) WithMutationLocks(locks *state.TenantLocks) *Service {
	s.mutationLocks = locks
	return s
}

func (s *Service) beginEdit(ctx context.Context, id string) (func(), error) {
	if s.mutationLocks == nil {
		return func() {}, nil
	}
	return s.mutationLocks.Lock(ctx, id)
}

func (s *Service) resolve(tenantID string) (*TenantInfo, error) {
	return s.resolver.Resolve(tenantID)
}

func (s *Service) Browse(ctx context.Context, req *agentv1.BrowseRequest) (*agentv1.BrowseResponse, error) {
	info, err := s.resolve(req.TenantId)
	if err != nil {
		return nil, err
	}
	entries, total, err := s.worker.BrowsePage(ctx, info, req.Path, BrowseOptions{
		Offset:        int(req.Offset),
		Limit:         int(req.Limit),
		HideHidden:    req.HideHidden,
		StaticProfile: s.staticProfile,
	})
	if err != nil {
		return nil, err
	}
	var pbEntries []*agentv1.FileEntry
	for _, e := range entries {
		pbEntries = append(pbEntries, fileEntryToProto(e))
	}
	if total < 0 || total > math.MaxUint32 {
		return nil, fmt.Errorf("browse total entries out of range: %d", total)
	}
	return &agentv1.BrowseResponse{Entries: pbEntries, TotalEntries: uint32(total)}, nil // #nosec G115 -- total is range-checked above.
}

func (s *Service) Read(req *agentv1.FileReadRequest, stream agentv1.FileService_ReadServer) error {
	info, err := s.resolve(req.TenantId)
	if err != nil {
		return err
	}
	return s.worker.Read(stream.Context(), info, req.Path, func(reader io.Reader) error {
		buf := make([]byte, chunkSize)
		for {
			n, readErr := reader.Read(buf)
			if n > 0 {
				chunk := &agentv1.FileChunk{
					TenantId: req.TenantId,
					Path:     req.Path,
					Data:     buf[:n],
					Eof:      errors.Is(readErr, io.EOF),
				}
				if err := stream.Send(chunk); err != nil {
					return err
				}
			}
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			if readErr != nil {
				return readErr
			}
		}
	})
}

// Write feeds the upload to a write worker chunk by chunk. A chunk marked
// Eof or the client closing its side completes the upload; any other
// receive error aborts it.
func (s *Service) Write(stream agentv1.FileService_WriteServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	unlock, err := s.beginEdit(stream.Context(), first.TenantId)
	if err != nil {
		return err
	}
	defer unlock()
	info, err := s.resolve(first.TenantId)
	if err != nil {
		return err
	}
	pending := first
	var received <-chan uploadReceiveResult
	next := func(ctx context.Context) ([]byte, bool, error) {
		if pending != nil {
			chunk := pending
			pending = nil
			return chunk.Data, chunk.Eof, nil
		}
		if received == nil {
			received = receiveUpload(ctx, stream)
		}
		select {
		case result := <-received:
			if result.panicValue != nil {
				// Preserve the original panic on the handler goroutine so
				// its recovery interceptor runs after worker cleanup.
				panic(result.panicValue)
			}
			if errors.Is(result.err, io.EOF) {
				return nil, true, nil
			}
			if result.err != nil {
				return nil, false, result.err
			}
			return result.chunk.Data, result.chunk.Eof, nil
		case <-ctx.Done():
			return nil, false, context.Cause(ctx)
		}
	}
	if err := s.worker.Write(stream.Context(), info, first.Path, next); err != nil {
		return err
	}
	return stream.SendAndClose(&agentv1.FileWriteResponse{Success: true, Message: "written"})
}

type uploadReceiveResult struct {
	chunk      *agentv1.FileChunk
	err        error
	panicValue any
}

// receiveUpload keeps a blocked Recv from delaying worker cleanup. There is
// at most one receiver per upload; gRPC releases any pending Recv when the
// handler returns, and cancellation releases a pending channel send.
func receiveUpload(ctx context.Context, stream agentv1.FileService_WriteServer) <-chan uploadReceiveResult {
	received := make(chan uploadReceiveResult)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				select {
				case received <- uploadReceiveResult{panicValue: p}:
				case <-ctx.Done():
				}
			}
		}()
		for {
			chunk, err := stream.Recv()
			select {
			case received <- uploadReceiveResult{chunk: chunk, err: err}:
			case <-ctx.Done():
				return
			}
			if err != nil || chunk.GetEof() {
				return
			}
		}
	}()
	return received
}

func (s *Service) Delete(ctx context.Context, req *agentv1.DeleteRequest) (*agentv1.DeleteResponse, error) {
	unlock, err := s.beginEdit(ctx, req.TenantId)
	if err != nil {
		return nil, err
	}
	defer unlock()
	info, err := s.resolve(req.TenantId)
	if err != nil {
		return nil, err
	}
	if err := s.worker.Delete(ctx, info, req.Path); err != nil {
		return &agentv1.DeleteResponse{Success: false}, err
	}
	return &agentv1.DeleteResponse{Success: true}, nil
}

func (s *Service) Move(ctx context.Context, req *agentv1.MoveRequest) (*agentv1.MoveResponse, error) {
	unlock, err := s.beginEdit(ctx, req.TenantId)
	if err != nil {
		return nil, err
	}
	defer unlock()
	info, err := s.resolve(req.TenantId)
	if err != nil {
		return nil, err
	}
	if err := s.worker.Move(ctx, info, req.Source, req.Destination); err != nil {
		return &agentv1.MoveResponse{Success: false}, err
	}
	return &agentv1.MoveResponse{Success: true}, nil
}

func (s *Service) Copy(ctx context.Context, req *agentv1.CopyRequest) (*agentv1.CopyResponse, error) {
	unlock, err := s.beginEdit(ctx, req.TenantId)
	if err != nil {
		return nil, err
	}
	defer unlock()
	info, err := s.resolve(req.TenantId)
	if err != nil {
		return nil, err
	}
	if err := s.worker.Copy(ctx, info, req.Source, req.Destination); err != nil {
		return &agentv1.CopyResponse{Success: false}, err
	}
	return &agentv1.CopyResponse{Success: true}, nil
}

func (s *Service) Chmod(ctx context.Context, req *agentv1.ChmodRequest) (*agentv1.ChmodResponse, error) {
	unlock, err := s.beginEdit(ctx, req.TenantId)
	if err != nil {
		return nil, err
	}
	defer unlock()
	info, err := s.resolve(req.TenantId)
	if err != nil {
		return nil, err
	}
	if err := s.worker.Chmod(ctx, info, req.Path, os.FileMode(req.Mode)); err != nil {
		return &agentv1.ChmodResponse{Success: false}, err
	}
	return &agentv1.ChmodResponse{Success: true}, nil
}

func (s *Service) Stat(ctx context.Context, req *agentv1.StatRequest) (*agentv1.StatResponse, error) {
	info, err := s.resolve(req.TenantId)
	if err != nil {
		return nil, err
	}
	entry, err := s.worker.Stat(ctx, info, req.Path)
	if err != nil {
		return nil, err
	}
	return &agentv1.StatResponse{Entry: fileEntryToProto(entry)}, nil
}

func (s *Service) Mkdir(ctx context.Context, req *agentv1.MkdirRequest) (*agentv1.MkdirResponse, error) {
	unlock, err := s.beginEdit(ctx, req.TenantId)
	if err != nil {
		return nil, err
	}
	defer unlock()
	info, err := s.resolve(req.TenantId)
	if err != nil {
		return nil, err
	}
	mode := os.FileMode(req.Mode)
	if err := s.worker.Mkdir(ctx, info, req.Path, mode); err != nil {
		return &agentv1.MkdirResponse{Success: false}, err
	}
	return &agentv1.MkdirResponse{Success: true}, nil
}

func (s *Service) DiskUsage(ctx context.Context, req *agentv1.DiskUsageRequest) (*agentv1.DiskUsageResponse, error) {
	info, err := s.resolve(req.TenantId)
	if err != nil {
		return nil, err
	}
	used, err := s.worker.DiskUsage(ctx, info)
	if err != nil {
		return nil, err
	}
	return &agentv1.DiskUsageResponse{UsedBytes: used}, nil
}

func (s *Service) DirectoryUsage(ctx context.Context, req *agentv1.DirectoryUsageRequest) (*agentv1.DirectoryUsageResponse, error) {
	info, err := s.resolve(req.TenantId)
	if err != nil {
		return nil, err
	}
	entries, err := s.worker.DirectoryUsage(ctx, info, req.Path)
	if err != nil {
		return nil, err
	}
	out := make([]*agentv1.DirUsageEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, &agentv1.DirUsageEntry{
			Name:  e.Name,
			Path:  e.Path,
			IsDir: e.IsDir,
			Size:  e.Size,
		})
	}
	return &agentv1.DirectoryUsageResponse{Entries: out}, nil
}

func (s *Service) Search(ctx context.Context, req *agentv1.SearchRequest) (*agentv1.SearchResponse, error) {
	info, err := s.resolve(req.TenantId)
	if err != nil {
		return nil, err
	}
	maxResults := int(req.MaxResults)
	if maxResults <= 0 || maxResults > maxFileSearchResults {
		maxResults = maxFileSearchResults
	}
	entries, err := s.worker.Search(ctx, info, req.Path, req.Pattern, maxResults)
	if err != nil {
		return nil, err
	}
	out := make([]*agentv1.FileEntry, 0, len(entries))
	for _, entry := range entries {
		out = append(out, fileEntryToProto(entry))
	}
	return &agentv1.SearchResponse{Entries: out}, nil
}

func (s *Service) CreateArchive(ctx context.Context, req *agentv1.CreateArchiveRequest) (*agentv1.CreateArchiveResponse, error) {
	unlock, err := s.beginEdit(ctx, req.TenantId)
	if err != nil {
		return nil, err
	}
	defer unlock()
	info, err := s.resolve(req.TenantId)
	if err != nil {
		return nil, err
	}
	if err := s.worker.CreateArchive(ctx, info, req.Paths, req.Destination, req.Format); err != nil {
		return &agentv1.CreateArchiveResponse{Success: false}, err
	}
	return &agentv1.CreateArchiveResponse{Success: true}, nil
}

func (s *Service) ExtractArchive(ctx context.Context, req *agentv1.ExtractArchiveRequest) (*agentv1.ExtractArchiveResponse, error) {
	unlock, err := s.beginEdit(ctx, req.TenantId)
	if err != nil {
		return nil, err
	}
	defer unlock()
	info, err := s.resolve(req.TenantId)
	if err != nil {
		return nil, err
	}
	if err := s.worker.ExtractArchive(ctx, info, req.ArchivePath, req.Destination); err != nil {
		return &agentv1.ExtractArchiveResponse{Success: false}, err
	}
	return &agentv1.ExtractArchiveResponse{Success: true}, nil
}

func fileEntryToProto(entry FileEntry) *agentv1.FileEntry {
	return &agentv1.FileEntry{
		Name:     entry.Name,
		Path:     entry.Path,
		IsDir:    entry.IsDir,
		Size:     entry.Size,
		Mode:     uint32(entry.Mode),
		Modified: timestamppb.New(time.Unix(entry.ModTime, 0)),
	}
}
