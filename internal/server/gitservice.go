package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/apps"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/state"
	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
)

// gitService glues the GitService gRPC surface to the in-process git
// manager. It resolves a tenant by id to its Linux account + home dir,
// containment-checks every caller-supplied path against that home, and
// runs all git operations as the tenant user.
type gitService struct {
	agentv1.UnimplementedGitServiceServer

	store    *state.Store
	tenants  tenantcmd.Resolver
	homeBase string
	git      *apps.GitManager
}

func newGitService(store *state.Store, plat platform.Platform, homeBase string) *gitService {
	return &gitService{store: store, tenants: tenantcmd.Resolver{Lookup: plat}, homeBase: homeBase, git: apps.NewGitManager()}
}

// tenantHome resolves the tenant's account and home dir from the on-disk
// desired state. NotFound when the tenant is not provisioned on this agent;
// FailedPrecondition when its account is not a tenant account.
func (s *gitService) tenantHome(ctx context.Context, tenantID string) (tenantcmd.Tenant, string, error) {
	if strings.TrimSpace(tenantID) == "" {
		return tenantcmd.Tenant{}, "", status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	if s.store == nil {
		return tenantcmd.Tenant{}, "", status.Error(codes.FailedPrecondition, "agent state store unavailable")
	}
	if strings.TrimSpace(s.homeBase) == "" {
		return tenantcmd.Tenant{}, "", status.Error(codes.FailedPrecondition, "tenant home base is not configured")
	}
	homeBase := filepath.Clean(s.homeBase)
	if strings.Contains(homeBase, "\x00") || !filepath.IsAbs(homeBase) || homeBase == string(filepath.Separator) {
		return tenantcmd.Tenant{}, "", status.Errorf(codes.FailedPrecondition, "tenant home base %q is invalid", s.homeBase)
	}
	desired, derr := orchestrator.LoadDesiredState(s.store)
	if derr != nil {
		return tenantcmd.Tenant{}, "", status.Errorf(codes.Internal, "load desired state: %v", derr)
	}
	for _, t := range desired.GetTenants() {
		if t.GetId() == tenantID {
			tenant, err := s.tenants.Resolve(ctx, t.GetUsername())
			if err != nil {
				return tenantcmd.Tenant{}, "", status.Errorf(codes.FailedPrecondition, "tenant %s: %v", tenantID, err)
			}
			return tenant, filepath.Join(homeBase, tenant.Username()), nil
		}
	}
	return tenantcmd.Tenant{}, "", status.Errorf(codes.NotFound, "tenant %s not provisioned on this agent", tenantID)
}

// resolveWithinHome cleans a home-relative path and verifies it stays
// strictly under the tenant home. Absolute or empty paths and any path
// that escapes via ".." are rejected.
func resolveWithinHome(home, rel string) (string, error) {
	home = strings.TrimSpace(home)
	if home == "" {
		return "", status.Error(codes.FailedPrecondition, "tenant home is not configured")
	}
	if strings.Contains(home, "\x00") {
		return "", status.Error(codes.FailedPrecondition, "tenant home contains NUL")
	}
	if !filepath.IsAbs(home) {
		return "", status.Errorf(codes.FailedPrecondition, "tenant home %q must be absolute", home)
	}
	cleanHome := filepath.Clean(home)
	if cleanHome == string(filepath.Separator) {
		return "", status.Error(codes.FailedPrecondition, "tenant home must not be filesystem root")
	}
	if rel != strings.TrimSpace(rel) {
		return "", status.Errorf(codes.InvalidArgument, "path %q must not contain leading or trailing whitespace", rel)
	}
	if rel == "" {
		return "", status.Error(codes.InvalidArgument, "path is required")
	}
	if strings.Contains(rel, "\x00") {
		return "", status.Errorf(codes.InvalidArgument, "path %q contains NUL", rel)
	}
	if filepath.IsAbs(rel) {
		return "", status.Errorf(codes.InvalidArgument, "path %q must be relative to the tenant home", rel)
	}
	joined := filepath.Clean(filepath.Join(cleanHome, rel))
	pathRel, err := filepath.Rel(cleanHome, joined)
	if err != nil {
		return "", status.Errorf(codes.InvalidArgument, "path %q cannot be resolved under the tenant home", rel)
	}
	if pathRel == "." {
		return "", status.Errorf(codes.InvalidArgument, "path %q must be a subdirectory of the tenant home", rel)
	}
	if pathRel == ".." || strings.HasPrefix(pathRel, ".."+string(filepath.Separator)) {
		return "", status.Errorf(codes.InvalidArgument, "path %q escapes the tenant home", rel)
	}
	if err := rejectSymlinkTraversal(cleanHome, joined); err != nil {
		return "", err
	}
	return joined, nil
}

func rejectSymlinkTraversal(home, target string) error {
	if err := rejectSymlinkPath(home); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	rel, err := filepath.Rel(home, target)
	if err != nil {
		return status.Errorf(codes.InvalidArgument, "path %q cannot be resolved under the tenant home", target)
	}
	current := home
	for _, segment := range strings.Split(rel, string(filepath.Separator)) {
		if segment == "" || segment == "." {
			continue
		}
		current = filepath.Join(current, segment)
		if err := rejectSymlinkPath(current); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
	}
	return nil
}

func rejectSymlinkPath(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return status.Errorf(codes.InvalidArgument, "path %q must not traverse symlink", path)
	}
	return nil
}

func gitInfoProto(rel string, st apps.GitRepoStatus) *agentv1.GitRepositoryInfo {
	// Git keeps names and messages in any encoding; gRPC sends only UTF-8.
	text := func(s string) string { return strings.ToValidUTF8(s, "\uFFFD") }
	return &agentv1.GitRepositoryInfo{
		RepoPath:          rel,
		CloneUrl:          text(st.CloneURL),
		CurrentBranch:     text(st.CurrentBranch),
		LastCommit:        st.LastCommit,
		LastCommitMessage: text(st.LastCommitMessage),
		LastCommitAt:      st.LastCommitAt,
		Exists:            st.Exists,
	}
}

func (s *gitService) CreateRepository(ctx context.Context, req *agentv1.CreateRepositoryRequest) (*agentv1.GitRepositoryResponse, error) {
	tenant, home, err := s.tenantHome(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	repoAbs, err := resolveWithinHome(home, req.GetRepoPath())
	if err != nil {
		return nil, err
	}
	st, err := s.git.Create(ctx, apps.CreateRequest{
		Tenant:   tenant,
		RepoAbs:  repoAbs,
		CloneURL: req.GetCloneUrl(),
		Branch:   req.GetBranch(),
	})
	if err != nil {
		return &agentv1.GitRepositoryResponse{Success: false, Message: fmt.Sprintf("git operation failed: %v", err)}, nil
	}
	return &agentv1.GitRepositoryResponse{Success: true, Repository: gitInfoProto(req.GetRepoPath(), st)}, nil
}

func (s *gitService) ListRepositories(ctx context.Context, req *agentv1.ListRepositoriesRequest) (*agentv1.ListRepositoriesResponse, error) {
	tenant, home, err := s.tenantHome(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	out := &agentv1.ListRepositoriesResponse{}
	for _, rel := range req.GetRepoPaths() {
		repoAbs, perr := resolveWithinHome(home, rel)
		if perr != nil {
			out.Repositories = append(out.Repositories, &agentv1.GitRepositoryInfo{RepoPath: rel, Exists: false})
			continue
		}
		out.Repositories = append(out.Repositories, gitInfoProto(rel, s.git.Status(ctx, tenant, repoAbs)))
	}
	return out, nil
}

func (s *gitService) PullRepository(ctx context.Context, req *agentv1.PullRepositoryRequest) (*agentv1.GitRepositoryResponse, error) {
	tenant, home, err := s.tenantHome(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	repoAbs, err := resolveWithinHome(home, req.GetRepoPath())
	if err != nil {
		return nil, err
	}
	st, err := s.git.Pull(ctx, tenant, repoAbs)
	if err != nil {
		return &agentv1.GitRepositoryResponse{Success: false, Message: fmt.Sprintf("git operation failed: %v", err)}, nil
	}
	return &agentv1.GitRepositoryResponse{Success: true, Repository: gitInfoProto(req.GetRepoPath(), st)}, nil
}

func (s *gitService) DeployRepository(ctx context.Context, req *agentv1.DeployRepositoryRequest) (*agentv1.GitRepositoryResponse, error) {
	tenant, home, err := s.tenantHome(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	repoAbs, err := resolveWithinHome(home, req.GetRepoPath())
	if err != nil {
		return nil, err
	}
	deployAbs, err := resolveWithinHome(home, req.GetDeployPath())
	if err != nil {
		return nil, err
	}
	st, err := s.git.Deploy(ctx, tenant, repoAbs, deployAbs, req.GetBranch())
	if err != nil {
		return &agentv1.GitRepositoryResponse{Success: false, Message: fmt.Sprintf("git operation failed: %v", err)}, nil
	}
	return &agentv1.GitRepositoryResponse{Success: true, Repository: gitInfoProto(req.GetRepoPath(), st)}, nil
}

func (s *gitService) DeleteRepository(ctx context.Context, req *agentv1.DeleteRepositoryRequest) (*agentv1.DeleteRepositoryResponse, error) {
	_, home, err := s.tenantHome(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	repoAbs, err := resolveWithinHome(home, req.GetRepoPath())
	if err != nil {
		return nil, err
	}
	if err := s.git.Delete(home, repoAbs); err != nil {
		return &agentv1.DeleteRepositoryResponse{Success: false, Message: fmt.Sprintf("delete failed: %v", err)}, nil
	}
	return &agentv1.DeleteRepositoryResponse{Success: true}, nil
}
