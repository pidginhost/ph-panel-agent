package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/apps"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/state"
	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
)

// sharedDBEnsurer is the minimal interface the appInstallerService needs from
// SharedDBManager. The concrete *apps.SharedDBManager satisfies this; tests
// inject a fake.
type sharedDBEnsurer interface {
	Ensure(ctx context.Context, tenantID, engine string) (apps.SharedDBCreds, error)
}

// appInstallerService glues the AppInstallerService gRPC surface
// to the in-process apps package. It resolves a tenant by id from
// the on-disk desired state (so we can map to the Linux user, uid,
// and home dir), fills in the docroot fallback, then calls the
// installer.
type appInstallerService struct {
	agentv1.UnimplementedAppInstallerServiceServer

	store *state.Store
	// tenants resolves the account wp-cli and app setup scripts run as
	// and installs chown the docroot to. Without a platform (development)
	// the ids stay 0 and the chown is skipped.
	tenants   tenantcmd.Resolver
	homeBase  string
	wp        *apps.WordPressInstaller
	appStore  *apps.Store
	appEngine *apps.Engine
	sharedDB  sharedDBEnsurer
	jobs      *installJobs
	// wpUpdate runs the WordPress update; tests replace it.
	wpUpdate func(context.Context, apps.UpdateRequest) (*apps.UpdateResult, error)
	// pageCache, when set, is emptied after a WordPress update so visitors
	// do not get pages rendered by the old code.
	pageCache PageCachePurger
}

func newAppInstallerService(store *state.Store, plat platform.Platform, homeBase string) *appInstallerService {
	wp := apps.NewWordPressInstaller()
	return &appInstallerService{
		store:    store,
		tenants:  tenantcmd.Resolver{Lookup: plat},
		homeBase: homeBase,
		wp:       wp,
		jobs:     newInstallJobs(store),
		wpUpdate: wp.Update,
	}
}

// withApps wires the apps.Store and apps.Engine so InstallApp RPCs can
// load manifests and drive the install engine.
func (s *appInstallerService) withApps(store *apps.Store, engine *apps.Engine) *appInstallerService {
	s.appStore = store
	s.appEngine = engine
	return s
}

// withSharedDB wires a SharedDBManager so InstallApp can inject shared-database
// credentials when shared_database=true. Accepts the sharedDBEnsurer interface
// so tests can inject a fake without the full SharedDBManager.
func (s *appInstallerService) withSharedDB(m sharedDBEnsurer) *appInstallerService {
	s.sharedDB = m
	return s
}

// InstallWordPress validates the request, resolves the tenant's
// home dir and Linux uid/gid, and delegates to the WP installer.
// All failures map to gRPC InvalidArgument or Internal as
// appropriate so the panel-side handler can translate them into
// HTTP 4xx/5xx without re-classifying.
func (s *appInstallerService) InstallWordPress(ctx context.Context, req *agentv1.InstallWordPressRequest) (*agentv1.InstallWordPressResponse, error) {
	if req == nil || req.TenantId == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	if req.Domain == "" {
		return nil, status.Error(codes.InvalidArgument, "domain is required")
	}

	desired, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "load desired state: %v", err)
	}
	var username string
	for _, t := range desired.GetTenants() {
		if t.GetId() == req.TenantId {
			username = t.GetUsername()
			break
		}
	}
	if username == "" {
		return nil, status.Errorf(codes.NotFound, "tenant %s not provisioned on this agent", req.TenantId)
	}

	homeDir := filepath.Join(s.homeBase, username)
	// Install into exactly the directory rendered by nginx and PHP-FPM,
	// including their defaults, normalization, and strict home boundary.
	docRoot, err := provisioner.ResolveDocumentRoot(homeDir, req.DocumentRoot)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "document_root escapes tenant home or is unsafe: %v", err)
	}

	tenant, err := s.tenants.Resolve(ctx, username)
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "tenant %s: %v", req.TenantId, err)
	}

	result, err := s.wp.Install(ctx, apps.InstallRequest{
		Tenant:        tenant,
		TenantUID:     tenant.UID(),
		TenantGID:     tenant.GID(),
		HomeDir:       homeDir,
		DocumentRoot:  docRoot,
		Domain:        req.Domain,
		SiteURL:       req.SiteUrl,
		DBName:        req.DbName,
		DBUser:        req.DbUser,
		DBPassword:    req.DbPassword,
		DBHost:        req.DbHost,
		SiteTitle:     req.SiteTitle,
		AdminUser:     req.AdminUser,
		AdminEmail:    req.AdminEmail,
		AdminPassword: req.AdminPassword,
		AdminLocale:   req.AdminLocale,
	})
	if err != nil {
		return &agentv1.InstallWordPressResponse{
			Success: false,
			Message: fmt.Sprintf("install failed: %v", err),
		}, nil
	}
	return &agentv1.InstallWordPressResponse{
		Success:          true,
		AlreadyInstalled: result.AlreadyInstalled,
		LoginUrl:         result.LoginURL,
		Message:          result.Message,
	}, nil
}

func (s *appInstallerService) UpdateWordPress(ctx context.Context, req *agentv1.UpdateWordPressRequest) (*agentv1.UpdateWordPressResponse, error) {
	if req == nil || req.TenantId == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}

	// Keep the same account through the update and the purge, even if a
	// concurrent tenant change would otherwise release the username.
	unlock, err := s.store.TenantLocks().Lock(ctx, req.TenantId)
	if err != nil {
		return nil, status.FromContextError(err).Err()
	}
	defer unlock()
	desired, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "load desired state: %v", err)
	}
	var username string
	for _, t := range desired.GetTenants() {
		if t.GetId() == req.TenantId {
			username = t.GetUsername()
			break
		}
	}
	if username == "" {
		return nil, status.Errorf(codes.NotFound, "tenant %s not provisioned on this agent", req.TenantId)
	}

	homeDir := filepath.Join(s.homeBase, username)
	docRoot := req.DocumentRoot
	switch {
	case docRoot == "":
		docRoot = filepath.Join(homeDir, "public_html")
	case !filepath.IsAbs(docRoot):
		joined := filepath.Clean(filepath.Join(homeDir, docRoot))
		if !strings.HasPrefix(joined+string(filepath.Separator), homeDir+string(filepath.Separator)) {
			return nil, status.Errorf(codes.InvalidArgument, "document_root %q escapes tenant home", req.DocumentRoot)
		}
		docRoot = joined
	}
	cleaned := filepath.Clean(docRoot)
	if !strings.HasPrefix(cleaned+string(filepath.Separator), homeDir+string(filepath.Separator)) {
		return nil, status.Errorf(codes.InvalidArgument, "document_root %q escapes tenant home", docRoot)
	}

	tenant, err := s.tenants.Resolve(ctx, username)
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "tenant %s: %v", req.TenantId, err)
	}

	result, err := s.wpUpdate(ctx, apps.UpdateRequest{
		Tenant:       tenant,
		DocumentRoot: cleaned,
	})
	if err != nil {
		return &agentv1.UpdateWordPressResponse{
			Success: false,
			Message: fmt.Sprintf("update failed: %v", err),
		}, nil
	}
	// The whole account: the request names a directory, not the hosts
	// serving it. Pages expire on their own if the purge fails.
	message := result.Message
	if s.pageCache != nil {
		if _, err := s.pageCache.PurgePageCache(ctx, username, nil, nil); err != nil {
			slog.Warn("page cache purge after WordPress update failed", "tenant", username, "error", err)
			message += ". Page cache purge failed. Retry the purge to refresh cached pages."
		}
	}
	return &agentv1.UpdateWordPressResponse{
		Success: true,
		Message: message,
	}, nil
}

func (s *appInstallerService) WordPressInventory(ctx context.Context, req *agentv1.WordPressInventoryRequest) (*agentv1.WordPressInventoryResponse, error) {
	if req == nil || req.TenantId == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}

	desired, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "load desired state: %v", err)
	}
	var username string
	for _, t := range desired.GetTenants() {
		if t.GetId() == req.TenantId {
			username = t.GetUsername()
			break
		}
	}
	if username == "" {
		return nil, status.Errorf(codes.NotFound, "tenant %s not provisioned on this agent", req.TenantId)
	}

	homeDir := filepath.Join(s.homeBase, username)
	docRoot := req.DocumentRoot
	switch {
	case docRoot == "":
		docRoot = filepath.Join(homeDir, "public_html")
	case !filepath.IsAbs(docRoot):
		joined := filepath.Clean(filepath.Join(homeDir, docRoot))
		if !strings.HasPrefix(joined+string(filepath.Separator), homeDir+string(filepath.Separator)) {
			return nil, status.Errorf(codes.InvalidArgument, "document_root %q escapes tenant home", req.DocumentRoot)
		}
		docRoot = joined
	}
	cleaned := filepath.Clean(docRoot)
	if !strings.HasPrefix(cleaned+string(filepath.Separator), homeDir+string(filepath.Separator)) {
		return nil, status.Errorf(codes.InvalidArgument, "document_root %q escapes tenant home", docRoot)
	}

	tenant, err := s.tenants.Resolve(ctx, username)
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "tenant %s: %v", req.TenantId, err)
	}

	result, err := s.wp.Inventory(ctx, apps.InventoryRequest{
		Tenant:       tenant,
		DocumentRoot: cleaned,
	})
	if err != nil {
		return &agentv1.WordPressInventoryResponse{
			Success: false,
			Message: fmt.Sprintf("inventory failed: %v", err),
		}, nil
	}
	return &agentv1.WordPressInventoryResponse{
		Success: true,
		Message: result.Message,
		Plugins: wordPressExtensionsProto(result.Plugins),
		Themes:  wordPressExtensionsProto(result.Themes),
	}, nil
}

// runInstall contains the full install logic extracted from the old synchronous
// InstallApp handler. It returns (InstallJobState, message, installURL,
// alreadyInstalled). All failures — including infrastructure errors such as a
// state-load failure, path-traversal rejections, missing shared DB, or engine
// errors — are mapped to FAILED with a descriptive message. There is no error
// return; the outcome is always communicated through the returned state and
// message so the caller can store them directly in the job tracker.
func (s *appInstallerService) runInstall(ctx context.Context, req *agentv1.InstallAppRequest) (state agentv1.InstallJobState, message, installURL string, alreadyInstalled bool) {
	// Resolve the username from authoritative desired state, never from the request.
	// This prevents a path-traversal attack where the caller supplies a malicious
	// username like "../../etc" to redirect the install into privileged locations.
	desired, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		return agentv1.InstallJobState_FAILED, fmt.Sprintf("load desired state: %v", err), "", false
	}
	var username string
	for _, t := range desired.GetTenants() {
		if t.GetId() == req.TenantId {
			username = t.GetUsername()
			break
		}
	}
	if username == "" {
		return agentv1.InstallJobState_FAILED,
			fmt.Sprintf("tenant %s not provisioned on this agent", req.TenantId),
			"", false
	}

	// Defensive: the resolved username must be a single clean path component.
	// A username with '/' or '..' would escape the homeBase directory tree.
	if username != filepath.Base(username) || strings.ContainsAny(username, "/") || username == ".." || username == "." {
		return agentv1.InstallJobState_FAILED,
			fmt.Sprintf("provisioned username %q is not a valid path component", username),
			"", false
	}
	tenant, err := s.tenants.Resolve(ctx, username)
	if err != nil {
		return agentv1.InstallJobState_FAILED, fmt.Sprintf("tenant %s: %v", req.TenantId, err), "", false
	}

	m, loadErr := s.appStore.Load(req.Slug)
	if loadErr != nil {
		return agentv1.InstallJobState_FAILED, "app not found: " + req.Slug, "", false //nolint:nilerr
	}

	// All path construction uses only the RESOLVED username, never req.Username.
	homeDir := filepath.Join(s.homeBase, username)
	docRoot := req.DocumentRoot
	// Panel stores tenant docroots as relative paths ("public_html",
	// "sites/main") for portability across hosts. Resolve against the
	// tenant home dir. Empty → public_html (mirrors InstallWordPress).
	// Path traversal protection: filepath.Clean folds ".." and we
	// re-check the result is still under homeDir before passing it down.
	switch {
	case docRoot == "":
		docRoot = filepath.Join(homeDir, "public_html")
	case !filepath.IsAbs(docRoot):
		joined := filepath.Clean(filepath.Join(homeDir, docRoot))
		if !strings.HasPrefix(joined+string(filepath.Separator), homeDir+string(filepath.Separator)) {
			return agentv1.InstallJobState_FAILED,
				fmt.Sprintf("document_root %q escapes tenant home", req.DocumentRoot),
				"", false
		}
		docRoot = joined
	default:
		cleaned := filepath.Clean(docRoot)
		if !strings.HasPrefix(cleaned+string(filepath.Separator), homeDir+string(filepath.Separator)) {
			return agentv1.InstallJobState_FAILED,
				fmt.Sprintf("document_root %q escapes tenant home", docRoot),
				"", false
		}
		docRoot = cleaned
	}

	sitePath := "/"
	if u, perr := url.Parse(req.SiteUrl); perr == nil && u.Path != "" {
		sitePath = u.Path
	}

	// Resolve the DB credentials for the context. When shared_database=true the
	// agent ensures the tenant's shared database exists and injects its creds;
	// the caller-supplied table_prefix is preserved so multi-tenant installations
	// on the shared DB remain isolated by prefix. When shared_database=false (the
	// default) the request-supplied db map is used verbatim.
	dbCreds := req.GetDb()
	if req.GetSharedDatabase() {
		if s.sharedDB == nil {
			return agentv1.InstallJobState_FAILED, "shared database not configured on this node", "", false
		}
		creds, err := s.sharedDB.Ensure(ctx, req.TenantId, "mariadb")
		if err != nil {
			return agentv1.InstallJobState_FAILED,
				"shared database provisioning failed: " + err.Error(),
				"", false
		}
		dbCreds = map[string]string{
			"name":         creds.Name,
			"user":         creds.User,
			"password":     creds.Password,
			"host":         creds.Host,
			"table_prefix": req.GetDb()["table_prefix"],
		}
	}

	appCtx := apps.Context{
		Input:   req.Inputs,
		DB:      dbCreds,
		Site:    map[string]string{"domain": req.SiteDomain, "url": req.SiteUrl, "path": sitePath},
		Tenant:  map[string]string{"username": username, "home": homeDir},
		Docroot: docRoot,
		Version: m.Version,
		Sizing:  req.Sizing,
	}

	res, installErr := s.appEngine.Install(ctx, apps.InstallSpec{
		Manifest:   m,
		Context:    appCtx,
		Tenant:     tenant,
		UID:        tenant.UID(),
		GID:        tenant.GID(),
		ConfineDir: homeDir,
	})
	if installErr != nil {
		return agentv1.InstallJobState_FAILED, installErr.Error(), "", false
	}
	return agentv1.InstallJobState_SUCCEEDED, "", res.URL, res.AlreadyInstalled
}

// InstallApp starts an app install asynchronously and returns a job_id immediately.
// The caller should poll InstallAppStatus with the job_id to learn the outcome.
// A nil appStore or appEngine returns codes.FailedPrecondition synchronously —
// these indicate a misconfigured node, not a transient failure.
func (s *appInstallerService) InstallApp(ctx context.Context, req *agentv1.InstallAppRequest) (*agentv1.InstallAppResponse, error) {
	if s.appStore == nil || s.appEngine == nil {
		return nil, status.Error(codes.FailedPrecondition, "app store and engine are not configured")
	}

	// Require tenant_id — mirrors InstallWordPress.
	if req == nil || req.TenantId == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}

	id := s.jobs.Start()
	go func() { // #nosec G118 -- intentional: the RPC ctx is cancelled when the handler returns; the goroutine must outlive it using its own 15-minute timeout
		ctx2, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		defer func() {
			if r := recover(); r != nil {
				slog.Error("panic in async install", "job", id, "panic", r, "stack", string(debug.Stack()))
				s.jobs.Set(id, jobStatus{State: agentv1.InstallJobState_FAILED, Message: "internal error during install", UpdatedAt: time.Now()})
			}
		}()
		st, msg, u, ai := s.runInstall(ctx2, req)
		s.jobs.Set(id, jobStatus{
			State:            st,
			Message:          msg,
			URL:              u,
			AlreadyInstalled: ai,
			UpdatedAt:        time.Now(),
		})
	}()
	return &agentv1.InstallAppResponse{JobId: id}, nil
}

// InstallAppStatus returns the current state of an async install job.
// When the job_id is unknown (never started, or the agent restarted), found=false
// is returned with a nil gRPC error — the caller may treat this as a retriable
// transient and retry or surface it as a user-visible error.
func (s *appInstallerService) InstallAppStatus(_ context.Context, req *agentv1.InstallAppStatusRequest) (*agentv1.InstallAppStatusResponse, error) {
	js, ok := s.jobs.Get(req.GetJobId())
	if !ok {
		return &agentv1.InstallAppStatusResponse{Found: false}, nil
	}
	return &agentv1.InstallAppStatusResponse{
		State:            js.State,
		Message:          js.Message,
		Url:              js.URL,
		AlreadyInstalled: js.AlreadyInstalled,
		Found:            true,
	}, nil
}

func wordPressExtensionsProto(in []apps.ExtensionInfo) []*agentv1.WordPressExtension {
	out := make([]*agentv1.WordPressExtension, 0, len(in))
	for _, item := range in {
		out = append(out, &agentv1.WordPressExtension{
			Name:            item.Name,
			Title:           item.Title,
			Version:         item.Version,
			Status:          item.Status,
			UpdateAvailable: item.UpdateAvailable,
			UpdateVersion:   item.UpdateVersion,
		})
	}
	return out
}

// UninstallWordPress wipes the WordPress filesystem layout from the
// tenant docroot. The same path-confinement rules as InstallWordPress
// apply: docroot must resolve inside /home/<tenant>. The agent owns
// only the file tree — database removal is the panel's job (it
// emits ApplyChange{Database DELETE} after this RPC succeeds).
func (s *appInstallerService) UninstallWordPress(ctx context.Context, req *agentv1.UninstallWordPressRequest) (*agentv1.UninstallWordPressResponse, error) {
	if req == nil || req.TenantId == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}

	desired, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "load desired state: %v", err)
	}
	var username string
	for _, t := range desired.GetTenants() {
		if t.GetId() == req.TenantId {
			username = t.GetUsername()
			break
		}
	}
	if username == "" {
		return nil, status.Errorf(codes.NotFound, "tenant %s not provisioned on this agent", req.TenantId)
	}

	homeDir := filepath.Join(s.homeBase, username)
	docRoot := req.DocumentRoot
	switch {
	case docRoot == "":
		docRoot = filepath.Join(homeDir, "public_html")
	case !filepath.IsAbs(docRoot):
		joined := filepath.Clean(filepath.Join(homeDir, docRoot))
		if !strings.HasPrefix(joined+string(filepath.Separator), homeDir+string(filepath.Separator)) {
			return nil, status.Errorf(codes.InvalidArgument, "document_root %q escapes tenant home", req.DocumentRoot)
		}
		docRoot = joined
	}

	// Belt + braces — even when docRoot was passed absolute, refuse
	// any path that doesn't sit cleanly inside the tenant home tree.
	cleaned := filepath.Clean(docRoot)
	if !strings.HasPrefix(cleaned+string(filepath.Separator), homeDir+string(filepath.Separator)) {
		return nil, status.Errorf(codes.InvalidArgument, "document_root %q escapes tenant home", docRoot)
	}

	result, err := s.wp.Uninstall(ctx, apps.UninstallRequest{
		HomeDir:      homeDir,
		DocumentRoot: cleaned,
		RemoveRoot:   req.RemoveRoot,
	})
	if err != nil {
		return &agentv1.UninstallWordPressResponse{
			Success: false,
			Message: fmt.Sprintf("uninstall failed: %v", err),
		}, nil
	}
	return &agentv1.UninstallWordPressResponse{
		Success:            true,
		AlreadyUninstalled: result.AlreadyUninstalled,
		Message:            result.Message,
	}, nil
}

// UninstallApp removes an installed app's file tree from the tenant docroot
// in a generic, app-agnostic way. The same path-confinement rules as
// UninstallWordPress apply: document_root must resolve inside the tenant home.
// The agent owns only the file tree — database removal is the panel's job.
func (s *appInstallerService) UninstallApp(_ context.Context, req *agentv1.UninstallAppRequest) (*agentv1.UninstallAppResponse, error) {
	if req == nil || req.TenantId == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}

	desired, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "load desired state: %v", err)
	}
	var username string
	for _, t := range desired.GetTenants() {
		if t.GetId() == req.TenantId {
			username = t.GetUsername()
			break
		}
	}
	if username == "" {
		return nil, status.Errorf(codes.NotFound, "tenant %s not provisioned on this agent", req.TenantId)
	}

	homeDir := filepath.Join(s.homeBase, username)
	docRoot := req.DocumentRoot
	switch {
	case docRoot == "":
		docRoot = filepath.Join(homeDir, "public_html")
	case !filepath.IsAbs(docRoot):
		joined := filepath.Clean(filepath.Join(homeDir, docRoot))
		if !strings.HasPrefix(joined+string(filepath.Separator), homeDir+string(filepath.Separator)) {
			return nil, status.Errorf(codes.InvalidArgument, "document_root %q escapes tenant home", req.DocumentRoot)
		}
		docRoot = joined
	}

	// Belt + braces — even when docRoot was passed absolute, refuse
	// any path that doesn't sit cleanly inside the tenant home tree.
	cleaned := filepath.Clean(docRoot)
	if !strings.HasPrefix(cleaned+string(filepath.Separator), homeDir+string(filepath.Separator)) {
		return nil, status.Errorf(codes.InvalidArgument, "document_root %q escapes tenant home", docRoot)
	}

	result, err := apps.RemoveAppFiles(apps.RemoveAppFilesRequest{
		HomeDir:      homeDir,
		DocumentRoot: cleaned,
		RemoveRoot:   req.RemoveRoot,
	})
	if err != nil {
		return &agentv1.UninstallAppResponse{
			Success: false,
			Message: fmt.Sprintf("uninstall failed: %v", err),
		}, nil
	}
	return &agentv1.UninstallAppResponse{
		Success:            true,
		AlreadyUninstalled: result.AlreadyUninstalled,
		Message:            result.Message,
	}, nil
}
