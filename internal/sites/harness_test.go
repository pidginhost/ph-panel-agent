package sites

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/files"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

const (
	alice = "tenant-alice"
	bob   = "tenant-bob"

	releaseOne   = "3f0c6a7e-7c4b-4b8e-9a41-2f1d5c0e8b11"
	releaseTwo   = "9a41c0de-1b2c-4d3e-8f4a-5b6c7d8e9f00"
	releaseThree = "5d2e7f10-3a4b-4c5d-9e6f-7a8b9c0d1e2f"
)

// fakeWorker runs the operations in this process, on the real folders.
type fakeWorker struct {
	mu    sync.Mutex
	reqs  []sitefs.Request
	homes []files.TenantInfo // the account of each request
	// before runs ahead of an operation and after behind it; an error from
	// either is the operation's failure, a *sitefs.Error its mistake.
	before, after func(ctx context.Context, req sitefs.Request) error
}

func (w *fakeWorker) Site(ctx context.Context, t *files.TenantInfo, req sitefs.Request, archive *os.File) (*sitefs.Response, error) {
	w.mu.Lock()
	w.reqs = append(w.reqs, req)
	w.homes = append(w.homes, *t)
	before, after := w.before, w.after
	w.mu.Unlock()
	if err := files.CheckSiteRequest(req, archive); err != nil {
		return nil, err
	}
	if before != nil {
		err := before(ctx, req)
		var mistake *sitefs.Error
		if errors.As(err, &mistake) {
			return &sitefs.Response{Error: mistake}, nil
		}
		if errors.Is(err, errNodeFull) {
			return &sitefs.Response{NodeFull: true}, nil
		}
		if err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("site worker: %w", err)
	}
	home, err := os.OpenRoot(t.HomeDir)
	if err != nil {
		return nil, err
	}
	defer home.Close() //nolint:errcheck // a test's read handle
	var resp *sitefs.Response
	if req.ManagedRoot != "" {
		store, e := os.OpenRoot(req.ManagedRoot)
		if e != nil {
			return nil, e
		}
		defer store.Close() //nolint:errcheck // read-only handle
		resp, err = sitefs.RunManaged(home, store, req, archive, time.Now())
	} else {
		resp, err = sitefs.Run(home, req, archive, time.Now())
	}
	if err == nil {
		err = files.CheckSiteResponse(req, resp)
	}
	if err != nil {
		return nil, err
	}
	if after != nil {
		err := after(ctx, req)
		if errors.Is(err, errUnfinished) {
			resp.Done = false
			return resp, nil
		}
		if err != nil {
			return nil, err
		}
	}
	return resp, nil
}

func (w *fakeWorker) set(before, after func(ctx context.Context, req sitefs.Request) error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.before, w.after = before, after
}

// requests returns the operations of one kind.
func (w *fakeWorker) requests(op string) []sitefs.Request {
	w.mu.Lock()
	defer w.mu.Unlock()
	var got []sitefs.Request
	for _, r := range w.reqs {
		if r.Op == op {
			got = append(got, r)
		}
	}
	return got
}

// errUnfinished makes the worker's answer one that does not say it finished.
var errUnfinished = errors.New("unfinished")

// failOp fails every operation of one kind.
func failOp(op string) func(context.Context, sitefs.Request) error {
	return func(_ context.Context, req sitefs.Request) error {
		if req.Op == op {
			return errors.New("the worker was killed")
		}
		return nil
	}
}

// fakeWeb follows the contract of nginx.Provisioner.ActivateStatic: Move and
// undo run under one lock for the node, and not under the caller's context.
type fakeWeb struct {
	loaded map[string]map[string]bool
	config sync.Mutex

	mu     sync.Mutex
	modes  map[string]siteconfig.Mode
	calls  []nginx.StaticActivation
	status map[string]nginx.StaticStatus
	// inUse answers StaticSiteInUse; nil means no.
	inUse func(site string) (bool, error)
	// before runs ahead of the switch; its error ends the activation.
	before func(ctx context.Context, a nginx.StaticActivation) error
	// reload runs after the switch; its error undoes it.
	reload func(a nginx.StaticActivation) error
}

func (w *fakeWeb) ActivateStatic(ctx context.Context, a nginx.StaticActivation) error {
	w.mu.Lock()
	w.calls = append(w.calls, a)
	before, reload := w.before, w.reload
	w.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	switch a.Mode {
	case siteconfig.ModeAuto, siteconfig.ModeOn, siteconfig.ModeOff:
	default:
		return fmt.Errorf("mode %q", a.Mode)
	}
	if before != nil {
		if err := before(ctx, a); err != nil {
			return fmt.Errorf("activate: %w", err)
		}
	}
	w.config.Lock()
	defer w.config.Unlock()
	run := context.WithoutCancel(ctx)
	undo, err := a.Move(run)
	if err != nil {
		err = fmt.Errorf("move the links: %w", err)
		if undo != nil {
			err = errors.Join(err, undo(run))
		}
		return err
	}
	if reload != nil {
		if err := reload(a); err != nil {
			return errors.Join(err, undo(run))
		}
	}
	w.setMode(a.Site, a.Mode)
	return nil
}

func (w *fakeWeb) StaticStatus(domain string) nginx.StaticStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.status[domain]
}

func (w *fakeWeb) StaticSiteInUse(site string) (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.inUse == nil {
		return false, nil
	}
	return w.inUse(site)
}

func (w *fakeWeb) setInUse(f func(site string) (bool, error)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.inUse = f
}

func (w *fakeWeb) setMode(site string, mode siteconfig.Mode) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.modes[site] = mode
}

func (w *fakeWeb) mode(site string) siteconfig.Mode {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.modes[site]
}

func (w *fakeWeb) setStatus(domain string, st nginx.StaticStatus) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.status[domain] = st
}

func (w *fakeWeb) on(before func(context.Context, nginx.StaticActivation) error, reload func(nginx.StaticActivation) error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.before, w.reload = before, reload
}

// homes resolves the test accounts to folders of this process.
type homes struct {
	store *state.Store
	base  string
	ids   map[string]int // by username, of the user and its group
}

func (h homes) Resolve(tenantID string) (*files.TenantInfo, error) {
	ds, err := orchestrator.LoadDesiredState(h.store)
	if err != nil {
		return nil, err
	}
	for _, t := range ds.GetTenants() {
		if t.GetId() == tenantID {
			return h.Info(t)
		}
	}
	return nil, errors.New("no such account")
}

func (h homes) Info(t *agentv1.Tenant) (*files.TenantInfo, error) {
	id := h.ids[t.GetUsername()]
	return &files.TenantInfo{TenantID: t.GetId(), DiskQuotaBytes: t.GetLimits().GetDiskQuotaBytes(), HomeDir: filepath.Join(h.base, t.GetUsername()), Username: t.GetUsername(), UID: id, GID: id,
		Revisions: orchestrator.StaticRevisions(t)}, nil
}

// node is an agent with two accounts, reached over gRPC.
type node struct {
	managedRoot string
	homeBase    string
	t           *testing.T
	root        string
	store       *state.Store
	worker      *fakeWorker
	web         *fakeWeb
	nginx       WebServer // used in place of web when set
	logs        slog.Handler
	// process is used in place of worker when set, and ids are the system
	// users of the accounts, each with a group of the same number.
	process Worker
	ids     map[string]int
	// quotaFree is Deps.QuotaFree of the next start.
	quotaFree func(context.Context, string) (uint64, bool, error)
	// device is Service.device of the next start, the real one when nil.
	device func(dir string) (uint64, error)
	svc    *Service
	client agentv1.SiteServiceClient
	stop   func()

	mu     sync.Mutex
	passes []string
	onPass func(tenantID string)
}

func domain(name string) *agentv1.Domain { return &agentv1.Domain{Name: name} }

func static(name, site, mode string) *agentv1.Domain {
	return &agentv1.Domain{Name: name, StaticSite: &agentv1.StaticSite{Site: site, SpaMode: mode}}
}

func newNode(t *testing.T) *node {
	t.Helper()
	n := &node{
		t:      t,
		root:   t.TempDir(),
		worker: &fakeWorker{},
		logs:   slog.DiscardHandler,
		ids:    map[string]int{"alice": 1001, "bob": 1002},
		web:    &fakeWeb{modes: map[string]siteconfig.Mode{}, status: map[string]nginx.StaticStatus{}},
	}
	store, err := state.Open(filepath.Join(n.root, "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	n.store = store
	for _, user := range []string{"alice", "bob"} {
		require.NoError(t, os.MkdirAll(n.home(user), 0o755))
	}
	n.save(
		&agentv1.Tenant{Id: alice, Username: "alice", Status: "active", Domains: []*agentv1.Domain{domain("example.com"), domain("second.example")}},
		&agentv1.Tenant{Id: bob, Username: "bob", Status: "active", Domains: []*agentv1.Domain{domain("bob.example")}},
	)
	n.start()
	t.Cleanup(func() { n.stop() })
	return n
}

// start runs a new agent process on the node's files.
func (n *node) start() {
	n.t.Helper()
	var web WebServer = n.web
	if n.nginx != nil {
		web = n.nginx
	}
	var worker Worker = n.worker
	if n.process != nil {
		worker = n.process
	}
	n.svc = NewService(Deps{
		Store:       n.store,
		ReleaseRoot: n.managedRoot,
		Tenants:     homes{store: n.store, base: filepath.Dir(n.home("alice")), ids: n.ids},
		Worker:      worker,
		Web:         web,
		StagingRoot: filepath.Join(n.root, "staging"),
		QuotaFree:   n.quotaFree,
		Reapply: func(tenantID string) {
			n.mu.Lock()
			n.passes = append(n.passes, tenantID)
			onPass := n.onPass
			n.mu.Unlock()
			if onPass != nil {
				onPass(tenantID)
			}
		},
		Logger: slog.New(n.logs),
	})
	// The disk of a test machine is not the test's subject.
	n.svc.spare = func(string) (uint64, error) { return 1 << 40, nil }
	if n.device != nil {
		n.svc.device = n.device
	}
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	agentv1.RegisterSiteServiceServer(srv, n.svc)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { _ = srv.Serve(lis) })
	wg.Go(func() { n.svc.Run(ctx) })
	conn, err := grpc.NewClient("passthrough:///sites",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(n.t, err)
	n.client = agentv1.NewSiteServiceClient(conn)
	n.stop = sync.OnceFunc(func() {
		_ = conn.Close()
		srv.Stop()
		cancel()
		wg.Wait()
	})
}

// logged returns what a new node logs while do runs.
func logged(t *testing.T, do func(n *node)) string {
	t.Helper()
	n := newNode(t)
	var out bytes.Buffer
	n.stop()
	n.logs = slog.NewTextHandler(&out, nil)
	n.start()
	do(n)
	n.stop() // nothing writes to the log any more
	return out.String()
}

// restart replaces the agent's process: files and desired state stay, what
// it held in memory is gone.
func (n *node) restart() {
	n.t.Helper()
	n.stop()
	n.start()
}

func (n *node) home(user string) string {
	if n.homeBase != "" {
		return filepath.Join(n.homeBase, user)
	}
	return filepath.Join(n.root, "home", user)
}

func (n *node) save(tenants ...*agentv1.Tenant) {
	n.t.Helper()
	require.NoError(n.t, orchestrator.SaveDesiredState(n.store, &agentv1.DesiredState{Tenants: tenants}))
}

// change edits one account's stored desired state.
func (n *node) change(tenantID string, edit func(*agentv1.Tenant)) {
	n.t.Helper()
	ds, err := orchestrator.LoadDesiredState(n.store)
	require.NoError(n.t, err)
	for _, t := range ds.GetTenants() {
		if t.GetId() == tenantID {
			edit(t)
		}
	}
	require.NoError(n.t, orchestrator.SaveDesiredState(n.store, ds))
}

func (n *node) asked() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.passes)
}

func ctxOf(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func zipOf(t *testing.T, content map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range slices.Sorted(maps.Keys(content)) {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = io.WriteString(w, content[name])
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

// page is a site with two HTML files, so no routing is chosen for it.
func page(t *testing.T, text string) []byte {
	return zipOf(t, map[string]string{"index.html": text, "about.html": "about"})
}

func sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

// send uploads data as one stream of two chunks.
func (n *node) send(tenantID, stagingID string, offset, maxBytes uint64, data []byte) (*agentv1.UploadSiteArchiveResponse, error) {
	stream, err := n.client.UploadArchive(ctxOf(n.t))
	if err != nil {
		return nil, err
	}
	half := len(data) / 2
	for _, part := range []struct {
		at   int
		data []byte
	}{{0, data[:half]}, {half, data[half:]}} {
		err := stream.Send(&agentv1.UploadSiteArchiveRequest{
			TenantId: tenantID, StagingId: stagingID, Offset: offset + uint64(part.at), Data: part.data, MaxBytes: maxBytes,
		})
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	return stream.CloseAndRecv()
}

func (n *node) upload(tenantID string, archive []byte) string {
	n.t.Helper()
	resp, err := n.send(tenantID, "", 0, 0, archive)
	require.NoError(n.t, err)
	require.Equal(n.t, uint64(len(archive)), resp.GetBytesWritten())
	return resp.GetStagingId()
}

func (n *node) slotFound(tenantID, id string) bool {
	n.t.Helper()
	st, err := n.client.GetUploadStatus(ctxOf(n.t), &agentv1.GetSiteUploadStatusRequest{TenantId: tenantID, StagingId: id})
	require.NoError(n.t, err)
	return st.GetFound()
}

// request uploads archive and names it in a deploy of example.com.
func (n *node) request(releaseID string, archive []byte) *agentv1.DeploySiteRequest {
	n.t.Helper()
	return &agentv1.DeploySiteRequest{
		TenantId: alice, Domain: "example.com", ReleaseId: releaseID,
		StagingId: n.upload(alice, archive), Sha256: sum(archive),
	}
}

func (n *node) deploy(releaseID string, archive []byte) *agentv1.DeploySiteResponse {
	n.t.Helper()
	resp, err := n.client.Deploy(ctxOf(n.t), n.request(releaseID, archive))
	require.NoError(n.t, err)
	require.Nil(n.t, resp.GetError())
	return resp
}

// extracted leaves a version of example.com as an agent killed before the
// switch does: on disk, with no link to it and no slot.
func (n *node) extracted(releaseID string, archive []byte) {
	n.t.Helper()
	home, err := os.OpenRoot(n.home("alice"))
	require.NoError(n.t, err)
	defer home.Close() //nolint:errcheck // a test's read handle
	f, err := os.Open(writeTemp(n.t, archive))
	require.NoError(n.t, err)
	defer f.Close() //nolint:errcheck // a test's read handle
	_, err = sitefs.Run(home, sitefs.Request{Op: sitefs.OpExtract, Domain: "example.com", ReleaseID: releaseID}, f, time.Now())
	require.NoError(n.t, err)
}

func (n *node) siteDir() string { return filepath.Join(n.home("alice"), "sites", "example.com") }

// live reads the served index.html of example.com, "" when there is none.
func (n *node) live() string {
	n.t.Helper()
	b, err := os.ReadFile(filepath.Join(n.siteDir(), "current", "index.html"))
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	require.NoError(n.t, err)
	return string(b)
}

func (n *node) kept(releaseID string) bool {
	n.t.Helper()
	_, err := os.Lstat(filepath.Join(n.siteDir(), "releases", releaseID))
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	require.NoError(n.t, err)
	return true
}
