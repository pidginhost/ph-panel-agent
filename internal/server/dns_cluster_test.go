package server_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
	"github.com/pidginhost/phpanel-server-agent/internal/server"
)

const maxZoneHealthBytes = 3 << 20

func TestDNSClusterPromotionLifecycle(t *testing.T) {
	primaryExec := platform.NewMockExecutor()
	primaryExec.Register("knotc", platform.CmdResult{ExitCode: 0}, nil)
	primaryProv := knot.NewProvisioner(primaryExec)

	secondaryExec := platform.NewMockExecutor()
	secondaryExec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "zone-status" {
			return platform.CmdResult{ExitCode: 0, Stdout: "[example.com.] type: slave | serial: 2026051001\n"}, nil
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	secondaryProv := knot.NewProvisioner(secondaryExec)

	primarySrv := server.NewInsecure(server.Info{
		AgentID: "primary", Hostname: "ns1", OS: "test", Version: "dev",
	}, &server.Services{DNS: server.NewDNSService(primaryProv)})
	primaryConn, primaryCleanup := startBufconnServer(t, primarySrv)
	defer primaryCleanup()

	secondarySrv := server.NewInsecure(server.Info{
		AgentID: "secondary", Hostname: "ns2", OS: "test", Version: "dev",
	}, &server.Services{DNS: server.NewDNSService(secondaryProv)})
	secondaryConn, secondaryCleanup := startBufconnServer(t, secondarySrv)
	defer secondaryCleanup()

	primaryClient := agentv1.NewDNSServiceClient(primaryConn)
	secondaryClient := agentv1.NewDNSServiceClient(secondaryConn)
	ctx := context.Background()

	zoneResp, err := primaryClient.ManageZone(ctx, &agentv1.ManageZoneRequest{
		Zone: "example.com", Action: agentv1.ZoneAction_ZONE_CREATE,
	})
	require.NoError(t, err)
	assert.True(t, zoneResp.Success)

	health, err := secondaryClient.ZoneHealth(ctx, &agentv1.ZoneHealthRequest{})
	require.NoError(t, err)
	require.Len(t, health.Zones, 1)
	assert.Equal(t, "slave", health.Zones[0].Type)

	// Failover: promote the secondary copy to primary.
	promoteResp, err := secondaryClient.PromoteZone(ctx, &agentv1.PromoteZoneRequest{
		Zone: "example.com", NotifyRemotes: []string{"secondary-ns"}, Acl: "transfer-acl",
	})
	require.NoError(t, err)
	assert.True(t, promoteResp.Success)
	assert.Equal(t, uint32(2026051001), promoteResp.Serial)

	foundUnsetMaster := false
	for _, h := range secondaryExec.History() {
		if len(h.Args) >= 2 && h.Args[0] == "conf-unset" && strings.Contains(h.Args[1], "zone[example.com].master") {
			foundUnsetMaster = true
			break
		}
	}
	assert.True(t, foundUnsetMaster, "expected zone[example.com].master to be unset after promotion")
}

// The removed method names stay unregistered: an old caller gets
// Unimplemented from gRPC dispatch, never a different handler.
func TestRemovedDNSClusterRPCsAreUnimplemented(t *testing.T) {
	conn := newZoneHealthServer(t, &zoneInventory{})
	for _, method := range []string{
		"/agent.v1.DNSService/ConfigureCluster",
		"/agent.v1.DNSService/ConfigureZoneRole",
	} {
		t.Run(method, func(t *testing.T) {
			err := conn.Invoke(context.Background(), method, &emptypb.Empty{}, &emptypb.Empty{})
			assert.Equal(t, codes.Unimplemented, status.Code(err), "%v", err)
		})
	}
}

func TestApplyDNSClusterUnavailableUntilWired(t *testing.T) {
	client := agentv1.NewDNSServiceClient(newZoneHealthServer(t, &zoneInventory{}))

	_, err := client.ApplyDNSCluster(context.Background(), &agentv1.ApplyDNSClusterRequest{Generation: 1})
	assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)

	_, err = client.DNSClusterResult(context.Background(), &agentv1.DNSClusterResultRequest{Generation: 1})
	assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
}

type fakeClusterApplier struct {
	applied  *agentv1.ApplyDNSClusterRequest
	resulted *agentv1.DNSClusterResultRequest
}

func (f *fakeClusterApplier) Apply(_ context.Context, req *agentv1.ApplyDNSClusterRequest) (*agentv1.ApplyDNSClusterResponse, error) {
	f.applied = req
	return &agentv1.ApplyDNSClusterResponse{Generation: req.Generation, State: agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED}, nil
}

func (f *fakeClusterApplier) Result(_ context.Context, req *agentv1.DNSClusterResultRequest) (*agentv1.ApplyDNSClusterResponse, error) {
	f.resulted = req
	return nil, status.Error(codes.NotFound, "unknown generation")
}

func TestApplyDNSClusterDelegatesToApplier(t *testing.T) {
	svc := server.NewDNSService(knot.NewProvisioner(platform.NewMockExecutor()))
	applier := &fakeClusterApplier{}
	svc.(interface{ WithClusterApplier(server.ClusterApplier) }).WithClusterApplier(applier)
	srv := server.NewInsecure(server.Info{AgentID: "test", Hostname: "test", OS: "test", Version: "dev"}, &server.Services{DNS: svc})
	conn, _ := startBufconnServer(t, srv)
	client := agentv1.NewDNSServiceClient(conn)

	resp, err := client.ApplyDNSCluster(context.Background(), &agentv1.ApplyDNSClusterRequest{Generation: 3, NodeId: "node"})
	require.NoError(t, err)
	assert.Equal(t, uint64(3), resp.Generation)
	assert.Equal(t, agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED, resp.State)
	require.NotNil(t, applier.applied)
	assert.Equal(t, "node", applier.applied.NodeId)

	_, err = client.DNSClusterResult(context.Background(), &agentv1.DNSClusterResultRequest{Generation: 3, Cursor: "c"})
	assert.Equal(t, codes.NotFound, status.Code(err))
	require.NotNil(t, applier.resulted)
	assert.Equal(t, "c", applier.resulted.Cursor)
}

// zoneInventory renders `knotc zone-status` output for a mutable zone set.
type zoneInventory struct {
	mu     sync.Mutex
	zones  map[string]string // zone -> role
	serial uint32
	note   string // padding detail to grow each entry
}

func newInventory(n int, note string) *zoneInventory {
	inv := &zoneInventory{zones: make(map[string]string, n), serial: 1, note: note}
	for i := range n {
		inv.zones[fmt.Sprintf("z%04d.example.com", i)] = "master"
	}
	return inv
}

func (inv *zoneInventory) set(f func(*zoneInventory)) {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	f(inv)
}

func (inv *zoneInventory) status() string {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	names := make([]string, 0, len(inv.zones))
	for z := range inv.zones {
		names = append(names, z)
	}
	// Knot prints in its own order; reverse proves the RPC sorts pages.
	slices.Sort(names)
	slices.Reverse(names)
	var b strings.Builder
	for _, z := range names {
		fmt.Fprintf(&b, "[%s.] role: %s | serial: %d", z, inv.zones[z], inv.serial)
		if inv.note != "" {
			fmt.Fprintf(&b, " | note: %s", inv.note)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func newZoneHealthServer(t *testing.T, inv *zoneInventory) *grpc.ClientConn {
	t.Helper()
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) == 1 && args[0] == "zone-status" {
			return platform.CmdResult{Stdout: inv.status()}, nil
		}
		return platform.CmdResult{}, nil
	})
	srv := server.NewInsecure(server.Info{AgentID: "test", Hostname: "test", OS: "test", Version: "dev"},
		&server.Services{DNS: server.NewDNSService(knot.NewProvisioner(exec))})
	conn, _ := startBufconnServer(t, srv)
	return conn
}

// readAllPages walks every page and fails on a repeated zone.
func readAllPages(t *testing.T, client agentv1.DNSServiceClient, pageSize uint32) ([]string, []int) {
	t.Helper()
	var zones []string
	var sizes []int
	seen := map[string]bool{}
	var cursor string
	var generation uint64
	for {
		resp, err := client.ZoneHealth(context.Background(), &agentv1.ZoneHealthRequest{PageSize: pageSize, Cursor: cursor})
		require.NoError(t, err)
		require.LessOrEqual(t, len(resp.Zones), int(pageSize))
		require.LessOrEqual(t, proto.Size(resp), maxZoneHealthBytes)
		require.NotZero(t, resp.InventoryGeneration)
		if generation != 0 {
			require.Equal(t, generation, resp.InventoryGeneration)
		}
		generation = resp.InventoryGeneration
		for _, z := range resp.Zones {
			require.False(t, seen[z.Zone], "zone %s repeated", z.Zone)
			seen[z.Zone] = true
			zones = append(zones, z.Zone)
		}
		sizes = append(sizes, len(resp.Zones))
		if resp.NextCursor == "" {
			return zones, sizes
		}
		cursor = resp.NextCursor
	}
}

func TestZoneHealthPages(t *testing.T) {
	inv := newInventory(1200, "")
	client := agentv1.NewDNSServiceClient(newZoneHealthServer(t, inv))

	zones, sizes := readAllPages(t, client, 500)
	assert.Equal(t, []int{500, 500, 200}, sizes)
	require.Len(t, zones, 1200)
	assert.True(t, slices.IsSorted(zones), "pages are ordered by zone name")
	for i, z := range zones {
		require.Equal(t, fmt.Sprintf("z%04d.example.com", i), z, "no gaps")
	}
}

func TestZoneHealthWithoutPageSizeReturnsAll(t *testing.T) {
	inv := newInventory(1200, "")
	client := agentv1.NewDNSServiceClient(newZoneHealthServer(t, inv))

	resp, err := client.ZoneHealth(context.Background(), &agentv1.ZoneHealthRequest{})
	require.NoError(t, err)
	assert.Len(t, resp.Zones, 1200)
	assert.Empty(t, resp.NextCursor)
	assert.NotZero(t, resp.InventoryGeneration)
}

func TestZoneHealthWithoutPageSizeRefusesOversizedInventory(t *testing.T) {
	// 500 entries of about 7 KB each exceed 3 MiB but stay under the
	// client's 4 MiB receive limit, so only the server can refuse them.
	inv := newInventory(500, strings.Repeat("x", 7000))
	client := agentv1.NewDNSServiceClient(newZoneHealthServer(t, inv))

	resp, err := client.ZoneHealth(context.Background(), &agentv1.ZoneHealthRequest{})
	assert.Equal(t, codes.ResourceExhausted, status.Code(err), "%v", err)
	assert.Nil(t, resp)
}

func TestZoneHealthPagesCapBytes(t *testing.T) {
	inv := newInventory(600, strings.Repeat("x", 7000))
	client := agentv1.NewDNSServiceClient(newZoneHealthServer(t, inv))

	zones, sizes := readAllPages(t, client, 500)
	require.Len(t, zones, 600)
	assert.Less(t, sizes[0], 500, "a full page of large entries must stop at 3 MiB")
	assert.Len(t, sizes, 2, "the rest fits in a second page")
}

func TestZoneHealthRejectsInvalidRequests(t *testing.T) {
	inv := newInventory(10, "")
	client := agentv1.NewDNSServiceClient(newZoneHealthServer(t, inv))

	first, err := client.ZoneHealth(context.Background(), &agentv1.ZoneHealthRequest{PageSize: 3})
	require.NoError(t, err)
	require.NotEmpty(t, first.NextCursor)

	for name, req := range map[string]*agentv1.ZoneHealthRequest{
		"page size above 500":  {PageSize: 501},
		"cursor not base64":    {PageSize: 3, Cursor: "!!!"},
		"cursor too short":     {PageSize: 3, Cursor: "AAAA"},
		"cursor without zone":  {PageSize: 3, Cursor: "AAAAAAAAAAE"},
		"cursor without page":  {Cursor: first.NextCursor},
		"cursor padded base64": {PageSize: 3, Cursor: first.NextCursor + "="},
	} {
		t.Run(name, func(t *testing.T) {
			resp, err := client.ZoneHealth(context.Background(), req)
			assert.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)
			assert.Nil(t, resp)
		})
	}
}

func TestZoneHealthCursorTracksInventory(t *testing.T) {
	for name, change := range map[string]func(*zoneInventory){
		"zone added":   func(inv *zoneInventory) { inv.zones["new.example.com"] = "master" },
		"zone removed": func(inv *zoneInventory) { delete(inv.zones, "z0009.example.com") },
		"role changed": func(inv *zoneInventory) { inv.zones["z0001.example.com"] = "slave" },
	} {
		t.Run(name, func(t *testing.T) {
			inv := newInventory(10, "")
			client := agentv1.NewDNSServiceClient(newZoneHealthServer(t, inv))
			first, err := client.ZoneHealth(context.Background(), &agentv1.ZoneHealthRequest{PageSize: 3})
			require.NoError(t, err)

			inv.set(change)
			resp, err := client.ZoneHealth(context.Background(), &agentv1.ZoneHealthRequest{PageSize: 3, Cursor: first.NextCursor})
			assert.Equal(t, codes.FailedPrecondition, status.Code(err), "%v", err)
			assert.Contains(t, status.Convert(err).Message(), "inventory changed; restart the read")
			assert.Nil(t, resp)

			restarted, err := client.ZoneHealth(context.Background(), &agentv1.ZoneHealthRequest{PageSize: 3})
			require.NoError(t, err)
			assert.NotEqual(t, first.InventoryGeneration, restarted.InventoryGeneration)
		})
	}

	t.Run("serial change keeps the cursor", func(t *testing.T) {
		inv := newInventory(10, "")
		client := agentv1.NewDNSServiceClient(newZoneHealthServer(t, inv))
		first, err := client.ZoneHealth(context.Background(), &agentv1.ZoneHealthRequest{PageSize: 3})
		require.NoError(t, err)

		inv.set(func(inv *zoneInventory) { inv.serial++ })
		resp, err := client.ZoneHealth(context.Background(), &agentv1.ZoneHealthRequest{PageSize: 3, Cursor: first.NextCursor})
		require.NoError(t, err)
		assert.Equal(t, first.InventoryGeneration, resp.InventoryGeneration)
		require.Len(t, resp.Zones, 3)
		assert.Equal(t, "z0003.example.com", resp.Zones[0].Zone)
	})
}
