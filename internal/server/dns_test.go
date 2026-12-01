package server_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
	"github.com/pidginhost/phpanel-server-agent/internal/server"
)

func newTestDNSServer(t *testing.T) (agentv1.DNSServiceClient, *platform.MockExecutor) {
	t.Helper()

	exec := platform.NewMockExecutor()
	// CreateZone first probes the static config with `conf-read
	// zone[<name>]` and short-circuits when the zone is already
	// configured. The DNS-service tests want the full create flow,
	// so the probe reports "not configured" (exit 1) and every
	// other knotc call succeeds (exit 0).
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) >= 2 && args[0] == "conf-read" {
			return platform.CmdResult{ExitCode: 1, Stderr: "error: (item not found)"}, nil
		}
		if len(args) > 0 && args[0] == "zone-status" {
			return platform.CmdResult{ExitCode: 0, Stdout: "[example.com.] type: slave | serial: 2026051001\n"}, nil
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	dnsProv := knot.NewProvisioner(exec)

	dnsSvc := server.NewDNSService(dnsProv)
	srv := server.NewInsecure(server.Info{
		AgentID: "test", Hostname: "test", OS: "test", Version: "dev",
	}, &server.Services{DNS: dnsSvc})
	conn, _ := startBufconnServer(t, srv)

	return agentv1.NewDNSServiceClient(conn), exec
}

func TestDNSServiceManageZoneCreate(t *testing.T) {
	client, exec := newTestDNSServer(t)

	resp, err := client.ManageZone(context.Background(), &agentv1.ManageZoneRequest{
		Zone:   "example.com",
		Action: agentv1.ZoneAction_ZONE_CREATE,
	})
	require.NoError(t, err)
	assert.True(t, resp.Success)

	history := exec.History()
	// Expected sequence: conf-read (idempotency probe) → conf-begin →
	// conf-set → conf-commit. The probe was added to make repeat
	// CreateZone calls idempotent against Knot >=3.3.
	require.GreaterOrEqual(t, len(history), 4)
	assert.Equal(t, []string{"conf-read", "zone[example.com]"}, history[0].Args)
	assert.Equal(t, []string{"conf-set", "zone[example.com]"}, history[2].Args)
}

func TestDNSServiceManageZoneDelete(t *testing.T) {
	client, exec := newTestDNSServer(t)

	resp, err := client.ManageZone(context.Background(), &agentv1.ManageZoneRequest{
		Zone:   "example.com",
		Action: agentv1.ZoneAction_ZONE_DELETE,
	})
	require.NoError(t, err)
	assert.True(t, resp.Success)

	// conf-read finds no configured zone, so there is nothing to purge.
	history := exec.History()
	require.Len(t, history, 3)
	assert.Equal(t, []string{"conf-begin"}, history[0].Args)
	assert.Equal(t, []string{"conf-read", "zone[example.com]"}, history[1].Args)
	assert.Equal(t, []string{"conf-commit"}, history[2].Args)
}

func TestDNSServiceSyncZoneRecords(t *testing.T) {
	client, _ := newTestDNSServer(t)

	resp, err := client.SyncZoneRecords(context.Background(), &agentv1.SyncZoneRecordsRequest{
		Zone: "example.com",
		Records: []*agentv1.DNSRecord{
			{Name: "@", Type: "A", Data: "1.2.3.4", Ttl: 3600},
			{Name: "www", Type: "CNAME", Data: "example.com.", Ttl: 3600},
		},
	})
	require.NoError(t, err)
	assert.True(t, resp.Success)
}

func TestDNSServiceListZones(t *testing.T) {
	tests := []struct {
		name     string
		status   string
		wantRole string
	}{
		{
			name:     "legacy primary role",
			status:   "[example.com.] type: master | serial: 2024010101\n",
			wantRole: "",
		},
		{
			name:     "Knot secondary role",
			status:   "[example.com.] role: slave | serial: 2024010101\n",
			wantRole: "secondary",
		},
		{
			name:     "secondary role alias",
			status:   "[example.com.] role: secondary | serial: 2024010101\n",
			wantRole: "secondary",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.Register("knotc", platform.CmdResult{
				ExitCode: 0,
				Stdout:   tt.status,
			}, nil)
			dnsProv := knot.NewProvisioner(exec)

			srv := server.NewInsecure(server.Info{
				AgentID: "test", Hostname: "test", OS: "test", Version: "dev",
			}, &server.Services{DNS: server.NewDNSService(dnsProv)})
			conn, cleanup := startBufconnServer(t, srv)
			defer cleanup()

			client := agentv1.NewDNSServiceClient(conn)
			resp, err := client.ListZones(context.Background(), &agentv1.ListZonesRequest{})
			require.NoError(t, err)
			require.Len(t, resp.Zones, 1)
			assert.Equal(t, "example.com", resp.Zones[0].Name)
			assert.Equal(t, tt.wantRole, resp.Zones[0].Role)
			assert.Equal(t, uint32(2024010101), resp.Zones[0].Serial)
		})
	}
}

func TestDNSServiceManageZoneInvalidName(t *testing.T) {
	client, _ := newTestDNSServer(t)

	resp, err := client.ManageZone(context.Background(), &agentv1.ManageZoneRequest{
		Zone:   "",
		Action: agentv1.ZoneAction_ZONE_CREATE,
	})
	require.NoError(t, err)
	assert.False(t, resp.Success)
	assert.Contains(t, resp.Message, "zone name is required")
}

func TestDNSServiceZoneHealth(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{
		ExitCode: 0,
		Stdout:   "[example.com.] type: master | serial: 2024010101 | next-event: none | auto-dnssec: off\n[blog.com.] type: slave | serial: 2024020202 | next-event: refresh | expires-in: 43200\n",
	}, nil)
	dnsProv := knot.NewProvisioner(exec)

	srv := server.NewInsecure(server.Info{
		AgentID: "test", Hostname: "test", OS: "test", Version: "dev",
	}, &server.Services{DNS: server.NewDNSService(dnsProv)})
	conn, cleanup := startBufconnServer(t, srv)
	defer cleanup()

	client := agentv1.NewDNSServiceClient(conn)

	resp, err := client.ZoneHealth(context.Background(), &agentv1.ZoneHealthRequest{})
	require.NoError(t, err)
	require.Len(t, resp.Zones, 2)
	assert.Equal(t, "example.com", resp.Zones[0].Zone)
	assert.Equal(t, "master", resp.Zones[0].Type)
	assert.Equal(t, uint32(2024010101), resp.Zones[0].Serial)
	assert.Equal(t, "off", resp.Zones[0].Details["auto-dnssec"])
	assert.Equal(t, "blog.com", resp.Zones[1].Zone)
	assert.Equal(t, uint32(43200), resp.Zones[1].ExpiresIn)
}

func TestDNSServicePromoteZone(t *testing.T) {
	client, exec := newTestDNSServer(t)

	resp, err := client.PromoteZone(context.Background(), &agentv1.PromoteZoneRequest{
		Zone:          "example.com",
		NotifyRemotes: []string{"secondary-ns2"},
		Acl:           "transfer-acl",
	})
	require.NoError(t, err)
	assert.True(t, resp.Success)

	history := exec.History()
	assert.Greater(t, len(history), 0)
}

func TestDNSServicePromoteZoneRequiresACL(t *testing.T) {
	client, exec := newTestDNSServer(t)

	resp, err := client.PromoteZone(context.Background(), &agentv1.PromoteZoneRequest{
		Zone:          "example.com",
		NotifyRemotes: []string{"secondary-ns2"},
	})
	require.NoError(t, err)
	assert.False(t, resp.Success)
	assert.Contains(t, resp.Message, "acl is required")
	assert.Empty(t, exec.History())
}

func TestDNSServiceDNSSECStatus(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) >= 2 && args[0] == "conf-read" {
			switch args[1] {
			case "zone[example.com].dnssec-signing":
				return platform.CmdResult{ExitCode: 0, Stdout: "on\n"}, nil
			case "zone[example.com].dnssec-policy":
				return platform.CmdResult{ExitCode: 0, Stdout: "ph-default\n"}, nil
			}
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	exec.RegisterFunc("keymgr", func(args []string) (platform.CmdResult, error) {
		switch args[1] {
		case "ds":
			return platform.CmdResult{ExitCode: 0, Stdout: "example.com. 3600 IN DS 12345 13 2 abcdef\n"}, nil
		case "list":
			return platform.CmdResult{ExitCode: 0, Stdout: "abcd ksk=yes zsk=yes\n"}, nil
		default:
			return platform.CmdResult{ExitCode: 1, Stderr: "bad keymgr action"}, nil
		}
	})
	dnsProv := knot.NewProvisioner(exec)

	srv := server.NewInsecure(server.Info{
		AgentID: "test", Hostname: "test", OS: "test", Version: "dev",
	}, &server.Services{DNS: server.NewDNSService(dnsProv)})
	conn, cleanup := startBufconnServer(t, srv)
	defer cleanup()

	client := agentv1.NewDNSServiceClient(conn)
	resp, err := client.DNSSECStatus(context.Background(), &agentv1.DNSSECStatusRequest{Zone: "example.com"})
	require.NoError(t, err)
	require.True(t, resp.Success, resp.Message)
	require.NotNil(t, resp.Status)
	assert.True(t, resp.Status.Enabled)
	assert.Equal(t, "ph-default", resp.Status.Policy)
	assert.Equal(t, []string{"example.com. 3600 IN DS 12345 13 2 abcdef"}, resp.Status.DsRecords)
}

func TestDNSServiceSetDNSSECAndRotate(t *testing.T) {
	client, exec := newTestDNSServer(t)
	exec.RegisterFunc("keymgr", func(args []string) (platform.CmdResult, error) {
		switch args[1] {
		case "ds":
			return platform.CmdResult{ExitCode: 0, Stdout: "example.com. 3600 IN DS 12345 13 2 abcdef\n"}, nil
		case "list":
			return platform.CmdResult{ExitCode: 0, Stdout: "abcd ksk=yes zsk=yes\n"}, nil
		default:
			return platform.CmdResult{ExitCode: 1, Stderr: "bad keymgr action"}, nil
		}
	})
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) >= 2 && args[0] == "conf-read" {
			switch args[1] {
			case "zone[example.com].dnssec-signing":
				return platform.CmdResult{ExitCode: 0, Stdout: "on\n"}, nil
			case "zone[example.com].dnssec-policy":
				return platform.CmdResult{ExitCode: 0, Stdout: "ph-default\n"}, nil
			}
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})

	setResp, err := client.SetDNSSEC(context.Background(), &agentv1.SetDNSSECRequest{
		Zone:    "example.com",
		Enabled: true,
		Policy:  "ph-default",
	})
	require.NoError(t, err)
	require.True(t, setResp.Success, setResp.Message)
	assert.True(t, setResp.Status.Enabled)

	rollResp, err := client.RotateDNSSECKey(context.Background(), &agentv1.RotateDNSSECKeyRequest{
		Zone:    "example.com",
		KeyType: "ksk",
	})
	require.NoError(t, err)
	assert.True(t, rollResp.Success, rollResp.Message)

	submitResp, err := client.ConfirmDNSSECKSKSubmitted(context.Background(), &agentv1.ConfirmDNSSECKSKSubmittedRequest{
		Zone:               "example.com",
		ParentDsTtlSeconds: 3600,
	})
	require.NoError(t, err)
	assert.True(t, submitResp.Success, submitResp.Message)
}
