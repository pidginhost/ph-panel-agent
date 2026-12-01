//go:build linux

package host

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// listenerProbes are the sockets a tenant could open to serve the network.
var listenerProbes = []struct{ network, address string }{
	{"tcp4", "127.0.0.1:0"},
	{"tcp6", "[::1]:0"},
	{"udp4", "127.0.0.1:0"},
	{"udp6", "[::1]:0"},
}

// The rule loads into a throwaway table and matches a throwaway level-1
// cgroup, so the live check never touches the node's own phpanel table. A
// listener started in a tenant leaf below that cgroup is unreachable over
// TCP and UDP, v4 and v6, while the same listener outside it (the agent's
// position) still answers, including after the tenant leaf is recreated.
func TestTenantListenerRuleRefusesTenantSocketsLive(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("requires nft")
	}
	name := fmt.Sprintf("phpanel-nft-test-%d", os.Getpid())
	base := filepath.Join("/sys/fs/cgroup", name)
	if err := os.Mkdir(base, 0o755); err != nil {
		t.Skipf("requires writable cgroup v2: %v", err)
	}
	t.Cleanup(func() { assert.NoError(t, os.Remove(base)) })
	var stat unix.Statfs_t
	require.NoError(t, unix.Statfs(base, &stat))
	if stat.Type != unix.CGROUP2_SUPER_MAGIC {
		t.Skip("requires cgroup v2")
	}

	table := strings.ReplaceAll(name, "-", "_")
	nft := func(args ...string) {
		t.Helper()
		out, err := exec.Command("nft", args...).CombinedOutput()
		require.NoError(t, err, string(out))
	}
	nft("add", "table", "inet", table)
	t.Cleanup(func() { nft("delete", "table", "inet", table) })
	nft("add", "chain", "inet", table, "input", "{ type filter hook input priority 0 ; policy accept ; }")
	nft("add", "chain", "inet", table, "output", "{ type filter hook output priority 0 ; policy accept ; }")
	nft("add", "rule", "inet", table, "output", "meta", "skuid", "4242", "ip", "daddr", "192.0.2.1", "drop")
	outputBefore, err := exec.Command("nft", "list", "chain", "inet", table, "output").CombinedOutput()
	require.NoError(t, err, string(outputBefore))
	// A legacy per-uid rule the flush must clear.
	nft("add", "rule", "inet", table, "input", "meta", "skuid", "4242", "ct", "state", "new", "drop", "comment", `"phpanel-uid-4242"`)

	ctx := context.Background()
	require.NoError(t, loadTenantListenerRule(ctx, table, name))
	require.NoError(t, loadTenantListenerRule(ctx, table, name), "reloading must converge")
	out, err := exec.Command("nft", "list", "chain", "inet", table, "input").CombinedOutput()
	require.NoError(t, err, string(out))
	assert.NotContains(t, string(out), "phpanel-uid-4242")
	assert.Equal(t, 1, strings.Count(string(out), tenantListenerComment), string(out))
	listing := strings.NewReplacer(table, "phpanel", name, "phpanel").Replace(string(out))
	assert.True(t, hasTenantListenerRule(listing), listing)

	// A failed replacement must retain both the input protection and egress rules.
	require.Error(t, loadTenantListenerRule(ctx, table, name+"-missing"))
	inputAfter, err := exec.Command("nft", "list", "chain", "inet", table, "input").CombinedOutput()
	require.NoError(t, err, string(inputAfter))
	assert.Equal(t, string(out), string(inputAfter))
	outputAfter, err := exec.Command("nft", "list", "chain", "inet", table, "output").CombinedOutput()
	require.NoError(t, err, string(outputAfter))
	assert.Equal(t, string(outputBefore), string(outputAfter))

	for _, dormant := range []bool{false, true, false} {
		if dormant {
			nft("add", "table", "inet", table, "{ flags dormant ; }")
		} else {
			nft("add", "table", "inet", table)
		}
		// The chain alone looks protected even while its table is dormant.
		chain, err := exec.Command("nft", "list", "chain", "inet", table, "input").CombinedOutput()
		require.NoError(t, err, string(chain))
		listing := strings.NewReplacer(table, "phpanel", name, "phpanel").Replace(string(chain))
		assert.True(t, hasTenantListenerRule(listing), listing)
		tables, err := exec.Command("nft", "-j", "list", "tables", "inet").CombinedOutput()
		require.NoError(t, err, string(tables))
		assert.Equal(t, !dormant, hasActiveNftablesTable(string(tables), table), string(tables))
	}

	leaf := filepath.Join(base, "tenant-alice")
	for round := 0; round < 2; round++ {
		require.NoError(t, os.Mkdir(leaf, 0o755))
		for _, probe := range listenerProbes {
			t.Run(fmt.Sprintf("round%d/%s", round, probe.network), func(t *testing.T) {
				assert.False(t, listenerReachable(t, leaf, probe.network, probe.address), "a tenant listener must not be reachable")
				assert.True(t, listenerReachable(t, "", probe.network, probe.address), "a listener outside the tenant cgroups must stay reachable")
			})
		}
		require.NoError(t, os.Remove(leaf))
	}
}

// listenerReachable starts a listener helper, in cgroupDir when set, and
// reports whether a local client reached it.
func listenerReachable(t *testing.T, cgroupDir, network, address string) bool {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestTenantListenerHelper$")
	cmd.Env = append(os.Environ(), "PHPANEL_NFT_HELPER_NETWORK="+network, "PHPANEL_NFT_HELPER_ADDRESS="+address)
	if cgroupDir != "" {
		dir, err := os.Open(cgroupDir)
		require.NoError(t, err)
		defer dir.Close() //nolint:errcheck
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(dir.Fd())}
	}
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	lines := make(chan string, 4)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			lines <- scanner.Text()
		}
		close(lines)
	}()
	var bound string
	select {
	case bound = <-lines:
	case <-time.After(10 * time.Second):
		t.Fatal("listener helper did not start")
	}
	require.True(t, strings.HasPrefix(bound, "listening "), bound)
	target := strings.TrimPrefix(bound, "listening ")

	conn, err := net.DialTimeout(network, target, time.Second)
	if err == nil {
		_, err = conn.Write([]byte("ping"))
		assert.NoError(t, conn.Close())
	}
	if strings.HasPrefix(network, "tcp") && err != nil {
		return false
	}
	require.NoError(t, err)
	select {
	case line := <-lines:
		return line == "reached"
	case <-time.After(1500 * time.Millisecond):
		return false
	}
}

// TestTenantListenerHelper is the listener the live test starts in a cgroup.
// It reports its address, then one line when a client reaches it.
func TestTenantListenerHelper(t *testing.T) {
	network := os.Getenv("PHPANEL_NFT_HELPER_NETWORK")
	if network == "" {
		return
	}
	address := os.Getenv("PHPANEL_NFT_HELPER_ADDRESS")
	buf := make([]byte, 16)
	if strings.HasPrefix(network, "udp") {
		conn, err := net.ListenPacket(network, address)
		require.NoError(t, err)
		fmt.Println("listening " + conn.LocalAddr().String())
		_, _, err = conn.ReadFrom(buf)
		require.NoError(t, err)
		fmt.Println("reached")
		return
	}
	listener, err := net.Listen(network, address)
	require.NoError(t, err)
	fmt.Println("listening " + listener.Addr().String())
	conn, err := listener.Accept()
	require.NoError(t, err)
	_, err = conn.Read(buf)
	require.NoError(t, err)
	fmt.Println("reached")
}
