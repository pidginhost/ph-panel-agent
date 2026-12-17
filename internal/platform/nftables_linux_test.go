//go:build linux

package platform

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The per-uid output rules load into a throwaway table, so the live check
// never touches the node's phpanel table. As the tenant uid, SMTP, the
// milter and the rspamd ports are unreachable on loopback and on the host's
// own address, while submission (587) stays reachable; root reaches all.
func TestTenantNftRulesBlockMailPortsLive(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	for _, bin := range []string{"nft", "bash", "timeout"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("requires %s", bin)
		}
	}
	const uid = 4242
	table := fmt.Sprintf("phpanel_mail_test_%d", os.Getpid())
	nft := func(args ...string) {
		t.Helper()
		out, err := exec.Command("nft", args...).CombinedOutput()
		require.NoError(t, err, string(out))
	}
	nft("add", "table", "inet", table)
	t.Cleanup(func() { nft("delete", "table", "inet", table) })
	nft("add", "chain", "inet", table, "output", "{ type filter hook output priority 0 ; policy accept ; }")
	for _, rule := range tenantNftRules(uid) {
		nft(append(append([]string{"add", "rule", "inet", table, rule.chain}, rule.match...), "comment", strconv.Quote(rule.comment))...)
	}

	hosts := []string{"127.0.0.1", "::1"}
	if public := hostIPv4(t); public != "" {
		hosts = append(hosts, public)
	}
	ports := append(append([]int(nil), TenantBlockedTCPPorts...), 587, 10001, 10002)
	for _, host := range hosts {
		for _, port := range ports {
			address := net.JoinHostPort(host, strconv.Itoa(port))
			ln, err := net.Listen("tcp", address)
			if err != nil {
				t.Logf("listen %s: %v; testing the existing listener", address, err)
			} else {
				t.Cleanup(func() { _ = ln.Close() })
				go acceptAndClose(ln)
			}
			t.Run(address, func(t *testing.T) {
				assert.True(t, tcpConnects(t, 0, host, port), "root must reach %s", address)
				blocked := port != 587 && (host == "127.0.0.1" || (port != 10001 && port != 10002))
				assert.Equal(t, !blocked, tcpConnects(t, uid, host, port), "tenant uid reaching %s", address)
			})
		}
	}
}

func acceptAndClose(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_ = conn.Close()
	}
}

// tcpConnects reports whether a process running as uid completes a TCP
// connection to host:port. bash's /dev/tcp needs no helper binary the uid
// would have to be able to execute.
func tcpConnects(t *testing.T, uid int, host string, port int) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	script := fmt.Sprintf("exec 3<>/dev/tcp/%s/%d", host, port)
	cmd := exec.CommandContext(ctx, "timeout", "2", "bash", "-c", script)
	if uid != 0 {
		cmd = exec.CommandContext(ctx, "setpriv", "--reuid="+strconv.Itoa(uid), "--regid="+strconv.Itoa(uid), "--clear-groups", "timeout", "2", "bash", "-c", script)
	}
	return cmd.Run() == nil
}

// hostIPv4 returns a non-loopback IPv4 address of this host, standing in
// for a remote mail server's: the rule matches the destination port, not
// the address.
func hostIPv4(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	require.NoError(t, err)
	for _, addr := range addrs {
		ipnet, ok := addr.(*net.IPNet)
		if ok && !ipnet.IP.IsLoopback() && ipnet.IP.To4() != nil && !strings.HasPrefix(ipnet.IP.String(), "169.254.") {
			return ipnet.IP.String()
		}
	}
	return ""
}
