package platform

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// Mail ports the tenant firewall refuses to tenant uids. Host bootstrap
// renders the milter ports into Postfix, OpenDKIM and rspamd; rspamd's
// scanner and controller workers keep their packaged defaults.
const (
	SMTPPort             = 25
	OpenDKIMMilterPort   = 8891
	SRSForwardPort       = 10001
	SRSReversePort       = 10002
	RspamdProxyPort      = 11332
	RspamdNormalPort     = 11333
	RspamdControllerPort = 11334
)

// TenantBlockedTCPPorts are the destination ports no tenant uid may connect
// to, on any host. Port 25 on the node relays from loopback with any sender
// and rspamd signs the result when the envelope and From domains match; port 25 elsewhere is a direct delivery
// from the node's address, which every hosted domain's SPF lists; the milter
// and rspamd ports speak unauthenticated protocols. Tenant mail goes through
// the sendmail binary, which uses no TCP, or through authenticated
// submission on 587 or 465.
var TenantBlockedTCPPorts = []int{SMTPPort, OpenDKIMMilterPort, RspamdProxyPort, RspamdNormalPort, RspamdControllerPort}

// tenantNftRule is one per-uid rule in the agent's `inet phpanel` table.
type tenantNftRule struct {
	chain   string
	match   []string
	comment string
}

// tenantNftRules are the rules every tenant uid gets. The output rules refuse
// IPv4/IPv6 link-local addresses and EC2's IPv6 metadata endpoint, where
// instance credentials may be exposed to local processes. Other private
// ranges and loopback stay open for tenant databases and Redis. Tenant
// listeners are refused by one cgroup rule host bootstrap loads, not per
// uid: the input hook sees no socket owner on a new inbound connection.
func tenantNftRules(uid int) []tenantNftRule {
	id := strconv.Itoa(uid)
	return []tenantNftRule{
		{chain: "output", match: []string{"meta", "skuid", id, "ip", "daddr", "169.254.0.0/16", "drop"}, comment: "phpanel-uid-" + id + "-metadata"},
		{chain: "output", match: []string{"meta", "skuid", id, "ip6", "daddr", "{ fe80::/10, fd00:ec2::254 }", "drop"}, comment: "phpanel-uid-" + id + "-metadata-v6"},
		{chain: "output", match: []string{"meta", "skuid", id, "tcp", "dport", nftSet(TenantBlockedTCPPorts), "drop"}, comment: "phpanel-uid-" + id + "-mail"},
		// The unauthenticated postsrsd 1.x tables listen only on IPv4
		// loopback. Keep remote ports available and give this match its
		// own comment so an existing mail rule cannot mask it on upgrade.
		{chain: "output", match: []string{"meta", "skuid", id, "ip", "daddr", "127.0.0.1", "tcp", "dport", nftSet([]int{SRSForwardPort, SRSReversePort}), "drop"}, comment: "phpanel-uid-" + id + "-srs"},
	}
}

// nftSet renders ports as an anonymous nft set.
func nftSet(ports []int) string {
	items := make([]string, len(ports))
	for i, port := range ports {
		items[i] = strconv.Itoa(port)
	}
	return "{ " + strings.Join(items, ", ") + " }"
}

// addTenantNftRules installs each missing per-uid rule and reports whether
// any was missing.
func addTenantNftRules(ctx context.Context, exec Executor, uid int) (bool, error) {
	added := false
	for _, rule := range tenantNftRules(uid) {
		res, err := exec.Run(ctx, "nft", "-a", "list", "chain", "inet", "phpanel", rule.chain)
		if err != nil {
			return added, fmt.Errorf("nft list chain %s: %w", rule.chain, err)
		}
		if res.ExitCode != 0 {
			return added, fmt.Errorf("nft list chain %s: exit %d: %s", rule.chain, res.ExitCode, res.Stderr)
		}
		if _, found := parseNftHandle(res.Stdout, rule.comment); found {
			continue
		}
		args := append([]string{"add", "rule", "inet", "phpanel", rule.chain}, rule.match...)
		res, err = exec.Run(ctx, "nft", append(args, "comment", rule.comment)...)
		if err != nil {
			return added, fmt.Errorf("nft add %s rule uid %d: %w", rule.chain, uid, err)
		}
		if res.ExitCode != 0 {
			return added, fmt.Errorf("nft add %s rule uid %d: exit %d: %s", rule.chain, uid, res.ExitCode, res.Stderr)
		}
		added = true
	}
	return added, nil
}

// removeTenantNftRules deletes every per-uid rule. A missing table, chain or
// rule is already the goal state.
func removeTenantNftRules(ctx context.Context, exec Executor, uid int) error {
	for _, rule := range tenantNftRules(uid) {
		res, err := exec.Run(ctx, "nft", "-a", "list", "chain", "inet", "phpanel", rule.chain)
		if err != nil {
			return fmt.Errorf("nft list chain %s: %w", rule.chain, err)
		}
		if res.ExitCode != 0 {
			if nftMissingObject(res) {
				continue
			}
			return fmt.Errorf("nft list chain %s: exit %d: %s", rule.chain, res.ExitCode, res.Stderr)
		}
		handle, found := parseNftHandle(res.Stdout, rule.comment)
		if !found {
			continue
		}
		res, err = exec.Run(ctx, "nft", "delete", "rule", "inet", "phpanel", rule.chain, "handle", strconv.Itoa(handle))
		if err != nil {
			return fmt.Errorf("nft delete %s rule uid %d: %w", rule.chain, uid, err)
		}
		if res.ExitCode != 0 && !nftMissingObject(res) {
			return fmt.Errorf("nft delete %s rule uid %d: exit %d: %s", rule.chain, uid, res.ExitCode, res.Stderr)
		}
	}
	return nil
}
