package host

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
)

// CSMDNSClusterFragment holds the CSM rules that let DNS cluster peers, and
// only them, reach Knot's zone transfer listener on TCP 853. CSM appends
// sequences across conf.d fragments, so the database cluster rules in the
// runtime fragment stay in force.
const CSMDNSClusterFragment = "/etc/csm/conf.d/20-phpanel-dns-cluster.yaml"

// csmTCPInAllowCapability marks a CSM whose firewall.tcp_in_allow accepts
// one port from named sources.
const csmTCPInAllowCapability = "firewall.tcp_in_allow.v1"

const (
	csmDNSPort         = 853
	csmDNSFragmentMode = 0640
	// csmDNSLoadedAttempts bounds the status reads after a restart.
	csmDNSLoadedAttempts = 5
)

// csmDNSLoadedDelay separates those reads; tests set it to zero.
var csmDNSLoadedDelay = time.Second

// CSMDNSCluster applies and verifies this host's DNS peer rules with the
// installed csm binary and the live nftables ruleset.
type CSMDNSCluster struct{}

// Apply installs the peer rules; see ApplyCSMDNSPeers.
func (CSMDNSCluster) Apply(ctx context.Context, peers []netip.Addr) (bool, error) {
	return ApplyCSMDNSPeers(ctx, peers, CSMDNSClusterFragment, runCSMCommand)
}

// Reload reinstalls the peer rules even when the fragment is unchanged and
// the daemon reports them loaded: the live ruleset can still have lost them.
func (c CSMDNSCluster) Reload(ctx context.Context, peers []netip.Addr) error {
	return c.reload(ctx, peers, CSMDNSClusterFragment, runCSMCommand)
}

func (CSMDNSCluster) reload(ctx context.Context, peers []netip.Addr, path string, run CSMCommandRunner) error {
	_, err := applyCSMDNSPeers(ctx, peers, path, run, true)
	return err
}

// Verify checks enforcement; see VerifyCSMDNSPeers.
func (CSMDNSCluster) Verify(ctx context.Context, peers, local []netip.Addr) (dnscluster.CSMEnforcement, error) {
	return VerifyCSMDNSPeers(ctx, peers, local, runCSMCommand, readNFTRuleset)
}

// Active reports whether csm.service is active; see CSMServiceActive.
func (CSMDNSCluster) Active(ctx context.Context) (bool, error) {
	return CSMServiceActive(ctx, runCSMCommand)
}

// CSMServiceActive asks systemd whether csm.service is active. Any state
// other than active (stopped, failed, still starting) is false; a check that
// could not run or was cut short by ctx is an error.
func CSMServiceActive(ctx context.Context, run CSMCommandRunner) (bool, error) {
	_, err := run(ctx, []string{"systemctl", "is-active", "--quiet", "csm.service"}, nil)
	if err == nil {
		return true, nil
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return false, nil
	}
	return false, fmt.Errorf("systemctl is-active csm.service: %w", err)
}

// ApplyCSMDNSPeers writes the fragment at path admitting TCP 853 from each
// peer and allowing TCP 853 to it, then validates, re-hashes and restarts
// CSM and checks that the daemon loaded the rules. Empty peers remove the
// fragment. Unchanged content skips the reload only while the daemon reports
// the rules. On failure the previous fragment is restored and reloaded; a
// rollback record next to the fragment keeps that recoverable after a crash.
func ApplyCSMDNSPeers(ctx context.Context, peers []netip.Addr, path string, run CSMCommandRunner) (bool, error) {
	return applyCSMDNSPeers(ctx, peers, path, run, false)
}

// applyCSMDNSPeers is ApplyCSMDNSPeers; force reinstalls an unchanged
// fragment the daemon reports loaded.
func applyCSMDNSPeers(ctx context.Context, peers []netip.Addr, path string, run CSMCommandRunner, force bool) (bool, error) {
	if run == nil {
		return false, errors.New("csm: nil command runner")
	}
	addrs, err := csmDNSPeerAddrs(peers)
	if err != nil {
		return false, err
	}
	body := renderCSMDNSFragment(addrs)

	csmMu.Lock()
	defer csmMu.Unlock()
	if len(addrs) > 0 && !CSMSupports(ctx, run, nil, csmTCPInAllowCapability) {
		return false, fmt.Errorf("csm %s not installed", csmTCPInAllowCapability)
	}

	rec, err := readCSMDNSRollback(path)
	if err != nil {
		return false, err
	}
	if force && rec != nil {
		return false, errors.New("csm: DNS peer fragment update pending")
	}
	if rec == nil {
		current, present, matches, err := csmDNSFragmentState(path, body)
		if err != nil {
			return false, err
		}
		if force {
			if !matches {
				return false, errors.New("csm: DNS peer fragment changed since verification")
			}
			// No file changes need rollback. A failed drift restart must
			// not restart the same configuration again during recovery.
			env, err := readCSMRuntimeEnv(csmRuntimeEnvPath)
			if err != nil {
				return false, err
			}
			if err := authorizeCSMConfig(ctx, run, env, []string{path}); err != nil {
				return false, err
			}
			err = restartCSMForDNSPeers(ctx, run, addrs)
			return err == nil, err
		}
		if matches {
			if loaded, err := csmDNSRulesLoaded(ctx, run, addrs); err == nil && loaded {
				return false, nil
			}
		}
		rec = &csmDNSRollback{Present: present, Content: current}
		if err := writeCSMDNSRollback(path, rec); err != nil {
			return false, err
		}
	}

	applyErr := installCSMDNSFragment(ctx, path, body, addrs, rec, run)
	if applyErr == nil {
		return true, clearCSMDNSRollback(path)
	}
	// A canceled apply must still restore the last confirmed policy. Bound
	// cleanup independently, and retain the record if cleanup cannot finish.
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	if err := rollbackCSMDNSFragment(cleanupCtx, path, rec, run); err != nil {
		// The record stays: the next apply or bootstrap retries from it.
		return false, errors.Join(applyErr, fmt.Errorf("csm: restoring previous DNS peer rules: %w", err))
	}
	return false, errors.Join(applyErr, clearCSMDNSRollback(path))
}

// csmDNSPeerAddrs returns the peers sorted and deduplicated. Each must be a
// plain unicast address: CSM rules take no names, zones or ranges here.
func csmDNSPeerAddrs(peers []netip.Addr) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(peers))
	for _, peer := range peers {
		addr := peer.Unmap()
		if !addr.IsValid() || addr.Zone() != "" || !addr.IsGlobalUnicast() {
			return nil, fmt.Errorf("csm: DNS peer %q is not a unicast IP address", peer.String())
		}
		out = append(out, addr)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out), nil
}

// renderCSMDNSFragment returns nil for no peers: the fragment is removed.
func renderCSMDNSFragment(peers []netip.Addr) []byte {
	if len(peers) == 0 {
		return nil
	}
	var sb strings.Builder
	sb.WriteString("# Managed by phpanel-agent: DNS cluster transfer peers. Local edits are replaced.\n")
	sb.WriteString("firewall:\n  tcp_in_allow:\n")
	fmt.Fprintf(&sb, "    - port: %d\n      sources:\n", csmDNSPort)
	for _, peer := range peers {
		fmt.Fprintf(&sb, "        - %q\n", peer.String())
	}
	sb.WriteString("  tcp_out_allow:\n")
	for _, peer := range peers {
		fmt.Fprintf(&sb, "    - dst: %q\n      port_start: %d\n      port_end: %d\n", peer.String(), csmDNSPort, csmDNSPort)
	}
	return []byte(sb.String())
}

// csmDNSFragmentState reads the fragment and reports whether its content
// and mode already match body (nil body: the file is absent).
func csmDNSFragmentState(path string, body []byte) (current []byte, present, matches bool, err error) {
	current, err = os.ReadFile(path) // #nosec G304 -- agent-managed CSM fragment
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, body == nil, nil
	}
	if err != nil {
		return nil, false, false, fmt.Errorf("csm: read DNS peer fragment: %w", err)
	}
	if body == nil || !bytes.Equal(current, body) {
		return current, true, false, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, false, false, fmt.Errorf("csm: stat DNS peer fragment: %w", err)
	}
	return current, true, info.Mode().Perm() == csmDNSFragmentMode, nil
}

// installCSMDNSFragment publishes body and reloads CSM on it. rec.Signed is
// persisted before CSM can sign the new content, so an interrupted rehash
// always re-signs the restored file.
func installCSMDNSFragment(ctx context.Context, path string, body []byte, peers []netip.Addr, rec *csmDNSRollback, run CSMCommandRunner) error {
	if err := setCSMDNSFragment(path, body != nil, body); err != nil {
		return err
	}
	env, err := readCSMRuntimeEnv(csmRuntimeEnvPath)
	if err != nil {
		return err
	}
	if err := validateCSMConfig(ctx, run, env); err != nil {
		return err
	}
	if !rec.Signed {
		rec.Signed = true
		if err := writeCSMDNSRollback(path, rec); err != nil {
			return err
		}
	}
	if err := signCSMConfig(ctx, run, env, []string{path}); err != nil {
		return err
	}
	return restartCSMForDNSPeers(ctx, run, peers)
}

// rollbackCSMDNSFragment puts the previous fragment back. While CSM has not
// signed the new content, the daemon still runs the previous rules and only
// validation is repeated; otherwise the previous file is signed and loaded.
func rollbackCSMDNSFragment(ctx context.Context, path string, rec *csmDNSRollback, run CSMCommandRunner) error {
	previous, err := csmDNSFragmentPeers(rec.Content)
	if err != nil {
		return err
	}
	if err := setCSMDNSFragment(path, rec.Present, rec.Content); err != nil {
		return err
	}
	env, err := readCSMRuntimeEnv(csmRuntimeEnvPath)
	if err != nil {
		return err
	}
	if !rec.Signed {
		if out, err := run(ctx, []string{csmBinaryPath, "validate"}, env); err != nil {
			return fmt.Errorf("csm: validate restored config: %w: %s", err, csmOutputForError(out))
		}
		return checkCSMDNSRulesLoaded(ctx, run, previous)
	}
	if err := authorizeCSMConfig(ctx, run, env, []string{path}); err != nil {
		return err
	}
	return restartCSMForDNSPeers(ctx, run, previous)
}

func restartCSMForDNSPeers(ctx context.Context, run CSMCommandRunner, peers []netip.Addr) error {
	if _, err := run(ctx, []string{"systemctl", "restart", "csm.service"}, nil); err != nil {
		return fmt.Errorf("csm: restart service: %w", err)
	}
	// CSM is Type=notify, but its control socket can answer late: a short
	// bounded retry keeps one slow read from rolling the change back.
	var err error
	for i := range csmDNSLoadedAttempts {
		if i > 0 {
			t := time.NewTimer(csmDNSLoadedDelay)
			select {
			case <-ctx.Done():
				t.Stop()
				return errors.Join(err, ctx.Err())
			case <-t.C:
			}
		}
		if err = checkCSMDNSRulesLoaded(ctx, run, peers); err == nil {
			return nil
		}
	}
	return err
}

func checkCSMDNSRulesLoaded(ctx context.Context, run CSMCommandRunner, peers []netip.Addr) error {
	loaded, err := csmDNSRulesLoaded(ctx, run, peers)
	if err != nil {
		return fmt.Errorf("csm: DNS peer rules not active: %w", err)
	}
	if !loaded {
		return errors.New("csm: DNS peer rules not active after restart")
	}
	return nil
}

// csmDNSFragmentPeers reads the peers back from a fragment this file wrote.
func csmDNSFragmentPeers(body []byte) ([]netip.Addr, error) {
	if body == nil {
		return nil, nil
	}
	var doc struct {
		Firewall struct {
			In []struct {
				Sources []string `yaml:"sources"`
			} `yaml:"tcp_in_allow"`
		} `yaml:"firewall"`
	}
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return nil, errors.New("csm: previous DNS peer fragment is not valid YAML")
	}
	var peers []netip.Addr
	for _, rule := range doc.Firewall.In {
		for _, source := range rule.Sources {
			addr, err := netip.ParseAddr(source)
			if err != nil {
				return nil, fmt.Errorf("csm: previous DNS peer fragment lists %q", source)
			}
			peers = append(peers, addr)
		}
	}
	return peers, nil
}

var (
	csmStatusLabelRE  = regexp.MustCompile(`^[A-Z][A-Za-z0-9 ]*:\s*`)
	csmStatusInRE     = regexp.MustCompile(`^tcp (\d+) from (.+)$`)
	csmStatusOutRE    = regexp.MustCompile(`^(\S+) tcp (\d+)(?:-(\d+))?$`)
	csmStatusActiveRE = regexp.MustCompile(`^Status:\s+(\S+)$`)
)

// csmDNSRulesLoaded reports whether `csm firewall status`, which shows the
// policy the daemon runs, lists every peer for TCP 853 in both directions
// and no 853 source beyond them that the merged configuration does not
// list. Only this fragment's sources are compared: rules other fragments
// add for 853 are the operator's, which the enforcement check reports. A
// removed peer still loaded, including when the fragment is absent, fails.
func csmDNSRulesLoaded(ctx context.Context, run CSMCommandRunner, peers []netip.Addr) (bool, error) {
	out, err := run(ctx, []string{csmBinaryPath, "firewall", "status"}, nil)
	if err != nil {
		return false, fmt.Errorf("csm firewall status: %w: %s", err, csmOutputForError(out))
	}
	status, err := parseCSMDNSStatus(out)
	if err != nil || (status.state != "ACTIVE" && status.state != "DISABLED") {
		return false, err
	}
	others := maps.Clone(status.in)
	for _, peer := range peers {
		if !status.hasPeer(peer) {
			return false, nil
		}
		delete(others, netip.PrefixFrom(peer, peer.BitLen()))
	}
	if len(others) == 0 {
		return true, nil
	}
	// The fragment on disk lists exactly peers here, so any other source
	// the daemon runs must come from another fragment's rule.
	configured, err := csmConfigured853Sources(ctx, run)
	if err != nil {
		return false, err
	}
	for p := range others {
		if !configured[p] {
			return false, nil
		}
	}
	return true, nil
}

type csmDNSStatus struct {
	state    string
	in       map[netip.Prefix]bool
	outbound map[netip.Addr]bool
}

func (s csmDNSStatus) hasPeer(peer netip.Addr) bool {
	return s.in[netip.PrefixFrom(peer, peer.BitLen())] && s.outbound[peer]
}

func parseCSMDNSStatus(out []byte) (csmDNSStatus, error) {
	status := csmDNSStatus{in: map[netip.Prefix]bool{}, outbound: map[netip.Addr]bool{}}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		text := strings.TrimSpace(scanner.Text())
		if m := csmStatusActiveRE.FindStringSubmatch(text); m != nil {
			status.state = m[1]
		}
		line := csmStatusLabelRE.ReplaceAllString(text, "")
		if m := csmStatusInRE.FindStringSubmatch(line); m != nil && m[1] == strconv.Itoa(csmDNSPort) {
			for _, source := range strings.Split(m[2], ", ") {
				prefix, ok := parseCSMSource(source)
				if !ok {
					return csmDNSStatus{}, nil
				}
				status.in[prefix] = true
			}
			continue
		}
		if m := csmStatusOutRE.FindStringSubmatch(line); m != nil {
			start, _ := strconv.Atoi(m[2])
			end := start
			if m[3] != "" {
				end, _ = strconv.Atoi(m[3])
			}
			prefix, ok := parseCSMSource(m[1])
			if ok && prefix.IsSingleIP() && start <= csmDNSPort && csmDNSPort <= end {
				status.outbound[prefix.Addr()] = true
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return csmDNSStatus{}, err
	}
	return status, nil
}

// csmConfigured853Sources returns the TCP 853 sources of every
// firewall.tcp_in_allow rule in the merged configuration files.
func csmConfigured853Sources(ctx context.Context, run CSMCommandRunner) (map[netip.Prefix]bool, error) {
	out, err := run(ctx, []string{csmBinaryPath, "config", "show", "--json"}, nil)
	if err != nil {
		return nil, fmt.Errorf("csm config show: %w: %s", err, csmOutputForError(out))
	}
	// The runner combines stdout and stderr; warnings precede the document.
	if i := bytes.IndexByte(out, '{'); i > 0 {
		out = out[i:]
	}
	var cfg csmConfigView
	if err := json.NewDecoder(bytes.NewReader(out)).Decode(&cfg); err != nil || cfg.Firewall == nil {
		return nil, errors.New("csm config show: " + csmDNSConfigUnreadable)
	}
	sources := map[netip.Prefix]bool{}
	for _, rule := range cfg.Firewall.TCPInAllow {
		if rule.Port != csmDNSPort {
			continue
		}
		for _, source := range rule.Sources {
			if prefix, ok := parseCSMSource(source); ok {
				sources[prefix] = true
			}
		}
	}
	return sources, nil
}

// csmDNSRollback is the last fragment CSM confirmed, kept beside the
// fragment until an apply finishes. CSM loads only .yaml and .yml files.
type csmDNSRollback struct {
	Present bool   `json:"present"`
	Content []byte `json:"content,omitempty"`
	// Signed means CSM's signed conf.d state may hold other content than
	// Content, so restoring Content needs a rehash and a restart.
	Signed bool `json:"signed"`
}

func csmDNSRollbackPath(path string) string { return path + ".rollback" }

// readCSMDNSRollback returns nil when no apply is pending.
func readCSMDNSRollback(path string) (*csmDNSRollback, error) {
	data, err := os.ReadFile(csmDNSRollbackPath(path)) // #nosec G304 -- agent-managed record beside the fragment
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("csm: read DNS peer rollback record: %w", err)
	}
	var rec csmDNSRollback
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, errors.New("csm: DNS peer rollback record is corrupt; restore the fragment and remove the record by hand")
	}
	if !rec.Present {
		rec.Content = nil
	}
	// The previous write may have renamed the record before its sync failed.
	if err := syncDir(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("csm: persist DNS peer rollback record: %w", err)
	}
	return &rec, nil
}

func writeCSMDNSRollback(path string, rec *csmDNSRollback) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	record := csmDNSRollbackPath(path)
	if err := atomicWrite(record, data, 0600); err != nil {
		return fmt.Errorf("csm: write DNS peer rollback record: %w", err)
	}
	return nil
}

func clearCSMDNSRollback(path string) error {
	record := csmDNSRollbackPath(path)
	if err := os.Remove(record); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("csm: clear DNS peer rollback record: %w", err)
	}
	if err := syncCSMPaths(filepath.Dir(record)); err != nil {
		return fmt.Errorf("csm: sync cleared DNS peer rollback record: %w", err)
	}
	return nil
}

// setCSMDNSFragment durably writes body, or removes the fragment when
// present is false.
func setCSMDNSFragment(path string, present bool, body []byte) error {
	if present {
		if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil { // #nosec G301 -- CSM conf.d
			return fmt.Errorf("csm: mkdir conf.d: %w", err)
		}
		if _, err := writeIfChanged(path, body, csmDNSFragmentMode); err != nil {
			return fmt.Errorf("csm: write DNS peer fragment: %w", err)
		}
		if err := syncCSMPaths(path, filepath.Dir(path)); err != nil {
			return fmt.Errorf("csm: sync DNS peer fragment: %w", err)
		}
		return nil
	}
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("csm: remove DNS peer fragment: %w", err)
	}
	if err := syncCSMPaths(filepath.Dir(path)); err != nil {
		return fmt.Errorf("csm: sync conf.d: %w", err)
	}
	return nil
}

// recoverCSMDNSFragment restores the last confirmed fragment after an apply
// that did not finish. It reports whether CSM must re-sign the fragment; the
// caller then clears the record once CSM restarted on it.
func recoverCSMDNSFragment(path string) (bool, error) {
	rec, err := readCSMDNSRollback(path)
	if err != nil || rec == nil {
		return false, err
	}
	if err := setCSMDNSFragment(path, rec.Present, rec.Content); err != nil {
		return false, err
	}
	if rec.Signed {
		return true, nil
	}
	return false, clearCSMDNSRollback(path)
}

// readCSMRuntimeEnv returns the KEY=value lines CSM's unit loads, which
// csm validate needs. A missing file gives none.
func readCSMRuntimeEnv(path string) ([]string, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- fixed agent-managed CSM environment file
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("csm: read runtime env: %w", err)
	}
	var env []string
	for line := range strings.Lines(string(data)) {
		if line = strings.TrimSpace(line); line != "" && strings.Contains(line, "=") {
			env = append(env, line)
		}
	}
	return env, nil
}

// maxNFTRulesetBytes bounds the live ruleset read; CSM's block sets can hold
// many elements.
const maxNFTRulesetBytes = 32 << 20

// readNFTRuleset returns `nft -j list ruleset`, bounded in time and size.
func readNFTRuleset(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-j", "list", "ruleset")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("nft: %w", err)
	}
	data, readErr := io.ReadAll(io.LimitReader(stdout, maxNFTRulesetBytes+1))
	if len(data) > maxNFTRulesetBytes {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, errors.New("nft ruleset exceeds the read limit")
	}
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("nft -j list ruleset: %w", err)
	}
	if readErr != nil {
		return nil, fmt.Errorf("nft -j list ruleset: %w", readErr)
	}
	return data, nil
}

// parseCSMSource parses a CSM address entry (address or CIDR) as a masked
// prefix. IPv4-mapped forms become IPv4. Names and zones are not sources.
func parseCSMSource(s string) (netip.Prefix, bool) {
	prefix, err := netip.ParsePrefix(s)
	if err != nil {
		addr, addrErr := netip.ParseAddr(s)
		if addrErr != nil || addr.Zone() != "" {
			return netip.Prefix{}, false
		}
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return netip.Prefix{}, false
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	return prefix.Masked(), true
}

// Reasons and warnings VerifyCSMDNSPeers reports. The panel shows them.
const (
	csmDNSConfigUnreadable = "csm config unreadable"
	csmDNSRulesUnreadable  = "csm firewall rules unreadable"
	csmDNSPeerRuleMissing  = "853 peer rule missing"
	csmDNSPeerRuleInactive = "853 peer rule not active"
	csmDNSFirewallDisabled = "csm firewall disabled"
	csmDNSIPv6Unfiltered   = "csm IPv6 filtering off"
	// CSM fills an unset firewall.tcp_in from its defaults, which include 853.
	csmDNSOpenToEveryone = "port 853 open to everyone: set firewall.tcp_in (and tcp6_in if used) explicitly without 853"
	csmDNSAcceptsAnyTCP  = "csm input accepts any TCP"
)

// VerifyCSMDNSPeers checks that CSM admits TCP 853 on this host only from
// peers and lets this host reach them on it. It reads the merged config
// (`csm config show --json`), the daemon's state (`csm firewall status`) and
// the live nftables ruleset from readRules (`nft -j list ruleset`). local
// lists this node's transfer addresses; a family without one cannot be
// reached on 853 and is not checked. Single trusted hosts in infra_ips or the
// allowed set become Warnings; anything else that admits non-peers, missing
// peer rules, and anything unreadable or not understood become Reasons. Peers
// in a family without a local transfer address need no rules. It returns an
// error for a nil runner or reader, invalid peers or local addresses, no
// local transfer addresses, or the caller's context
// ending.
func VerifyCSMDNSPeers(ctx context.Context, peers, local []netip.Addr, run CSMCommandRunner, readRules func(context.Context) ([]byte, error)) (dnscluster.CSMEnforcement, error) {
	if run == nil || readRules == nil {
		return dnscluster.CSMEnforcement{}, errors.New("csm: nil command runner or rules reader")
	}
	addrs, err := csmDNSPeerAddrs(peers)
	if err != nil {
		return dnscluster.CSMEnforcement{}, err
	}
	locals, err := csmDNSPeerAddrs(local)
	if err != nil {
		return dnscluster.CSMEnforcement{}, fmt.Errorf("csm: invalid local transfer address: %w", err)
	}
	if len(locals) == 0 {
		return dnscluster.CSMEnforcement{}, errors.New("csm: no local transfer addresses")
	}
	v := &csmDNSVerifier{peers: addrs}
	for _, addr := range locals {
		addr = addr.Unmap()
		v.local4 = v.local4 || addr.Is4()
		v.local6 = v.local6 || addr.Is6()
	}

	if !CSMSupports(ctx, run, nil, csmTCPInAllowCapability) {
		v.reason("csm " + csmTCPInAllowCapability + " not installed")
	}
	if out, err := run(ctx, []string{csmBinaryPath, "config", "show", "--json"}, nil); err != nil {
		v.reason(csmDNSConfigUnreadable)
	} else {
		v.checkConfig(out)
	}
	if out, err := run(ctx, []string{csmBinaryPath, "firewall", "status"}, nil); err != nil {
		v.reason("csm firewall status unreadable")
	} else {
		v.checkStatus(out)
	}
	var drifted bool
	if data, err := readRules(ctx); err != nil {
		v.reason(csmDNSRulesUnreadable)
	} else {
		drifted = v.checkRuleset(data)
	}
	if err := ctx.Err(); err != nil {
		return dnscluster.CSMEnforcement{}, err
	}
	reasons, warnings := sortedUniqueStrings(v.reasons), sortedUniqueStrings(v.warnings)
	return dnscluster.CSMEnforcement{OK: len(reasons) == 0, Reasons: reasons, Warnings: warnings,
		Drifted: drifted}, nil
}

type csmDNSVerifier struct {
	peers             []netip.Addr
	local4, local6    bool
	reasons, warnings []string
}

func (v *csmDNSVerifier) reason(s string) { v.reasons = append(v.reasons, s) }

func (v *csmDNSVerifier) isPeer(addr netip.Addr) bool { return slices.Contains(v.peers, addr) }

// reachable reports whether this node has a transfer address in addr's family.
func (v *csmDNSVerifier) reachable(addr netip.Addr) bool {
	return addr.Is4() && v.local4 || addr.Is6() && v.local6
}

// trusted reports addresses CSM accepts on every port: a single host is a
// warning, a wider range blocks.
func (v *csmDNSVerifier) trusted(label string, r addrRange) {
	switch {
	case !v.reachable(r.lo) || r.single() && v.isPeer(r.lo):
	case r.single():
		v.warnings = append(v.warnings, fmt.Sprintf("%s %s admits 853", label, r))
	default:
		v.reason(fmt.Sprintf("%s %s admits 853 from non-peers", label, r))
	}
}

// nonPeer reports a 853 rule for a source that is not a peer.
func (v *csmDNSVerifier) nonPeer(label string, r addrRange) {
	if v.reachable(r.lo) && (!r.single() || !v.isPeer(r.lo)) {
		v.reason(fmt.Sprintf("%s %s admits 853 from non-peers", label, r))
	}
}

// csmConfigView is the part of `csm config show --json` the check reads.
type csmConfigView struct {
	InfraIPs []string `json:"infra_ips"`
	Firewall *struct {
		Enabled         *bool    `json:"enabled"`
		IPv6            *bool    `json:"ipv6"`
		TCPIn           []int    `json:"tcp_in"`
		TCP6In          []int    `json:"tcp6_in"`
		PassiveFTPStart int      `json:"passive_ftp_start"`
		PassiveFTPEnd   int      `json:"passive_ftp_end"`
		InfraIPs        []string `json:"infra_ips"`
		TCPInAllow      []struct {
			Port    int      `json:"port"`
			Sources []string `json:"sources"`
		} `json:"tcp_in_allow"`
		TCPOutAllow []csmOutAllowView `json:"tcp_out_allow"`
	} `json:"firewall"`
}

type csmOutAllowView struct {
	Dst       string `json:"dst"`
	PortStart int    `json:"port_start"`
	PortEnd   int    `json:"port_end"`
}

func (v *csmDNSVerifier) checkConfig(out []byte) {
	// The runner combines stdout and stderr; warnings precede the document.
	if i := bytes.IndexByte(out, '{'); i > 0 {
		out = out[i:]
	}
	var cfg csmConfigView
	if err := json.NewDecoder(bytes.NewReader(out)).Decode(&cfg); err != nil ||
		cfg.Firewall == nil || cfg.Firewall.Enabled == nil || cfg.Firewall.IPv6 == nil {
		v.reason(csmDNSConfigUnreadable)
		return
	}
	fw := cfg.Firewall
	if !*fw.Enabled {
		v.reason(csmDNSFirewallDisabled)
	}
	if !*fw.IPv6 && v.local6 {
		v.reason(csmDNSIPv6Unfiltered)
	}
	tcp6 := fw.TCP6In
	if len(tcp6) == 0 {
		tcp6 = fw.TCPIn
	}
	if v.local4 && slices.Contains(fw.TCPIn, csmDNSPort) || v.local6 && slices.Contains(tcp6, csmDNSPort) ||
		fw.PassiveFTPStart > 0 && fw.PassiveFTPStart <= csmDNSPort && csmDNSPort <= fw.PassiveFTPEnd {
		v.reason(csmDNSOpenToEveryone)
	}
	for _, entry := range slices.Concat(cfg.InfraIPs, fw.InfraIPs) {
		// A host name is resolved by CSM into the live sets checked later.
		if prefix, ok := parseCSMSource(entry); ok {
			v.trusted("infra_ips", prefixRange(prefix))
		}
	}

	admitted := map[netip.Addr]bool{}
	for _, rule := range fw.TCPInAllow {
		if rule.Port != csmDNSPort {
			continue
		}
		for _, source := range rule.Sources {
			// CSM renders nothing for an unparseable source.
			prefix, ok := parseCSMSource(source)
			if !ok {
				continue
			}
			if r := prefixRange(prefix); r.single() && v.isPeer(r.lo) {
				admitted[r.lo] = true
			} else {
				v.nonPeer("tcp_in_allow", r)
			}
		}
	}
	for _, peer := range v.peers {
		if !v.reachable(peer) {
			continue
		}
		reaches := slices.ContainsFunc(fw.TCPOutAllow, func(rule csmOutAllowView) bool {
			prefix, ok := parseCSMSource(rule.Dst)
			return ok && prefix.Contains(peer) && rule.PortStart <= csmDNSPort && csmDNSPort <= rule.PortEnd
		})
		if !admitted[peer] || !reaches {
			v.reason(csmDNSPeerRuleMissing)
		}
	}
}

func (v *csmDNSVerifier) checkStatus(out []byte) {
	status, err := parseCSMDNSStatus(out)
	switch {
	case err != nil || status.state == "":
		v.reason("csm firewall status unreadable")
	case status.state != "ACTIVE":
		v.reason(csmDNSFirewallDisabled)
	default:
		for _, peer := range v.peers {
			if v.reachable(peer) && !status.hasPeer(peer) {
				v.reason(csmDNSPeerRuleInactive)
				return
			}
		}
	}
}

// nftItem is one entry of `nft -j list ruleset`; only CSM's table is read.
type nftItem struct {
	Table *struct {
		Family string `json:"family"`
		Name   string `json:"name"`
	} `json:"table"`
	Chain *struct {
		Family string `json:"family"`
		Table  string `json:"table"`
		Name   string `json:"name"`
		Hook   string `json:"hook"`
		Policy string `json:"policy"`
	} `json:"chain"`
	Set *struct {
		Family string            `json:"family"`
		Table  string            `json:"table"`
		Name   string            `json:"name"`
		Elem   []json.RawMessage `json:"elem"`
	} `json:"set"`
	Rule *struct {
		Family string                       `json:"family"`
		Table  string                       `json:"table"`
		Chain  string                       `json:"chain"`
		Expr   []map[string]json.RawMessage `json:"expr"`
	} `json:"rule"`
}

func isCSMTable(family, table string) bool { return family == "inet" && table == "csm" }

// checkRuleset reports drift only when missing live rules are the sole failure.
func (v *csmDNSVerifier) checkRuleset(data []byte) bool {
	var doc struct {
		Nftables []nftItem `json:"nftables"`
	}
	if err := json.Unmarshal(data, &doc); err != nil || doc.Nftables == nil {
		v.reason(csmDNSRulesUnreadable)
		return false
	}
	var (
		table, haveInput bool
		inHook, inDrop   bool
		outFiltered      bool
		input, output    []nftRule
		sets             = map[string][]json.RawMessage{}
	)
	for _, item := range doc.Nftables {
		switch {
		case item.Table != nil && isCSMTable(item.Table.Family, item.Table.Name):
			table = true
		case item.Chain != nil && isCSMTable(item.Chain.Family, item.Chain.Table):
			c := item.Chain
			switch c.Name {
			case "input":
				haveInput = true
				inHook, inDrop = c.Hook == "input", c.Policy == "drop"
			case "output":
				outFiltered = c.Hook == "output" && c.Policy != "accept"
			}
		case item.Set != nil && isCSMTable(item.Set.Family, item.Set.Table):
			sets[item.Set.Name] = item.Set.Elem
		case item.Rule != nil && isCSMTable(item.Rule.Family, item.Rule.Table):
			switch item.Rule.Chain {
			case "input":
				input = append(input, parseNFTRule(item.Rule.Expr, "saddr"))
			case "output":
				output = append(output, parseNFTRule(item.Rule.Expr, "daddr"))
			}
		}
	}
	if !table || !haveInput {
		eligible := len(v.reasons) == 0 && slices.ContainsFunc(v.peers, v.reachable)
		v.reason("csm firewall rules not loaded")
		return eligible
	}
	if !inHook || !inDrop {
		v.reason(csmDNSAcceptsAnyTCP)
	}
	for _, rule := range input {
		v.checkInputRule(rule, sets)
	}
	eligible := len(v.reasons) == 0
	missing := false
	for _, peer := range v.peers {
		if !v.reachable(peer) {
			continue
		}
		inbound := nftPeerAccess(input, peer, sets, true, false)
		outbound := nftPeerAccess(output, peer, sets, false, !outFiltered)
		if inbound != peerAllowed || outbound != peerAllowed {
			v.reason(csmDNSPeerRuleInactive)
			missing = missing || inbound == peerMissing || outbound == peerMissing
			eligible = eligible && inbound != peerBlocked && outbound != peerBlocked
		}
	}
	return eligible && missing
}

// checkInputRule reports what an input rule admits on TCP 853. Matches the
// parser does not model are ignored, which can only widen what the rule
// admits, so an unknown shape blocks instead of passing.
func (v *csmDNSVerifier) checkInputRule(r nftRule, sets map[string][]json.RawMessage) {
	// Unknown statements can rewrite headers, invalidating parsed matches.
	if r.verdict == "unsupported" {
		v.reason("unsupported csm input rule")
		return
	}
	switch r.verdict {
	case "accept", "jump", "goto", "queue":
	default:
		return
	}
	if r.loopback || r.established || r.otherProto ||
		r.family == "ipv4" && !v.local4 || r.family == "ipv6" && !v.local6 ||
		r.ports != nil && !portsCover(r.ports, csmDNSPort) {
		return
	}
	if r.verdict != "accept" {
		v.reason("unsupported csm input rule")
		return
	}
	if r.addrs == nil {
		switch {
		case r.ports != nil:
			v.reason(csmDNSOpenToEveryone)
		case r.family == "ipv6" && !r.tcp:
			v.reason(csmDNSIPv6Unfiltered)
		default:
			v.reason(csmDNSAcceptsAnyTCP)
		}
		return
	}
	for _, a := range r.addrs {
		if a.set == "" {
			v.nonPeer("firewall rule", a.addrRange)
			continue
		}
		elems, ok := sets[a.set]
		if !ok {
			v.reason(csmDNSRulesUnreadable)
			continue
		}
		label := strings.TrimSuffix(a.set, "6")
		for _, raw := range elems {
			r, ok := parseNFTElem(raw)
			if !ok {
				v.reason(csmDNSRulesUnreadable)
				continue
			}
			if a.set == "infra_ips" || a.set == "infra_ips6" || a.set == "allowed_ips" || a.set == "allowed_ips6" {
				v.trusted(label, r)
			} else {
				v.nonPeer("firewall rule", r)
			}
		}
	}
}

// addrRange is an inclusive address range in one family.
type addrRange struct{ lo, hi netip.Addr }

func (r addrRange) single() bool { return r.lo == r.hi }

func (r addrRange) contains(addr netip.Addr) bool {
	return r.lo.Compare(addr) <= 0 && addr.Compare(r.hi) <= 0 && r.lo.BitLen() == addr.BitLen()
}

func (r addrRange) String() string {
	if r.single() {
		return r.lo.String()
	}
	if prefix, ok := rangePrefix(r); ok {
		return prefix.String()
	}
	return r.lo.String() + "-" + r.hi.String()
}

func prefixRange(p netip.Prefix) addrRange {
	b := p.Masked().Addr().AsSlice()
	lo, _ := netip.AddrFromSlice(b)
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	hi, _ := netip.AddrFromSlice(b)
	return addrRange{lo: lo, hi: hi}
}

// rangePrefix returns the prefix that spans exactly r, if one does.
func rangePrefix(r addrRange) (netip.Prefix, bool) {
	for bits := r.lo.BitLen(); bits >= 0; bits-- {
		p := netip.PrefixFrom(r.lo, bits)
		if p.Masked().Addr() != r.lo {
			break
		}
		if prefixRange(p).hi == r.hi {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

type portRange struct{ lo, hi int }

func portsCover(ports []portRange, port int) bool {
	return slices.ContainsFunc(ports, func(r portRange) bool { return r.lo <= port && port <= r.hi })
}

// nftAddr is a literal address range or a named set reference.
type nftAddr struct {
	addrRange
	set string
}

// nftRule is what one rule matches, as far as the check needs.
type nftRule struct {
	verdict     string
	family      string // "", "ipv4" or "ipv6"
	tcp         bool
	otherProto  bool        // matches only a protocol other than TCP
	ports       []portRange // destination ports; nil matches any
	addrs       []nftAddr   // source (input) or destination (output); nil matches any
	loopback    bool
	established bool // only established, related or invalid traffic
	unknown     bool // a match the parser does not model
}

func (r nftRule) isPeerRule(peer netip.Addr) bool {
	return r.verdict == "accept" && !r.unknown && !r.loopback && !r.established && !r.otherProto && r.tcp &&
		(r.family != "ipv4" || peer.Is4()) && (r.family != "ipv6" || peer.Is6()) &&
		slices.Equal(r.ports, []portRange{{csmDNSPort, csmDNSPort}}) &&
		slices.ContainsFunc(r.addrs, func(a nftAddr) bool { return a.set == "" && a.single() && a.lo == peer })
}

func (r nftRule) admitsOutbound(peer netip.Addr, sets map[string][]json.RawMessage) bool {
	if r.verdict != "accept" || r.unknown || r.loopback || r.established || r.otherProto ||
		r.family == "ipv4" && !peer.Is4() || r.family == "ipv6" && !peer.Is6() ||
		r.ports != nil && !portsCover(r.ports, csmDNSPort) {
		return false
	}
	return r.addrs == nil || slices.ContainsFunc(r.addrs, func(a nftAddr) bool {
		if a.set == "" {
			return a.contains(peer)
		}
		return slices.ContainsFunc(sets[a.set], func(raw json.RawMessage) bool {
			r, ok := parseNFTElem(raw)
			return ok && r.contains(peer)
		})
	})
}

type peerAccess int

const (
	peerMissing peerAccess = iota
	peerAllowed
	peerBlocked
)

// Continue past a matching drop to distinguish a shadowed allow from a missing one.
func nftPeerAccess(rules []nftRule, peer netip.Addr, sets map[string][]json.RawMessage, inbound, defaultAccept bool) peerAccess {
	blocked := false
	for _, r := range rules {
		if r.verdict == "unsupported" {
			return peerBlocked
		}
		if !r.mayMatchPeer(peer, sets) {
			continue
		}
		switch r.verdict {
		case "accept":
			if inbound && r.isPeerRule(peer) || !inbound && r.admitsOutbound(peer, sets) {
				if blocked {
					return peerBlocked
				}
				return peerAllowed
			}
		case "", "continue":
		default:
			blocked = true
		}
	}
	if defaultAccept {
		if blocked {
			return peerBlocked
		}
		return peerAllowed
	}
	return peerMissing
}

func (r nftRule) mayMatchPeer(peer netip.Addr, sets map[string][]json.RawMessage) bool {
	if r.loopback || r.established || r.otherProto ||
		r.family == "ipv4" && !peer.Is4() || r.family == "ipv6" && !peer.Is6() ||
		r.ports != nil && !portsCover(r.ports, csmDNSPort) {
		return false
	}
	return r.addrs == nil || slices.ContainsFunc(r.addrs, func(a nftAddr) bool {
		if a.set == "" {
			return a.contains(peer)
		}
		elems, ok := sets[a.set]
		if !ok {
			return true
		}
		return slices.ContainsFunc(elems, func(raw json.RawMessage) bool {
			r, ok := parseNFTElem(raw)
			return !ok || r.contains(peer)
		})
	})
}

// nftMatchLeft is the left side of a match statement.
type nftMatchLeft struct {
	Meta *struct {
		Key string `json:"key"`
	} `json:"meta"`
	Payload *struct {
		Protocol string `json:"protocol"`
		Field    string `json:"field"`
	} `json:"payload"`
	CT *struct {
		Key string `json:"key"`
	} `json:"ct"`
}

func parseNFTRule(exprs []map[string]json.RawMessage, addrField string) nftRule {
	var r nftRule
	for _, stmt := range exprs {
		for key, raw := range stmt {
			switch key {
			case "match":
				r.parseMatch(raw, addrField)
			case "accept", "drop", "reject", "return", "jump", "goto", "queue", "continue":
				if r.verdict == "" {
					r.verdict = key
				}
			case "counter", "log":
				// Observational statements do not restrict admission.
			case "limit", "set":
				// These may narrow admission, so they cannot prove reachability.
				r.unknown = true
			default:
				r.unknown = true
				// An unmodeled statement can select a verdict (e.g. vmap).
				r.verdict = "unsupported"
			}
		}
	}
	return r
}

func (r *nftRule) parseMatch(raw json.RawMessage, addrField string) {
	var m struct {
		Op    string          `json:"op"`
		Left  nftMatchLeft    `json:"left"`
		Right json.RawMessage `json:"right"`
	}
	var right any
	if json.Unmarshal(raw, &m) != nil || json.Unmarshal(m.Right, &right) != nil {
		r.unknown = true
		return
	}
	equal := m.Op == "==" || m.Op == "in"
	switch {
	case m.Left.Meta != nil:
		switch key := m.Left.Meta.Key; {
		case (key == "iifname" || key == "oifname") && m.Op == "==" && right == "lo":
			r.loopback = true
		case key == "nfproto" && m.Op == "==" && (right == "ipv4" || right == "ipv6"):
			r.matchFamily(right.(string))
		case key == "l4proto" && equal:
			r.matchProto(right)
		default:
			r.unknown = true
		}
	case m.Left.CT != nil:
		if m.Left.CT.Key != "state" || !equal {
			r.unknown = true
			return
		}
		states := nftValues(right)
		known := len(states) > 0
		for _, state := range states {
			if state != "established" && state != "related" && state != "invalid" {
				known = false
			}
		}
		r.established = r.established || known
		if !known {
			r.unknown = true
		}
	case m.Left.Payload != nil:
		r.matchPayload(m.Left.Payload.Protocol, m.Left.Payload.Field, m.Op, right, addrField)
	default:
		r.unknown = true
	}
}

func (r *nftRule) matchFamily(family string) {
	if r.family != "" && r.family != family {
		r.unknown = true
		return
	}
	r.family = family
}

func (r *nftRule) matchPayload(protocol, field, op string, right any, addrField string) {
	equal := op == "==" || op == "in"
	switch protocol {
	case "ip", "ip6":
		switch {
		case field == addrField && equal:
			r.matchFamily(map[string]string{"ip": "ipv4", "ip6": "ipv6"}[protocol])
			r.matchAddrs(right)
		case (field == "protocol" || field == "nexthdr") && equal:
			if protocol == "ip6" && field == "nexthdr" {
				r.matchFamily("ipv6")
				// The immediate next header is not necessarily the transport:
				// routing, fragment and authentication headers can carry TCP.
				for _, value := range nftValues(right) {
					if value != "tcp" && value != float64(6) && value != "udp" && value != float64(17) &&
						value != "icmpv6" && value != "ipv6-icmp" && value != float64(58) {
						r.unknown = true
						return
					}
				}
			}
			r.matchProto(right)
		default:
			r.unknown = true
		}
	case "tcp", "th":
		r.tcp = r.tcp || protocol == "tcp"
		if field != "dport" {
			r.unknown = true
			return
		}
		r.matchPorts(op, right)
	case "udp", "udplite", "sctp", "dccp", "icmp", "icmpv6", "igmp", "esp", "ah":
		r.otherProto = true
	default:
		r.unknown = true
	}
}

// nftValues flattens a single value, a list or an anonymous set.
func nftValues(v any) []any {
	switch t := v.(type) {
	case []any:
		return t
	case map[string]any:
		if set, ok := t["set"].([]any); ok {
			return set
		}
	}
	return []any{v}
}

func (r *nftRule) matchProto(right any) {
	if slices.ContainsFunc(nftValues(right), func(v any) bool { return v == "tcp" || v == float64(6) }) {
		r.tcp = true
		return
	}
	for _, v := range nftValues(right) {
		switch value := v.(type) {
		case float64:
			if value >= 0 && value <= 255 && value == float64(int(value)) {
				continue
			}
		case string:
			switch value {
			case "udp", "udplite", "sctp", "dccp", "icmp", "icmpv6", "ipv6-icmp", "igmp", "esp", "ah", "vrrp":
				continue
			}
		}
		r.unknown = true
		return
	}
	r.otherProto = true
}

func (r *nftRule) matchPorts(op string, right any) {
	var allowed []portRange
	switch n, isNum := right.(float64); {
	case op == "==" || op == "in":
		for _, v := range nftValues(right) {
			pr, ok := nftPortRange(v)
			if !ok {
				r.unknown = true
				return
			}
			allowed = append(allowed, pr)
		}
	case isNum && op == ">=":
		allowed = []portRange{{int(n), 65535}}
	case isNum && op == ">":
		allowed = []portRange{{int(n) + 1, 65535}}
	case isNum && op == "<=":
		allowed = []portRange{{0, int(n)}}
	case isNum && op == "<":
		allowed = []portRange{{0, int(n) - 1}}
	default:
		r.unknown = true
		return
	}
	if r.ports == nil {
		r.ports = allowed
		return
	}
	var both []portRange
	for _, a := range r.ports {
		for _, b := range allowed {
			if lo, hi := max(a.lo, b.lo), min(a.hi, b.hi); lo <= hi {
				both = append(both, portRange{lo, hi})
			}
		}
	}
	r.ports = both
	if both == nil {
		r.ports = []portRange{} // matches no port
	}
}

func nftPortRange(v any) (portRange, bool) {
	switch t := v.(type) {
	case float64:
		return portRange{int(t), int(t)}, true
	case map[string]any:
		if bounds, ok := t["range"].([]any); ok && len(bounds) == 2 {
			lo, okLo := bounds[0].(float64)
			hi, okHi := bounds[1].(float64)
			return portRange{int(lo), int(hi)}, okLo && okHi
		}
	}
	return portRange{}, false
}

func (r *nftRule) matchAddrs(right any) {
	if r.addrs != nil {
		// Keeping the first condition overestimates the sources admitted,
		// but cannot prove that a peer satisfies the intersection.
		r.unknown = true
		return
	}
	var addrs []nftAddr
	for _, v := range nftValues(right) {
		if name, ok := v.(string); ok && strings.HasPrefix(name, "@") {
			addrs = append(addrs, nftAddr{set: strings.TrimPrefix(name, "@")})
			continue
		}
		ar, ok := nftAddrRange(v)
		if !ok {
			r.unknown = true
			return
		}
		addrs = append(addrs, nftAddr{addrRange: ar})
	}
	r.addrs = addrs
}

// parseNFTElem reads one set element: an address, prefix or range, possibly
// wrapped with a timeout.
func parseNFTElem(raw json.RawMessage) (addrRange, bool) {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return addrRange{}, false
	}
	return nftAddrRange(v)
}

func nftAddrRange(v any) (addrRange, bool) {
	switch t := v.(type) {
	case string:
		addr, err := netip.ParseAddr(t)
		if err != nil || addr.Zone() != "" {
			return addrRange{}, false
		}
		addr = addr.Unmap()
		return addrRange{addr, addr}, true
	case map[string]any:
		if elem, ok := t["elem"].(map[string]any); ok {
			return nftAddrRange(elem["val"])
		}
		if p, ok := t["prefix"].(map[string]any); ok {
			addr, okAddr := p["addr"].(string)
			bits, okLen := p["len"].(float64)
			if !okAddr || !okLen {
				return addrRange{}, false
			}
			prefix, err := netip.ParsePrefix(addr + "/" + strconv.Itoa(int(bits)))
			if err != nil {
				return addrRange{}, false
			}
			return prefixRange(prefix), true
		}
		if bounds, ok := t["range"].([]any); ok && len(bounds) == 2 {
			lo, okLo := nftAddrRange(bounds[0])
			hi, okHi := nftAddrRange(bounds[1])
			if !okLo || !okHi || !lo.single() || !hi.single() ||
				lo.lo.BitLen() != hi.lo.BitLen() || hi.lo.Less(lo.lo) {
				return addrRange{}, false
			}
			return addrRange{lo.lo, hi.lo}, true
		}
	}
	return addrRange{}, false
}

func sortedUniqueStrings(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	slices.Sort(s)
	return slices.Compact(s)
}
