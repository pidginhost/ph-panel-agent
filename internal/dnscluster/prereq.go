package dnscluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"regexp"
	"strconv"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// ErrIdentityNotKnotOwned means the transfer key exists but knot does not own
// it, so knotd cannot load it until host bootstrap hands it over.
var ErrIdentityNotKnotOwned = errors.New("transfer identity not owned by knot")

// Missing reasons for CSM firewall state. They are enforcement, which an
// apply verifies and repairs, so they never block one.
const (
	missingFirewallUnreadable = "csm firewall settings unreadable"
	missingFirewallDisabled   = "csm firewall not enabled"
)

// csmTCPInAllowCapability is the CSM capability for per-port source rules,
// required on every publisher and primary.
const csmTCPInAllowCapability = "firewall.tcp_in_allow.v1"

// Prerequisites is what this node has for DNS clustering. Missing lists the
// unmet requirements in a stable order; empty means all are met. CSM
// values are the configured intent; enforcement is verified on apply.
type Prerequisites struct {
	KnotVersion       string
	KnotTLS           bool
	CSMTCPInAllow     bool
	CSMFirewallActive bool
	CSMIPv6Filtering  bool
	Pin               []byte
	Missing           []string
	// Pending means no probe has completed since the agent started and one
	// is still running: nothing is known to be missing yet.
	Pending bool
}

// CommandRunner runs a csm subcommand; argv excludes the csm binary.
type CommandRunner func(ctx context.Context, argv, extraEnv []string) ([]byte, error)

var knotVersionRE = regexp.MustCompile(`\d+\.\d+(?:\.\d+)*`)

// CheckPrerequisites probes Knot and nft through run, CSM through csmRun and
// the transfer identity through readPin. Failures are reported in Missing, never
// returned: they must not stop the heartbeat.
func CheckPrerequisites(ctx context.Context, run platform.Executor, csmRun CommandRunner, readPin func() ([]byte, error)) Prerequisites {
	var p Prerequisites
	if out, ok := runOK(ctx, run, "--version"); ok {
		p.KnotVersion = knotVersionRE.FindString(firstLine(out))
	}
	if !KnotVersionAtLeast(p.KnotVersion, 3, 4) {
		p.Missing = append(p.Missing, "knot >= 3.4 required")
	} else {
		// GnuTLS is what XFR-over-TLS needs. The DoQ line reports QUIC only.
		out, ok := runOK(ctx, run, "-VV")
		p.KnotTLS = ok && hasLinePrefix(out, "GnuTLS:")
		if !p.KnotTLS {
			p.Missing = append(p.Missing, "knot built without TLS")
		}
	}

	caps, err := csmRun(ctx, []string{"capabilities"}, nil)
	p.CSMTCPInAllow = err == nil && hasLine(string(caps), csmTCPInAllowCapability)
	if !p.CSMTCPInAllow {
		p.Missing = append(p.Missing, "csm "+csmTCPInAllowCapability+" not installed")
	}
	if err == nil {
		switch enabled, ipv6, ok := csmFirewall(ctx, csmRun); {
		case !ok:
			p.Missing = append(p.Missing, missingFirewallUnreadable)
		case !enabled:
			p.Missing = append(p.Missing, missingFirewallDisabled)
		default:
			p.CSMFirewallActive, p.CSMIPv6Filtering = true, ipv6
		}
	}

	// The 853 enforcement check reads the live ruleset with nft.
	if res, err := run.Run(ctx, "nft", "--version"); err != nil || res.ExitCode != 0 {
		p.Missing = append(p.Missing, "nftables not installed: nft is needed to verify the 853 firewall rules")
	}

	pin, err := readPin()
	switch {
	case err == nil && len(pin) == 32:
		p.Pin = pin
	case errors.Is(err, fs.ErrNotExist):
		p.Missing = append(p.Missing, "no transfer identity")
	case errors.Is(err, ErrIdentityNotKnotOwned):
		p.Missing = append(p.Missing, ErrIdentityNotKnotOwned.Error())
	default:
		p.Missing = append(p.Missing, "transfer identity unreadable")
	}
	return p
}

var versionRE = regexp.MustCompile(`^(\d+)\.(\d+)(?:\.\d+)*$`)

// KnotVersionAtLeast reports whether the dotted version v is major.minor or
// newer. Anything that is not a plain dotted version is false.
func KnotVersionAtLeast(v string, major, minor int) bool {
	m := versionRE.FindStringSubmatch(v)
	if m == nil {
		return false
	}
	gotMajor, err1 := strconv.Atoi(m[1])
	gotMinor, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil {
		return false
	}
	return gotMajor > major || gotMajor == major && gotMinor >= minor
}

func runOK(ctx context.Context, run platform.Executor, args ...string) (string, bool) {
	res, err := run.Run(ctx, "knotd", args...)
	return res.Stdout, err == nil && res.ExitCode == 0
}

// csmFirewall reads only firewall.enabled and firewall.ipv6 from
// `csm config show --json`; the rest of the configuration is never kept.
func csmFirewall(ctx context.Context, csmRun CommandRunner) (enabled, ipv6, ok bool) {
	out, err := csmRun(ctx, []string{"config", "show", "--json"}, nil)
	if err != nil {
		return false, false, false
	}
	// The runner combines stdout and stderr; warnings precede the document.
	if i := bytes.IndexByte(out, '{'); i > 0 {
		out = out[i:]
	}
	var cfg struct {
		Firewall *struct {
			Enabled *bool `json:"enabled"`
			IPv6    *bool `json:"ipv6"`
		} `json:"firewall"`
	}
	if err := json.NewDecoder(bytes.NewReader(out)).Decode(&cfg); err != nil ||
		cfg.Firewall == nil || cfg.Firewall.Enabled == nil || cfg.Firewall.IPv6 == nil {
		return false, false, false
	}
	return *cfg.Firewall.Enabled, *cfg.Firewall.IPv6, true
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}

func hasLine(out, want string) bool {
	for line := range strings.Lines(out) {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}

func hasLinePrefix(out, prefix string) bool {
	for line := range strings.Lines(out) {
		if strings.HasPrefix(strings.TrimSpace(line), prefix) {
			return true
		}
	}
	return false
}
