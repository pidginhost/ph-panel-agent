package dnscluster_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

func TestKnotVersionAtLeast(t *testing.T) {
	tests := []struct {
		version string
		want    bool
	}{
		{"3.3.9", false},
		{"3.4.0", true},
		{"3.4.6", true},
		{"3.5.1", true},
		{"3.10.0", true},
		{"4.0.0", true},
		{"2.9.9", false},
		{"3.4", true},
		{"", false},
		{"garbage", false},
		{"3", false},
		{"3.x.1", false},
		{"+3.4.0", false},
		{"3.4.0-rc1", false},
	}
	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			assert.Equal(t, tt.want, dnscluster.KnotVersionAtLeast(tt.version, 3, 4))
		})
	}
}

// Real knotd output: Knot 3.4.6 (Debian 13) and 3.5.10 (CZ.NIC packages).
const (
	knotVV346 = "knotd, Knot DNS 3.4.6\n\n" +
		"    GnuTLS:   -lgnutls  -I/usr/include/p11-kit-1 \n" +
		"    DoQ support:            yes\n"
	knotVV3510 = "knotd, Knot DNS 3.5.10\n\n" +
		"    GnuTLS:   -lgnutls  -I/usr/include/p11-kit-1 \n" +
		"    DoQ support:            embedded\n"
	// A build without GnuTLS still reports DoQ; that line must not count.
	knotVVNoTLS = "knotd, Knot DNS 3.4.6\n\n" +
		"    DoQ support:            yes\n"

	csmCapsGood = "confd.rehash.fragment.v1\nfirewall.protocol_allow.v1\nfirewall.tcp_in_allow.v1\n"
	csmConfig   = `{
  "firewall": {
    "enabled": %t,
    "ipv6": %t,
    "tcp_in": [22, 80, 443]
  },
  "webui": {"auth_token": "[REDACTED]"}
}
`
)

type prereqFixture struct {
	knotVersion string // knotd --version stdout
	knotVV      string // knotd -VV stdout
	knotErr     error
	caps        string
	capsErr     error
	config      string
	configErr   error
	pin         []byte
	pinErr      error
	nftErr      error // nft --version
	nftExit     int
}

func goodFixture() prereqFixture {
	return prereqFixture{
		knotVersion: "knotd (Knot DNS), version 3.4.6\n",
		knotVV:      knotVV346,
		caps:        csmCapsGood,
		config:      fmt.Sprintf(csmConfig, true, true),
		pin:         bytes.Repeat([]byte{0xab}, 32),
	}
}

func (f prereqFixture) check(t *testing.T) (dnscluster.Prerequisites, *platform.MockExecutor, *[][]string) {
	t.Helper()
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotd", func(args []string) (platform.CmdResult, error) {
		if f.knotErr != nil {
			return platform.CmdResult{}, f.knotErr
		}
		switch {
		case slices.Equal(args, []string{"--version"}):
			return platform.CmdResult{Stdout: f.knotVersion}, nil
		case slices.Equal(args, []string{"-VV"}):
			return platform.CmdResult{Stdout: f.knotVV}, nil
		}
		return platform.CmdResult{ExitCode: 1}, nil
	})
	exec.RegisterFunc("nft", func(args []string) (platform.CmdResult, error) {
		if !slices.Equal(args, []string{"--version"}) {
			return platform.CmdResult{ExitCode: 1}, nil
		}
		return platform.CmdResult{Stdout: "nftables v1.1.3 (Commodore Bullmoose #4)\n", ExitCode: f.nftExit}, f.nftErr
	})
	var csmCalls [][]string
	csm := func(_ context.Context, argv, env []string) ([]byte, error) {
		csmCalls = append(csmCalls, argv)
		assert.Empty(t, env)
		switch {
		case slices.Equal(argv, []string{"capabilities"}):
			return []byte(f.caps), f.capsErr
		case slices.Equal(argv, []string{"config", "show", "--json"}):
			return []byte(f.config), f.configErr
		}
		return nil, errors.New("unexpected csm command")
	}
	p := dnscluster.CheckPrerequisites(context.Background(), exec, csm, func() ([]byte, error) { return f.pin, f.pinErr })
	return p, exec, &csmCalls
}

func TestCheckPrerequisitesAllGood(t *testing.T) {
	for name, vv := range map[string]string{"3.4": knotVV346, "3.5": knotVV3510} {
		t.Run(name, func(t *testing.T) {
			f := goodFixture()
			f.knotVV = vv
			if name == "3.5" {
				f.knotVersion = "knotd (Knot DNS), version 3.5.10\n"
			}
			p, _, _ := f.check(t)
			assert.Empty(t, p.Missing)
			assert.True(t, p.KnotTLS)
			assert.True(t, p.CSMTCPInAllow)
			assert.True(t, p.CSMFirewallActive)
			assert.True(t, p.CSMIPv6Filtering)
			assert.Equal(t, bytes.Repeat([]byte{0xab}, 32), p.Pin)
			if name == "3.5" {
				assert.Equal(t, "3.5.10", p.KnotVersion)
			} else {
				assert.Equal(t, "3.4.6", p.KnotVersion)
			}
		})
	}
}

func TestCheckPrerequisitesMissing(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*prereqFixture)
		want   []string
		check  func(*testing.T, dnscluster.Prerequisites)
	}{
		{
			name:   "knot 3.3",
			mutate: func(f *prereqFixture) { f.knotVersion = "knotd (Knot DNS), version 3.3.9\n" },
			want:   []string{"knot >= 3.4 required"},
			check: func(t *testing.T, p dnscluster.Prerequisites) {
				assert.Equal(t, "3.3.9", p.KnotVersion)
				assert.False(t, p.KnotTLS)
			},
		},
		{
			name:   "knotd not installed",
			mutate: func(f *prereqFixture) { f.knotErr = errors.New("exec: knotd: not found") },
			want:   []string{"knot >= 3.4 required"},
		},
		{
			name:   "no GnuTLS line",
			mutate: func(f *prereqFixture) { f.knotVV = knotVVNoTLS },
			want:   []string{"knot built without TLS"},
			check:  func(t *testing.T, p dnscluster.Prerequisites) { assert.False(t, p.KnotTLS) },
		},
		{
			name:   "csm lacks tcp_in_allow",
			mutate: func(f *prereqFixture) { f.caps = "confd.rehash.fragment.v1\nfirewall.protocol_allow.v1\n" },
			want:   []string{"csm firewall.tcp_in_allow.v1 not installed"},
			check:  func(t *testing.T, p dnscluster.Prerequisites) { assert.False(t, p.CSMTCPInAllow) },
		},
		{
			name: "csm not installed",
			mutate: func(f *prereqFixture) {
				f.capsErr = errors.New("exec: /opt/csm/csm: not found")
				f.configErr = errors.New("exec: /opt/csm/csm: not found")
			},
			want: []string{"csm firewall.tcp_in_allow.v1 not installed"},
		},
		{
			name:   "csm firewall disabled",
			mutate: func(f *prereqFixture) { f.config = fmt.Sprintf(csmConfig, false, true) },
			want:   []string{"csm firewall not enabled"},
			check: func(t *testing.T, p dnscluster.Prerequisites) {
				assert.False(t, p.CSMFirewallActive)
				assert.False(t, p.CSMIPv6Filtering, "a disabled firewall filters nothing")
			},
		},
		{
			name:   "csm ipv6 off is reported, not missing",
			mutate: func(f *prereqFixture) { f.config = fmt.Sprintf(csmConfig, true, false) },
			want:   nil,
			check: func(t *testing.T, p dnscluster.Prerequisites) {
				assert.True(t, p.CSMFirewallActive)
				assert.False(t, p.CSMIPv6Filtering)
			},
		},
		{
			name:   "csm config unreadable",
			mutate: func(f *prereqFixture) { f.config = "Error loading config: open /etc/csm/csm.yaml: permission denied\n" },
			want:   []string{"csm firewall settings unreadable"},
		},
		{
			name: "csm config show fails",
			mutate: func(f *prereqFixture) {
				f.config = fmt.Sprintf(csmConfig, true, true)
				f.configErr = errors.New("exit status 1")
			},
			want: []string{"csm firewall settings unreadable"},
		},
		{
			name:   "nft not installed",
			mutate: func(f *prereqFixture) { f.nftErr = errors.New(`exec: "nft": executable file not found in $PATH`) },
			want:   []string{"nftables not installed: nft is needed to verify the 853 firewall rules"},
		},
		{
			name:   "nft fails",
			mutate: func(f *prereqFixture) { f.nftExit = 1 },
			want:   []string{"nftables not installed: nft is needed to verify the 853 firewall rules"},
		},
		{
			name:   "missing key file",
			mutate: func(f *prereqFixture) { f.pin, f.pinErr = nil, fmt.Errorf("open knot TLS key: %w", fs.ErrNotExist) },
			want:   []string{"no transfer identity"},
			check:  func(t *testing.T, p dnscluster.Prerequisites) { assert.Empty(t, p.Pin) },
		},
		{
			name: "key not owned by knot",
			mutate: func(f *prereqFixture) {
				f.pinErr = fmt.Errorf("read pin: %w", dnscluster.ErrIdentityNotKnotOwned)
			},
			want:  []string{"transfer identity not owned by knot"},
			check: func(t *testing.T, p dnscluster.Prerequisites) { assert.Empty(t, p.Pin) },
		},
		{
			name:   "key unreadable",
			mutate: func(f *prereqFixture) { f.pin, f.pinErr = nil, errors.New("knot TLS key has mode 0644") },
			want:   []string{"transfer identity unreadable"},
		},
		{
			name:   "short pin",
			mutate: func(f *prereqFixture) { f.pin = []byte{1, 2, 3} },
			want:   []string{"transfer identity unreadable"},
			check:  func(t *testing.T, p dnscluster.Prerequisites) { assert.Empty(t, p.Pin) },
		},
		{
			name: "everything missing, in a stable order",
			mutate: func(f *prereqFixture) {
				f.knotVersion = "knotd (Knot DNS), version 3.3.9\n"
				f.caps = ""
				f.config = fmt.Sprintf(csmConfig, false, false)
				f.pin, f.pinErr = nil, fs.ErrNotExist
				f.nftErr = errors.New("not found")
			},
			want: []string{"knot >= 3.4 required", "csm firewall.tcp_in_allow.v1 not installed", "csm firewall not enabled",
				"nftables not installed: nft is needed to verify the 853 firewall rules", "no transfer identity"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := goodFixture()
			tt.mutate(&f)
			p, _, _ := f.check(t)
			assert.Equal(t, tt.want, p.Missing)
			if tt.check != nil {
				tt.check(t, p)
			}
		})
	}
}

// Knot older than 3.4 is blocked whatever its build, so -VV is not probed.
func TestCheckPrerequisitesSkipsTLSProbeForOldKnot(t *testing.T) {
	f := goodFixture()
	f.knotVersion = "knotd (Knot DNS), version 3.3.9\n"
	_, exec, _ := f.check(t)
	for _, c := range exec.History() {
		assert.NotEqual(t, []string{"-VV"}, c.Args)
	}
}

// Without CSM there are no firewall settings to read.
func TestCheckPrerequisitesSkipsConfigWithoutCSM(t *testing.T) {
	f := goodFixture()
	f.capsErr = errors.New("exec: /opt/csm/csm: not found")
	_, _, calls := f.check(t)
	assert.Equal(t, [][]string{{"capabilities"}}, *calls)
}

// CSM prints warnings on stderr before the JSON document; the runner
// combines both streams.
func TestCheckPrerequisitesReadsConfigAfterWarnings(t *testing.T) {
	f := goodFixture()
	f.config = "Warning: deprecated key alerts.email ignored\n" + fmt.Sprintf(csmConfig, true, true)
	p, _, _ := f.check(t)
	assert.Empty(t, p.Missing)
	assert.True(t, p.CSMFirewallActive)
}
