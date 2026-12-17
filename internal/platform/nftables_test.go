package platform_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
)

func TestAddNftablesRuleStopsOnUnknownChainState(t *testing.T) {
	for _, distro := range []string{"debian", "rhel"} {
		for _, tc := range []struct {
			name   string
			result platform.CmdResult
			err    error
		}{
			{name: "execution error", err: errors.New("nft unavailable")},
			{name: "permission error", result: platform.CmdResult{ExitCode: 1, Stderr: "permission denied"}},
		} {
			t.Run(distro+"/"+tc.name, func(t *testing.T) {
				exec := platform.NewMockExecutor()
				exec.Register("nft", tc.result, tc.err)
				added, err := nftTestProvider(distro, exec).AddNftablesRule(context.Background(), 1001)
				require.Error(t, err)
				assert.False(t, added)
				require.Len(t, exec.History(), 1, "an unknown state must not cause rule mutations")
			})
		}
	}
}

func TestNftablesRulesProtectIPv6Metadata(t *testing.T) {
	for _, distro := range []string{"debian", "rhel"} {
		t.Run(distro, func(t *testing.T) {
			exec := fakeNft()
			p := nftTestProvider(distro, exec)
			_, err := p.AddNftablesRule(context.Background(), 1001)
			require.NoError(t, err)
			res, err := exec.Run(context.Background(), "nft", "-a", "list", "chain", "inet", "phpanel", "output")
			require.NoError(t, err)
			// These are the actual blocked destinations, not test hosts.
			assert.Contains(t, res.Stdout, "meta skuid 1001 ip6 daddr { fe80::/10, fd00:ec2::254 } drop")
			require.NoError(t, p.RemoveNftablesRule(context.Background(), 1001))
			res, err = exec.Run(context.Background(), "nft", "-a", "list", "chain", "inet", "phpanel", "output")
			require.NoError(t, err)
			assert.Empty(t, res.Stdout)
		})
	}
}

// RemoveNftablesRule must be a no-op when the phpanel chain/table does
// not exist: there is no rule to remove, so cleanup is idempotent. This
// keeps tenant deprovision from deadlocking on a host where the chain was
// never created or has been torn down.
func TestRemoveNftablesRuleTolerantOfMissingChain(t *testing.T) {
	cases := []struct {
		name   string
		stderr string
	}{
		{
			name: "missing table",
			stderr: "Error: Could not process rule: No such file or directory\n" +
				"list chain inet phpanel output\n",
		},
		{
			name: "missing chain",
			stderr: "Error: Could not process rule: No such file or directory\n" +
				"list chain inet phpanel output\n",
		},
	}
	for _, distro := range []string{"debian", "rhel"} {
		for _, tc := range cases {
			t.Run(distro+"/"+tc.name, func(t *testing.T) {
				exec := platform.NewMockExecutor()
				exec.RegisterFunc("nft", func(_ []string) (platform.CmdResult, error) {
					return platform.CmdResult{ExitCode: 1, Stderr: tc.stderr}, nil
				})
				p := nftTestProvider(distro, exec)
				require.NoError(t, p.RemoveNftablesRule(context.Background(), 1001))
				require.Len(t, exec.History(), 4, "each rule's chain is inspected and nothing is deleted")
			})
		}
	}
}

// A genuine nft failure (not a missing object) must still surface.
func TestRemoveNftablesRuleSurfacesRealFailure(t *testing.T) {
	for _, distro := range []string{"debian", "rhel"} {
		t.Run(distro, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("nft", func(_ []string) (platform.CmdResult, error) {
				return platform.CmdResult{ExitCode: 1, Stderr: "Error: permission denied"}, nil
			})
			p := nftTestProvider(distro, exec)
			require.Error(t, p.RemoveNftablesRule(context.Background(), 1001))
		})
	}
}

func TestRemoveNftablesRuleToleratesMissingRuleDuringDelete(t *testing.T) {
	for _, distro := range []string{"debian", "rhel"} {
		t.Run(distro, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			call := 0
			exec.RegisterFunc("nft", func(args []string) (platform.CmdResult, error) {
				call++
				switch call {
				case 1:
					assert.Equal(t, []string{"-a", "list", "chain", "inet", "phpanel", "output"}, args)
					return platform.CmdResult{
						ExitCode: 0,
						Stdout:   `  meta skuid 1001 ip daddr 169.254.0.0/16 drop comment "phpanel-uid-1001-metadata" # handle 43` + "\n",
					}, nil
				case 2:
					assert.Equal(t, []string{"delete", "rule", "inet", "phpanel", "output", "handle", "43"}, args)
					return platform.CmdResult{ExitCode: 1, Stderr: "Error: Could not process rule: No such file or directory"}, nil
				case 3:
					assert.Equal(t, []string{"-a", "list", "chain", "inet", "phpanel", "output"}, args)
					return platform.CmdResult{Stdout: `  meta skuid 1001 ip6 daddr { fe80::/10, fd00:ec2::254 } drop comment "phpanel-uid-1001-metadata-v6" # handle 44` + "\n"}, nil
				case 4:
					assert.Equal(t, []string{"delete", "rule", "inet", "phpanel", "output", "handle", "44"}, args)
					return platform.CmdResult{ExitCode: 1, Stderr: "Error: Could not process rule: No such file or directory"}, nil
				case 5:
					assert.Equal(t, []string{"-a", "list", "chain", "inet", "phpanel", "output"}, args)
					return platform.CmdResult{Stdout: `  meta skuid 1001 tcp dport { 25, 8891, 11332-11334 } drop comment "phpanel-uid-1001-mail" # handle 45` + "\n"}, nil
				case 6:
					assert.Equal(t, []string{"delete", "rule", "inet", "phpanel", "output", "handle", "45"}, args)
					return platform.CmdResult{ExitCode: 1, Stderr: "Error: Could not process rule: No such file or directory"}, nil
				case 7:
					assert.Equal(t, []string{"-a", "list", "chain", "inet", "phpanel", "output"}, args)
					return platform.CmdResult{}, nil
				default:
					t.Fatalf("unexpected nft call %d: %v", call, args)
					return platform.CmdResult{}, nil
				}
			})
			p := nftTestProvider(distro, exec)
			require.NoError(t, p.RemoveNftablesRule(context.Background(), 1001))
			require.Len(t, exec.History(), 7)
		})
	}
}

func TestRemoveNftablesRuleMatchesExactComment(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("nft", func(args []string) (platform.CmdResult, error) {
		require.Equal(t, "list", args[1])
		return platform.CmdResult{
			ExitCode: 0,
			Stdout: `  meta skuid 10010 ip daddr 169.254.0.0/16 drop comment "phpanel-uid-10010-metadata" # handle 78` + "\n" +
				`  meta skuid 10010 ip6 daddr { fe80::/10, fd00:ec2::254 } drop comment "phpanel-uid-10010-metadata-v6" # handle 79` + "\n",
		}, nil
	})

	p := platform.NewDebianProvider("debian", "12", exec)
	require.NoError(t, p.RemoveNftablesRule(context.Background(), 1001))
	require.Len(t, exec.History(), 4, "uid 1001 cleanup must not delete the uid 10010 rules")
}

func TestAddNftablesRuleMatchesExactComment(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("nft", func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "-a" {
			return platform.CmdResult{
				ExitCode: 0,
				Stdout: `  meta skuid 10010 ip daddr 169.254.0.0/16 drop comment "phpanel-uid-10010-metadata" # handle 78` + "\n" +
					`  meta skuid 10010 ip6 daddr { fe80::/10, fd00:ec2::254 } drop comment "phpanel-uid-10010-metadata-v6" # handle 79` + "\n",
			}, nil
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})

	p := platform.NewDebianProvider("debian", "12", exec)
	added, err := p.AddNftablesRule(context.Background(), 1001)
	require.NoError(t, err)
	assert.True(t, added)
	history := exec.History()
	require.Len(t, history, 8, "uid 10010 rules must not satisfy uid 1001")
	assert.Equal(t, "add", history[1].Args[0])
	assert.Equal(t, "add", history[3].Args[0])
	assert.Equal(t, "add", history[5].Args[0])
	assert.Equal(t, "add", history[7].Args[0])
}

// fakeNft keeps rules per chain the way nft prints them, so add, list and
// delete calls see each other.
func fakeNft() *platform.MockExecutor {
	exec := platform.NewMockExecutor()
	chains := map[string][]string{}
	handle := 0
	exec.RegisterFunc("nft", func(args []string) (platform.CmdResult, error) {
		switch {
		case len(args) == 6 && args[1] == "list":
			return platform.CmdResult{Stdout: strings.Join(chains[args[5]], "")}, nil
		case args[0] == "add":
			handle++
			chain := args[4]
			n := len(args)
			rule := strings.Join(args[5:n-2], " ")
			chains[chain] = append(chains[chain], fmt.Sprintf("  %s comment %q # handle %d\n", rule, args[n-1], handle))
			return platform.CmdResult{}, nil
		case args[0] == "delete":
			chain, suffix := args[4], fmt.Sprintf("# handle %s\n", args[6])
			kept := chains[chain][:0]
			for _, line := range chains[chain] {
				if !strings.HasSuffix(line, suffix) {
					kept = append(kept, line)
				}
			}
			chains[chain] = kept
			return platform.CmdResult{}, nil
		}
		return platform.CmdResult{ExitCode: 1, Stderr: "unexpected nft call"}, nil
	})
	return exec
}

// Cloud metadata services answer on link-local addresses and hand out
// instance credentials. Every tenant uid gets output rules refusing them,
// and they are removed together. No per-uid input rule is added: it could
// never match a new inbound connection.
func TestNftablesRulesBlockMetadataEgressPerTenant(t *testing.T) {
	for _, distro := range []string{"debian", "rhel"} {
		t.Run(distro, func(t *testing.T) {
			exec := fakeNft()
			p := nftTestProvider(distro, exec)

			added, err := p.AddNftablesRule(context.Background(), 1001)
			require.NoError(t, err)
			assert.True(t, added)
			var adds [][]string
			for _, call := range exec.History() {
				if call.Args[0] == "add" {
					adds = append(adds, call.Args)
				}
			}
			assert.Equal(t, [][]string{
				{"add", "rule", "inet", "phpanel", "output", "meta", "skuid", "1001", "ip", "daddr", "169.254.0.0/16", "drop", "comment", "phpanel-uid-1001-metadata"},
				{"add", "rule", "inet", "phpanel", "output", "meta", "skuid", "1001", "ip6", "daddr", "{ fe80::/10, fd00:ec2::254 }", "drop", "comment", "phpanel-uid-1001-metadata-v6"},
				{"add", "rule", "inet", "phpanel", "output", "meta", "skuid", "1001", "tcp", "dport", "{ 25, 8891, 11332, 11333, 11334 }", "drop", "comment", "phpanel-uid-1001-mail"},
				{"add", "rule", "inet", "phpanel", "output", "meta", "skuid", "1001", "ip", "daddr", "127.0.0.1", "tcp", "dport", "{ 10001, 10002 }", "drop", "comment", "phpanel-uid-1001-srs"},
			}, adds)

			require.NoError(t, p.RemoveNftablesRule(context.Background(), 1001))
			for _, chain := range []string{"input", "output"} {
				res, err := exec.Run(context.Background(), "nft", "-a", "list", "chain", "inet", "phpanel", chain)
				require.NoError(t, err)
				assert.Empty(t, res.Stdout, chain)
			}
		})
	}
}

// A node upgraded from an agent that had only the legacy per-uid input rule
// still gets both metadata rules, and the legacy rule does not count as one.
func TestAddNftablesRuleAddsOnlyTheMissingRule(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("nft", func(args []string) (platform.CmdResult, error) {
		if args[0] == "-a" {
			return platform.CmdResult{Stdout: `  meta skuid 1001 ct state new drop comment "phpanel-uid-1001" # handle 7` + "\n"}, nil
		}
		return platform.CmdResult{}, nil
	})

	added, err := platform.NewDebianProvider("debian", "12", exec).AddNftablesRule(context.Background(), 1001)
	require.NoError(t, err)
	assert.True(t, added)
	history := exec.History()
	require.Len(t, history, 8)
	assert.Equal(t, []string{"add", "rule", "inet", "phpanel", "output"}, history[1].Args[:5])
	assert.Equal(t, []string{"add", "rule", "inet", "phpanel", "output"}, history[3].Args[:5])
	assert.Equal(t, []string{"add", "rule", "inet", "phpanel", "output"}, history[5].Args[:5])
	assert.Equal(t, "phpanel-uid-1001-srs", history[7].Args[len(history[7].Args)-1])
}

func TestAddNftablesRuleAddsIPv6ToExistingIPv4Protection(t *testing.T) {
	for _, distro := range []string{"debian", "rhel"} {
		t.Run(distro, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("nft", func(args []string) (platform.CmdResult, error) {
				if args[0] == "-a" {
					return platform.CmdResult{Stdout: `comment "phpanel-uid-1001-metadata" # handle 8` + "\n"}, nil
				}
				return platform.CmdResult{}, nil
			})
			added, err := nftTestProvider(distro, exec).AddNftablesRule(context.Background(), 1001)
			require.NoError(t, err)
			assert.True(t, added)
			history := exec.History()
			require.Len(t, history, 7)
			assert.Equal(t, []string{
				"add", "rule", "inet", "phpanel", "output", "meta", "skuid", "1001",
				"ip6", "daddr", "{ fe80::/10, fd00:ec2::254 }", "drop", "comment", "phpanel-uid-1001-metadata-v6",
			}, history[2].Args)
			assert.Equal(t, []string{"add", "rule", "inet", "phpanel", "output", "meta", "skuid", "1001", "tcp", "dport", "{ 25, 8891, 11332, 11333, 11334 }", "drop", "comment", "phpanel-uid-1001-mail"}, history[4].Args)
		})
	}
}

func nftTestProvider(distro string, exec platform.Executor) platform.Platform {
	if distro == "debian" {
		return platform.NewDebianProvider("debian", "12", exec)
	}
	return platform.NewRHELProvider("almalinux", "10", exec)
}

// The reconciler re-applies desired state every tick, so a provisioner
// that reports the already-present rule as a change reloads services and
// emits a drift event forever. Both providers must answer the same way.
func TestAddNftablesRuleReportsWhetherItAdded(t *testing.T) {
	for _, distro := range []string{"debian", "rhel"} {
		t.Run(distro, func(t *testing.T) {
			exec := fakeNft()

			p := nftTestProvider(distro, exec)

			added, err := p.AddNftablesRule(context.Background(), 1001)
			require.NoError(t, err)
			assert.True(t, added, "first pass installs the rule")

			added, err = p.AddNftablesRule(context.Background(), 1001)
			require.NoError(t, err)
			assert.False(t, added, "second pass must be a no-op")
		})
	}
}

// A node converged by an agent without the mail rule gets it, and only it,
// on its next reconcile, and the pass reports the change.
func TestAddNftablesRuleAddsMailRuleToConvergedNode(t *testing.T) {
	for _, distro := range []string{"debian", "rhel"} {
		t.Run(distro, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("nft", func(args []string) (platform.CmdResult, error) {
				if args[0] == "-a" {
					return platform.CmdResult{Stdout: `comment "phpanel-uid-1001-metadata" # handle 8` + "\n" +
						`comment "phpanel-uid-1001-metadata-v6" # handle 9` + "\n"}, nil
				}
				return platform.CmdResult{}, nil
			})
			added, err := nftTestProvider(distro, exec).AddNftablesRule(context.Background(), 1001)
			require.NoError(t, err)
			assert.True(t, added)
			var adds [][]string
			for _, call := range exec.History() {
				if call.Args[0] == "add" {
					adds = append(adds, call.Args)
				}
			}
			assert.Equal(t, [][]string{
				{"add", "rule", "inet", "phpanel", "output", "meta", "skuid", "1001", "tcp", "dport", "{ 25, 8891, 11332, 11333, 11334 }", "drop", "comment", "phpanel-uid-1001-mail"},
				{"add", "rule", "inet", "phpanel", "output", "meta", "skuid", "1001", "ip", "daddr", "127.0.0.1", "tcp", "dport", "{ 10001, 10002 }", "drop", "comment", "phpanel-uid-1001-srs"},
			}, adds)
		})
	}
}

func TestSRSRuleUpgradesExistingMailProtection(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("nft", func(args []string) (platform.CmdResult, error) {
		if args[0] == "-a" {
			return platform.CmdResult{Stdout: `comment "phpanel-uid-1001-metadata" # handle 1
comment "phpanel-uid-1001-metadata-v6" # handle 2
comment "phpanel-uid-1001-mail" # handle 3
`}, nil
		}
		return platform.CmdResult{}, nil
	})
	added, err := nftTestProvider("debian", exec).AddNftablesRule(context.Background(), 1001)
	require.NoError(t, err)
	require.True(t, added)
	calls := exec.History()
	require.Len(t, calls, 5)
	assert.Equal(t, "add rule inet phpanel output meta skuid 1001 ip daddr 127.0.0.1 tcp dport { 10001, 10002 } drop comment phpanel-uid-1001-srs", strings.Join(calls[4].Args, " "))
}
