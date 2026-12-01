package solver_test

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/acme/solver"
	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func TestKnotAddTXTRecord(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{ExitCode: 0}, nil)

	k := solver.NewKnot(exec)
	err := k.AddTXTRecord(context.Background(), "_acme-challenge.example.com.", "test-value")
	require.NoError(t, err)

	history := exec.History()
	require.Len(t, history, 5, "expect zone-status, zone-read, zone-begin, zone-set, zone-commit")
	assert.Equal(t, []string{"zone-status", "example.com."}, history[0].Args)
	assert.Equal(t, []string{"zone-read", "example.com."}, history[1].Args)
	assert.Equal(t, []string{"zone-begin", "example.com."}, history[2].Args)
	assert.Equal(t, []string{"zone-set", "example.com.", "_acme-challenge.example.com.", "5", "TXT", "test-value"}, history[3].Args)
	assert.Equal(t, []string{"zone-commit", "example.com."}, history[4].Args)
}

// A resolver keeps a challenge value for its TTL. A new order for the same
// name must not wait for the previous order's cached value to expire, so the
// TTL may not exceed the interval between pre-check polls.
func TestKnotChallengeTTLWithinPrecheckPollInterval(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{ExitCode: 0}, nil)
	require.NoError(t, solver.NewKnot(exec).AddTXTRecord(context.Background(), "_acme-challenge.example.com.", "v"))

	var set []string
	for _, h := range exec.History() {
		if h.Args[0] == "zone-set" {
			set = h.Args
		}
	}
	require.Len(t, set, 6)
	ttl, err := strconv.Atoi(set[3])
	require.NoError(t, err)
	assert.Positive(t, ttl)
	assert.LessOrEqual(t, time.Duration(ttl)*time.Second, solver.DNS01PollInterval)
}

func TestKnotRemoveTXTRecord(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{ExitCode: 0}, nil)

	k := solver.NewKnot(exec)
	err := k.RemoveTXTRecord(context.Background(), "_acme-challenge.example.com.", "test-value")
	require.NoError(t, err)

	history := exec.History()
	require.Len(t, history, 4)
	assert.Equal(t, []string{"zone-status", "example.com."}, history[0].Args)
	assert.Equal(t, []string{"zone-begin", "example.com."}, history[1].Args)
	assert.Equal(t, []string{"zone-unset", "example.com.", "_acme-challenge.example.com.", "TXT", "test-value"}, history[2].Args,
		"only this challenge's value is removed; a simultaneous apex or wildcard value stays")
	assert.Equal(t, []string{"zone-commit", "example.com."}, history[3].Args)
}

func TestKnotZoneNotFound(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{ExitCode: 1, Stderr: "no such zone"}, nil)

	k := solver.NewKnot(exec)
	err := k.AddTXTRecord(context.Background(), "_acme-challenge.example.com.", "val")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "no Knot zone found")
	assert.ErrorIs(t, err, solver.ErrUnsupportedLocalChallenge)
}

// The local solver writes the original _acme-challenge owner. An alias or a
// delegation would make the CA read another zone, so presentation refuses.
func TestKnotRefusesAliasedOrDelegatedChallengeOwner(t *testing.T) {
	for _, tc := range []struct {
		name, fqdn, zone string
		read             string
		refused          bool
	}{
		{"cname owner", "_acme-challenge.example.com.", "example.com.",
			"[example.com.] _acme-challenge.example.com. 300 CNAME _acme-challenge.dns.example.net.\n", true},
		{"delegated owner", "_acme-challenge.example.com.", "example.com.",
			"[example.com.] _acme-challenge.example.com. 300 NS ns1.example.net.\n", true},
		{"delegated parent inside the local zone", "_acme-challenge.www.example.com.", "example.com.",
			"[example.com.] www.example.com. 300 NS ns1.example.net.\n", true},
		{"dname above the owner", "_acme-challenge.www.example.com.", "example.com.",
			"[example.com.] www.example.com. 300 DNAME other.example.net.\n", true},
		{"upper-case owner", "_acme-challenge.example.com.", "example.com.",
			"[example.com.] _ACME-Challenge.Example.COM. 300 CNAME target.example.net.\n", true},
		{"apex NS and unrelated records", "_acme-challenge.www.example.com.", "example.com.",
			"[example.com.] example.com. 300 NS ns1.example.com.\n" +
				"[example.com.] other.example.com. 300 NS ns1.example.net.\n" +
				"[example.com.] www.example.com. 300 CNAME example.com.\n" +
				"[example.com.] _acme-challenge.www.example.com. 300 TXT \"old\"\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
				switch args[0] {
				case "zone-status":
					if args[1] != tc.zone {
						return platform.CmdResult{ExitCode: 1, Stdout: "error: (no such zone found)"}, nil
					}
				case "zone-read":
					return platform.CmdResult{Stdout: tc.read}, nil
				}
				return platform.CmdResult{}, nil
			})
			err := solver.NewKnot(exec).AddTXTRecord(context.Background(), tc.fqdn, "v")
			var verbs []string
			for _, h := range exec.History() {
				verbs = append(verbs, h.Args[0])
			}
			if !tc.refused {
				require.NoError(t, err)
				assert.Contains(t, verbs, "zone-set")
				return
			}
			require.ErrorIs(t, err, solver.ErrUnsupportedLocalChallenge)
			assert.NotContains(t, verbs, "zone-begin", "refused before presentation")
		})
	}
}

func TestKnotRefusesWhenTheZoneCannotBeRead(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if args[0] == "zone-read" {
			return platform.CmdResult{ExitCode: 1, Stderr: "error"}, nil
		}
		return platform.CmdResult{}, nil
	})
	err := solver.NewKnot(exec).AddTXTRecord(context.Background(), "_acme-challenge.example.com.", "v")
	require.ErrorContains(t, err, "zone-read")
	for _, h := range exec.History() {
		assert.NotEqual(t, "zone-begin", h.Args[0])
	}
}

func TestKnotName(t *testing.T) {
	k := solver.NewKnot(platform.NewMockExecutor())
	assert.Equal(t, "knot", k.Name())
}

type secondaryZones struct {
	zones map[string]bool
	err   error
}

func (s secondaryZones) IsSecondary(zone string) (bool, error) { return s.zones[zone], s.err }

func TestKnotRefusesSecondaryZone(t *testing.T) {
	for _, tc := range []struct {
		name  string
		roles secondaryZones
		want  string
	}{
		{"owned secondary", secondaryZones{zones: map[string]bool{"example.com": true}}, dnscluster.ErrSecondaryZone.Error()},
		{"unreadable ownership", secondaryZones{err: errors.New("ownership unreadable")}, "ownership unreadable"},
	} {
		for name, run := range map[string]func(*solver.Knot) error{
			"add": func(k *solver.Knot) error {
				return k.AddTXTRecord(context.Background(), "_acme-challenge.example.com.", "v")
			},
			"remove": func(k *solver.Knot) error {
				return k.RemoveTXTRecord(context.Background(), "_acme-challenge.example.com.", "v")
			},
		} {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				exec := platform.NewMockExecutor()
				exec.Register("knotc", platform.CmdResult{ExitCode: 0}, nil)
				err := run(solver.NewKnot(exec).WithZoneRoles(tc.roles))
				require.ErrorContains(t, err, tc.want)
				for _, h := range exec.History() {
					assert.Equal(t, "zone-status", h.Args[0], "no zone transaction on a secondary")
				}
			})
		}
	}
}

func TestKnotPresentsOnPrimaryWithZoneRoles(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{ExitCode: 0}, nil)
	k := solver.NewKnot(exec).WithZoneRoles(secondaryZones{zones: map[string]bool{"other.example": true}})
	require.NoError(t, k.AddTXTRecord(context.Background(), "_acme-challenge.example.com.", "v"))
	assert.Len(t, exec.History(), 5)
}

func openChallengeStore(t *testing.T) *state.Store {
	t.Helper()
	st, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// liveZone answers knotc like a running knotd holding example.com, whose
// challenge owner serves the given TXT values.
func liveZone(values ...string) platform.FuncHandler {
	return func(args []string) (platform.CmdResult, error) {
		switch args[0] {
		case "zone-status":
			if args[1] == "example.com." {
				return platform.CmdResult{}, nil
			}
			return platform.CmdResult{ExitCode: 1, Stdout: "error: (no such zone found)"}, nil
		case "zone-read":
			var out strings.Builder
			for _, v := range values {
				out.WriteString(`[example.com.] _acme-challenge.example.com. 5 TXT "` + v + "\"\n")
			}
			return platform.CmdResult{Stdout: out.String()}, nil
		}
		return platform.CmdResult{}, nil
	}
}

func commandsNamed(exec *platform.MockExecutor, name string) [][]string {
	var out [][]string
	for _, h := range exec.History() {
		if h.Args[0] == name {
			out = append(out, h.Args)
		}
	}
	return out
}

// The solver records each value before writing it and forgets it once
// removed, so only values an interrupted process left stay recorded.
func TestKnotRecordsChallengeValuesUntilRemoved(t *testing.T) {
	st := openChallengeStore(t)
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", liveZone())
	k := solver.NewKnot(exec).WithPendingChallenges(solver.NewPendingChallenges(st))

	require.NoError(t, k.AddTXTRecord(context.Background(), "_acme-challenge.example.com.", "v1"))
	pending, err := solver.NewPendingChallenges(st).List()
	require.NoError(t, err)
	assert.Equal(t, []solver.PendingChallenge{{FQDN: "_acme-challenge.example.com.", Value: "v1"}}, pending)

	require.NoError(t, k.RemoveTXTRecord(context.Background(), "_acme-challenge.example.com.", "v1"))
	pending, err = solver.NewPendingChallenges(st).List()
	require.NoError(t, err)
	assert.Empty(t, pending)
}

// A process killed during a DNS-01 wait never ran its cleanup. The next
// start removes the values it recorded and nothing else: an operator's
// _acme-challenge value at the same owner stays.
func TestKnotRemovesChallengeLeftByAKilledProcess(t *testing.T) {
	st := openChallengeStore(t)
	killed := platform.NewMockExecutor()
	killed.RegisterFunc("knotc", liveZone())
	require.NoError(t, solver.NewKnot(killed).WithPendingChallenges(solver.NewPendingChallenges(st)).
		AddTXTRecord(context.Background(), "_acme-challenge.example.com.", "left-behind"))

	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", liveZone("operator", "left-behind"))
	k := solver.NewKnot(exec).WithPendingChallenges(solver.NewPendingChallenges(st))
	require.NoError(t, k.RemoveLeftChallenges(context.Background()))

	assert.Equal(t, [][]string{{"zone-unset", "example.com.", "_acme-challenge.example.com.", "TXT", "left-behind"}},
		commandsNamed(exec, "zone-unset"), "only the recorded value is removed")
	pending, err := solver.NewPendingChallenges(st).List()
	require.NoError(t, err)
	assert.Empty(t, pending)
}

// An operator's _acme-challenge record the agent never recorded is never
// touched, and a recorded value that is no longer served is just forgotten.
func TestKnotLeavesOperatorChallengeRecords(t *testing.T) {
	st := openChallengeStore(t)
	pending := solver.NewPendingChallenges(st)
	require.NoError(t, pending.Add("_acme-challenge.example.com.", "gone"))
	require.NoError(t, pending.Add("_acme-challenge.deleted.example.org.", "zone-gone"))

	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", liveZone("operator"))
	require.NoError(t, solver.NewKnot(exec).WithPendingChallenges(pending).RemoveLeftChallenges(context.Background()))

	assert.Empty(t, commandsNamed(exec, "zone-unset"))
	assert.Empty(t, commandsNamed(exec, "zone-begin"))
	left, err := pending.List()
	require.NoError(t, err)
	assert.Empty(t, left)
}

// Without a running knotd nothing can be proven absent: every record stays
// recorded for the next start.
func TestKnotKeepsLeftChallengesWhileKnotIsDown(t *testing.T) {
	st := openChallengeStore(t)
	pending := solver.NewPendingChallenges(st)
	require.NoError(t, pending.Add("_acme-challenge.example.com.", "v"))

	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{ExitCode: 1, Stdout: "error: failed to connect to socket"}, nil)
	require.Error(t, solver.NewKnot(exec).WithPendingChallenges(pending).RemoveLeftChallenges(context.Background()))

	left, err := pending.List()
	require.NoError(t, err)
	assert.Len(t, left, 1)
}

// A successful status probe is not proof that later lookups succeeded.
// Transient failures and cancellation must retain durable cleanup work.
func TestKnotRetainsPendingChallengesAfterLookupFailure(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result platform.CmdResult
		err    error
	}{
		{"transport", platform.CmdResult{}, assert.AnError},
		{"cancelled", platform.CmdResult{}, context.Canceled},
		{"socket closed", platform.CmdResult{ExitCode: 1, Stdout: "error: failed to connect to socket"}, nil},
		{"permission", platform.CmdResult{ExitCode: 1, Stderr: "permission denied"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := openChallengeStore(t)
			pending := solver.NewPendingChallenges(st)
			require.NoError(t, pending.Add("_acme-challenge.example.com.", "left-behind"))
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
				if args[0] == "status" {
					return platform.CmdResult{}, nil
				}
				return tc.result, tc.err
			})
			err := solver.NewKnot(exec).WithPendingChallenges(pending).RemoveLeftChallenges(t.Context())
			require.Error(t, err)
			left, err := pending.List()
			require.NoError(t, err)
			assert.Equal(t, []solver.PendingChallenge{{FQDN: "_acme-challenge.example.com.", Value: "left-behind"}}, left)
		})
	}
}

// Reopening after an interrupted publication must retain the intent, and
// a failed cleanup commit must not forget it either.
func TestKnotChallengeIntentSurvivesReopen(t *testing.T) {
	for _, failAt := range []string{"zone-begin", "zone-set", "zone-commit"} {
		t.Run(failAt, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.state")
			st, err := state.Open(path)
			require.NoError(t, err)
			t.Cleanup(func() { _ = st.Close() })
			pending := solver.NewPendingChallenges(st)
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
				if args[0] == failAt {
					left, listErr := pending.List()
					require.NoError(t, listErr)
					require.Len(t, left, 1, "intent precedes every publication command")
					return platform.CmdResult{}, assert.AnError
				}
				return liveZone()(args)
			})
			require.Error(t, solver.NewKnot(exec).WithPendingChallenges(pending).AddTXTRecord(t.Context(), "_acme-challenge.example.com.", "left-behind"))
			require.NoError(t, st.Close())
			st, err = state.Open(path)
			require.NoError(t, err)
			pending = solver.NewPendingChallenges(st)
			left, err := pending.List()
			require.NoError(t, err)
			require.Len(t, left, 1)
			exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
				if args[0] == "zone-commit" {
					return platform.CmdResult{}, assert.AnError
				}
				return liveZone("operator", "left-behind")(args)
			})
			k := solver.NewKnot(exec).WithPendingChallenges(pending)
			require.Error(t, k.RemoveLeftChallenges(t.Context()))
			left, err = pending.List()
			require.NoError(t, err)
			require.Len(t, left, 1)
			exec.RegisterFunc("knotc", liveZone("operator", "left-behind"))
			require.NoError(t, k.RemoveLeftChallenges(t.Context()))
			left, err = pending.List()
			require.NoError(t, err)
			assert.Empty(t, left)
		})
	}
}
