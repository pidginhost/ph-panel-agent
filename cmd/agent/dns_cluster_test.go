package main

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/control"
	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
	"github.com/pidginhost/phpanel-server-agent/internal/host"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
	"github.com/pidginhost/phpanel-server-agent/internal/usage"
)

func openDNSClusterStore(t *testing.T) *dnscluster.Store {
	t.Helper()
	dir := t.TempDir()
	db, err := state.Open(filepath.Join(dir, "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	enc, err := state.NewEncryptor(db, state.KeyFiles{StateKey: filepath.Join(dir, "state.key")})
	require.NoError(t, err)
	st, err := dnscluster.NewStore(db, enc)
	require.NoError(t, err)
	return st
}

type recordingEmitter struct {
	mu     sync.Mutex
	events []control.Event
}

func (e *recordingEmitter) EmitWithResult(ev control.Event) control.EmitResult {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.events = append(e.events, ev)
	return control.EmitResult{Enqueued: true}
}

func (e *recordingEmitter) types() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for _, ev := range e.events {
		out = append(out, ev.Type)
	}
	return out
}

// Enrollment after startup turns on both the alert provider and the zone
// expiry reporter on their next poll; neither needs an agent restart.
func TestDNSSecondaryMonitoringFollowsEnrollment(t *testing.T) {
	clusterStore := openDNSClusterStore(t)
	active := dnsSecondaryMonitoring(clusterStore)

	expiring := []knot.ZoneHealthInfo{{Zone: "example.com", Type: "slave", Serial: 7, ExpiresIn: 600}}
	health := func(context.Context) ([]knot.ZoneHealthInfo, error) { return expiring, nil }
	alerts := dnsZoneAlertProvider(health, active)

	db, err := state.Open(filepath.Join(t.TempDir(), "reporter.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	emitter := &recordingEmitter{}
	reporter, err := usage.NewZoneExpiryReporter(health, db, emitter)
	require.NoError(t, err)
	reporter.Active = active

	assert.Empty(t, alerts(), "standalone node: no secondary alerts")
	require.NoError(t, reporter.CollectAndEmit(context.Background()))
	assert.Empty(t, emitter.types())

	require.NoError(t, clusterStore.SetOwned(dnscluster.OwnedObjects{
		ObjectSet: dnscluster.ObjectSet{SecondaryZones: []string{"example.com"}},
	}))

	got := alerts()
	require.Len(t, got, 1)
	assert.Equal(t, "dns", got[0].GetSource())
	assert.Contains(t, got[0].GetMessage(), "zone example.com expires in 600s")
	require.NoError(t, reporter.CollectAndEmit(context.Background()))
	assert.Equal(t, []string{"dns_zone_expiring"}, emitter.types())
}

// Without the state key the cluster store cannot be opened, so monitoring
// fails closed: expiry is reported rather than hidden.
func TestDNSSecondaryMonitoringWithoutStoreStaysOn(t *testing.T) {
	assert.True(t, dnsSecondaryMonitoring(nil)())
}

func TestDNSZoneAlertProviderReportsHealthFailure(t *testing.T) {
	alerts := dnsZoneAlertProvider(func(context.Context) ([]knot.ZoneHealthInfo, error) {
		return nil, errors.New("knotc: connection refused")
	}, func() bool { return true })
	got := alerts()
	require.Len(t, got, 1)
	assert.Contains(t, got[0].GetMessage(), "DNS health check failed")
}

func goodPrerequisites() dnscluster.Prerequisites {
	return dnscluster.Prerequisites{
		KnotVersion:       "3.4.6",
		KnotTLS:           true,
		CSMTCPInAllow:     true,
		CSMFirewallActive: true,
		CSMIPv6Filtering:  true,
		Pin:               bytes.Repeat([]byte{7}, 32),
	}
}

// probeClock drives a dnsClusterIdentity with a fake clock and a probe that
// either succeeds or is cut short by its deadline.
type probeClock struct {
	t     *testing.T
	d     *dnsClusterIdentity
	now   time.Time
	calls int
	hung  bool
}

func newProbeClock(t *testing.T) *probeClock {
	c := &probeClock{t: t, now: time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)}
	c.d = newDNSClusterIdentity(func(ctx context.Context) dnscluster.Prerequisites {
		c.calls++
		if c.hung {
			// A hung binary: the probe runs until the budget ends and every
			// later exec fails at once, giving false reasons.
			<-ctx.Done()
			return dnscluster.Prerequisites{Missing: []string{"knot >= 3.4 required", "csm firewall.tcp_in_allow.v1 not installed", "no transfer identity"}}
		}
		require.NoError(t, ctx.Err(), "a probe never starts with an expired context")
		return goodPrerequisites()
	})
	c.d.now = func() time.Time { return c.now }
	return c
}

// beat asks for the prerequisites with a probe budget, as the heartbeat does.
func (c *probeClock) beat(budget time.Duration) dnscluster.Prerequisites {
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	return c.d.prerequisites(ctx)
}

// missing is the heartbeat reason the prerequisites give.
func missing(p dnscluster.Prerequisites) string { return strings.Join(p.Missing, "; ") }

const (
	beatBudget     = 150 * time.Millisecond // above the 100 ms probe floor
	timedOutReason = "prerequisite check timed out"
)

// Probes exec knotd and csm; the heartbeat runs every 15 seconds, so the
// result is reused for a minute.
func TestDNSClusterIdentityCachesPrerequisites(t *testing.T) {
	c := newProbeClock(t)
	assert.Equal(t, goodPrerequisites(), c.beat(beatBudget))
	assert.Equal(t, 1, c.calls)

	c.now = c.now.Add(59 * time.Second)
	c.beat(beatBudget)
	assert.Equal(t, 1, c.calls)

	c.now = c.now.Add(time.Second)
	c.beat(beatBudget)
	assert.Equal(t, 2, c.calls)
}

// A probe cut short by the deadline says nothing about the host. With no
// earlier result only the timeout is reported, and a hung binary is not
// executed again on every beat.
func TestDNSClusterIdentityHungProbeWithoutCache(t *testing.T) {
	c := newProbeClock(t)
	c.hung = true
	p := c.beat(beatBudget)
	assert.Equal(t, timedOutReason, missing(p))
	assert.Empty(t, p.KnotVersion)
	assert.False(t, p.CSMTCPInAllow)
	assert.Empty(t, p.Pin)

	// Backed off: the next beats within a minute do not run the probe.
	c.now = c.now.Add(15 * time.Second)
	assert.Equal(t, timedOutReason, missing(c.beat(beatBudget)))
	assert.Equal(t, 1, c.calls)
}

// With a recent good result, a probe cut short keeps reporting that result.
func TestDNSClusterIdentityHungProbeKeepsCachedResult(t *testing.T) {
	c := newProbeClock(t)
	require.Empty(t, c.beat(beatBudget).Missing)

	c.hung = true
	c.now = c.now.Add(time.Minute)
	p := c.beat(beatBudget)
	assert.Equal(t, 2, c.calls)
	assert.Equal(t, goodPrerequisites(), p)

	c.now = c.now.Add(30 * time.Second)
	c.beat(beatBudget)
	assert.Equal(t, 2, c.calls, "a timed-out probe backs off for a minute")
}

// Timed-out probes never refresh the last good result: a host whose csm
// hangs on every probe stops reporting its old state after ten minutes, and
// a probe that completes again restores the real answer.
func TestDNSClusterIdentityRepeatedTimeoutsExpireGoodResult(t *testing.T) {
	c := newProbeClock(t)
	start := c.now
	require.Empty(t, c.beat(beatBudget).Missing)

	c.hung = true
	for c.now.Sub(start) < 10*time.Minute {
		c.now = c.now.Add(time.Minute)
		require.Equal(t, goodPrerequisites(), c.beat(beatBudget), "at %s", c.now.Sub(start))
	}
	assert.Equal(t, 11, c.calls, "one attempt a minute")

	c.now = c.now.Add(time.Minute)
	p := c.beat(beatBudget)
	assert.Equal(t, timedOutReason, missing(p))
	assert.Empty(t, p.Pin)
	assert.Empty(t, p.KnotVersion)

	// Still backed off while degraded.
	c.now = c.now.Add(30 * time.Second)
	assert.Equal(t, timedOutReason, missing(c.beat(beatBudget)))
	assert.Equal(t, 12, c.calls)

	c.hung = false
	c.now = c.now.Add(30 * time.Second)
	p = c.beat(beatBudget)
	assert.Equal(t, 13, c.calls)
	assert.Equal(t, goodPrerequisites(), p)
}

// Below 100 ms of budget no command runs; the answer comes from the last
// good result while it is under ten minutes old, else it is the timeout.
func TestDNSClusterIdentitySmallBudgetDoesNotProbe(t *testing.T) {
	for _, budget := range []time.Duration{50 * time.Millisecond, 0, -time.Second} {
		t.Run(budget.String(), func(t *testing.T) {
			c := newProbeClock(t)
			assert.Equal(t, timedOutReason, missing(c.beat(budget)), "no result yet")
			assert.Zero(t, c.calls)

			require.Empty(t, c.beat(beatBudget).Missing)
			require.Equal(t, 1, c.calls)

			c.now = c.now.Add(5 * time.Minute)
			p := c.beat(budget)
			assert.Equal(t, 1, c.calls, "probe due, but the budget is too small")
			assert.Equal(t, goodPrerequisites(), p)

			c.now = c.now.Add(6 * time.Minute)
			assert.Equal(t, timedOutReason, missing(c.beat(budget)))
			assert.Equal(t, 1, c.calls)

			// A skipped probe does not start the back-off.
			c.beat(beatBudget)
			assert.Equal(t, 2, c.calls)
		})
	}
}

func TestDNSClusterIdentityProbeCompletionAge(t *testing.T) {
	for _, tc := range []struct {
		name       string
		age        time.Duration
		elapsed    time.Duration
		canceled   bool
		later      time.Duration
		wantReason string
	}{
		{"timeout keeps recent result", 9 * time.Minute, 2 * time.Second, true, 0, ""},
		{"timeout crosses expiry", 10*time.Minute - time.Second, 2 * time.Second, true, 0, timedOutReason},
		{"success ages from completion", time.Minute, 20 * time.Second, false, 10*time.Minute - time.Second, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newProbeClock(t)
			require.Empty(t, c.beat(beatBudget).Missing)
			c.now = c.now.Add(tc.age)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			c.d.check = func(context.Context) dnscluster.Prerequisites {
				c.now = c.now.Add(tc.elapsed)
				if tc.canceled {
					cancel()
					return dnscluster.Prerequisites{Missing: []string{"incomplete probe"}}
				}
				return goodPrerequisites()
			}
			p := c.d.prerequisites(ctx)
			if tc.later > 0 {
				c.now = c.now.Add(tc.later)
				p = c.beat(0) // Observe cache age without starting another probe.
			}
			assert.Equal(t, tc.wantReason, missing(p))
			if tc.wantReason != "" {
				assert.Empty(t, p.Pin)
			} else {
				assert.Equal(t, goodPrerequisites().Pin, p.Pin)
			}
		})
	}
}

// The applier probes with its five-minute apply budget. A probe it started
// that hangs must not hold up the heartbeat: a caller that finds a probe in
// flight answers from the last completed one at once.
func TestDNSClusterIdentityHungProbeDoesNotBlockHeartbeat(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	var mu sync.Mutex
	probes := 0
	d := newDNSClusterIdentity(func(ctx context.Context) dnscluster.Prerequisites {
		mu.Lock()
		probes++
		n := probes
		mu.Unlock()
		if n == 2 {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
		return goodPrerequisites()
	})
	now := time.Now()
	var clock sync.Mutex
	d.now = func() time.Time { clock.Lock(); defer clock.Unlock(); return now }
	require.Empty(t, d.prerequisites(t.Context()).Missing)

	clock.Lock()
	now = now.Add(dnsPrerequisiteTTL)
	clock.Unlock()
	applyCtx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	done := make(chan dnscluster.Prerequisites)
	go func() { done <- d.prerequisites(applyCtx) }()
	<-started

	// The hung probe outlives the back-off; a beat is due again.
	clock.Lock()
	now = now.Add(dnsPrerequisiteTTL)
	clock.Unlock()
	beatCtx, beatCancel := context.WithTimeout(t.Context(), beatBudget)
	defer beatCancel()
	got := make(chan dnscluster.Prerequisites, 1)
	go func() { got <- d.prerequisites(beatCtx) }()
	select {
	case p := <-got:
		assert.Equal(t, goodPrerequisites(), p, "the last completed probe answers")
	case <-time.After(2 * time.Second):
		t.Error("the heartbeat waited for the applier's probe")
		close(release)
		<-got
		<-done
		return
	}
	mu.Lock()
	assert.Equal(t, 2, probes, "no second probe starts while one is in flight")
	mu.Unlock()

	close(release)
	assert.Equal(t, goodPrerequisites(), <-done)
}

// Right after an agent start the first probe may still run, for example
// the cluster resume's while Knot restarts. That is not a timeout: a caller
// waits for it within its own budget and otherwise hears that the check is
// pending, which keeps an enrolled node CONFIGURING instead of BLOCKED.
func TestDNSClusterIdentityFirstProbeInFlight(t *testing.T) {
	for _, finish := range []bool{false, true} {
		name := "still running"
		if finish {
			name = "finishes within the beat"
		}
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			started := make(chan struct{})
			d := newDNSClusterIdentity(func(ctx context.Context) dnscluster.Prerequisites {
				close(started)
				select {
				case <-release:
				case <-ctx.Done():
				}
				return goodPrerequisites()
			})
			applyCtx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
			defer cancel()
			done := make(chan dnscluster.Prerequisites, 1)
			go func() { done <- d.prerequisites(applyCtx) }()
			<-started

			beat := make(chan dnscluster.Prerequisites, 1)
			go func() {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				beat <- d.prerequisites(ctx)
			}()
			if finish {
				time.Sleep(50 * time.Millisecond) // let the beat start waiting
				close(release)
				assert.Equal(t, goodPrerequisites(), <-beat, "the beat waits for the first result")
			} else {
				p := <-beat
				assert.True(t, p.Pending)
				assert.Equal(t, prerequisitePending, missing(p), "a probe in flight is not a timeout")
				assert.Empty(t, p.Pin)
				close(release)
			}
			assert.Equal(t, goodPrerequisites(), <-done)
		})
	}
}

func TestDNSTransferPinReader(t *testing.T) {
	tests := []struct {
		name    string
		err     error
		wantIs  error
		wantPin []byte
		readPin []byte
	}{
		{name: "ok", readPin: []byte{1}, wantPin: []byte{1}},
		{name: "not owned by knot", err: host.ErrKnotTLSKeyNotKnotOwned, wantIs: dnscluster.ErrIdentityNotKnotOwned},
		{name: "missing", err: fs.ErrNotExist, wantIs: fs.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotPath string
			read := dnsTransferPinReader(func(path string) ([]byte, error) {
				gotPath = path
				return tt.readPin, tt.err
			}, "/var/lib/knot/phpanel-tls.key")
			pin, err := read()
			assert.Equal(t, "/var/lib/knot/phpanel-tls.key", gotPath)
			assert.Equal(t, tt.wantPin, pin)
			if tt.wantIs != nil {
				require.ErrorIs(t, err, tt.wantIs)
				assert.ErrorIs(t, err, tt.err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// Until the cluster applier is wired, zone writes keep their standalone
// behaviour only on a node that never joined the cluster.
func TestEnrollmentZoneRoles(t *testing.T) {
	for _, tc := range []struct {
		name   string
		marker []byte
		fails  bool
	}{
		{"never enrolled", nil, false},
		{"enrolled", []byte("1"), true},
		{"corrupt marker", []byte("x"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
			require.NoError(t, err)
			defer db.Close()
			if tc.marker != nil {
				require.NoError(t, db.Set("dns_cluster", "enrolled", tc.marker))
			}
			roles := enrollmentZoneRoles{db: db}
			managed, mErr := roles.IsManaged("example.com")
			secondary, sErr := roles.IsSecondary("example.com")
			assert.False(t, managed)
			assert.False(t, secondary)
			if tc.fails {
				require.Error(t, mErr)
				require.Error(t, sErr)
			} else {
				require.NoError(t, mErr)
				require.NoError(t, sErr)
			}
			enrolled, err := clusterEnrollment(db)()
			assert.Equal(t, tc.fails && err == nil, enrolled)
		})
	}
}
