package knot_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
)

// confExecutor models the daemon's single transaction, including failures
// that leave it open until an explicit abort. Its gate holds no Go mutex.
type confExecutor struct {
	mu       sync.Mutex
	active   bool
	begins   int
	aborts   int
	fail     string
	failErr  error
	abortErr error
	cancel   context.CancelFunc
	entered  chan struct{}
	release  chan struct{}
}

// RunInputEnv answers knotc reading its commands from standard input, as
// the secret writes do: one answer line per command, exit 0.
func (e *confExecutor) RunInputEnv(ctx context.Context, _ []string, stdin string, command string, _ ...string) (platform.CmdResult, error) {
	var out strings.Builder
	for line := range strings.Lines(stdin) {
		res, err := e.Run(ctx, command, strings.Fields(line)...)
		if err != nil {
			return platform.CmdResult{}, err
		}
		if res.ExitCode != 0 {
			out.WriteString("error: " + strings.TrimSpace(res.Stdout+" "+res.Stderr) + "\n")
			continue
		}
		out.WriteString("OK\n")
	}
	return platform.CmdResult{Stdout: out.String()}, nil
}

func (e *confExecutor) Run(ctx context.Context, _ string, args ...string) (platform.CmdResult, error) {
	if args[0] == "conf-unset" && args[1] == "zone[held.example.com]" && e.entered != nil {
		close(e.entered)
		<-e.release
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return platform.CmdResult{}, err
	}
	if args[0] == e.fail {
		e.fail = "" // the next attempt can converge
		if e.cancel != nil {
			e.cancel()
		}
		return platform.CmdResult{}, e.failErr
	}
	switch args[0] {
	case "conf-begin":
		e.begins++
		if e.active {
			return platform.CmdResult{ExitCode: 1, Stderr: "too many transactions"}, nil
		}
		e.active = true
	case "conf-commit":
		e.active = false
	case "conf-abort":
		e.aborts++
		if e.abortErr != nil {
			return platform.CmdResult{}, e.abortErr
		}
		e.active = false
	case "conf-read":
		if args[1] == "zone[held.example.com]" || args[1] == "zone[first.example.com]" {
			return platform.CmdResult{Stdout: args[1]}, nil
		}
		if !strings.Contains(args[1], "[") {
			return platform.CmdResult{}, nil // an empty section
		}
		return platform.CmdResult{ExitCode: 1, Stderr: "not found"}, nil
	case "zone-status":
		return platform.CmdResult{Stdout: "role: slave"}, nil
	}
	return platform.CmdResult{}, nil
}

func TestConfigurationTransactionsSerialize(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(context.Context, *knot.Provisioner) error
	}{
		{"create", func(ctx context.Context, p *knot.Provisioner) error {
			_, err := p.CreateZone(ctx, "next.example.com")
			return err
		}},
		{"delete", func(ctx context.Context, p *knot.Provisioner) error { return p.DeleteZone(ctx, "next.example.com") }},
		{"promote", func(ctx context.Context, p *knot.Provisioner) error {
			return p.PromoteZone(ctx, "next.example.com", knot.PrimaryZoneConfig{ACL: "acl"})
		}},
		{"cluster", func(ctx context.Context, p *knot.Provisioner) error {
			_, _, err := p.WithOwnershipStore(&memOwnership{}).ApplyCluster(ctx, primarySnapshot(pubID), nil, dnscluster.OwnedObjects{})
			if err != nil && strings.Contains(err.Error(), "differs from the applied cluster state") {
				return nil // this executor does not store what was committed
			}
			return err
		}},
		{"finalize", func(ctx context.Context, p *knot.Provisioner) error {
			return p.WithOwnershipStore(&memOwnership{}).FinalizeCluster(ctx, primarySnapshot(pubID), dnscluster.OwnedObjects{})
		}},
		{"purge", func(ctx context.Context, p *knot.Provisioner) error {
			owned := dnscluster.OwnedObjects{ObjectSet: dnscluster.ObjectSet{SecondaryZones: []string{"next.example.com"}}}
			return p.WithOwnershipStore(&memOwnership{cur: owned}).PurgeSecondary(ctx, "next.example.com", owned)
		}},
		{"dnssec", func(ctx context.Context, p *knot.Provisioner) error {
			_, err := p.SetDNSSEC(ctx, "next.example.com", true, "")
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				exec := &confExecutor{entered: make(chan struct{}), release: make(chan struct{})}
				p := knot.NewProvisioner(exec)
				first := make(chan error, 1)
				go func() { first <- p.DeleteZone(context.Background(), "held.example.com") }()
				<-exec.entered
				second := make(chan error, 1)
				go func() { second <- tc.run(context.Background(), p) }()
				synctest.Wait()
				assert.Equal(t, 1, exec.begins, "only the holder may open a transaction")
				close(exec.release)
				require.NoError(t, <-first)
				require.NoError(t, <-second)
			})
		})
	}
}

func TestConfigurationTransactionCanceledWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		exec := &confExecutor{entered: make(chan struct{}), release: make(chan struct{})}
		p := knot.NewProvisioner(exec)
		first := make(chan error, 1)
		go func() { first <- p.DeleteZone(context.Background(), "held.example.com") }()
		<-exec.entered
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		second := make(chan error, 1)
		go func() { second <- p.DeleteZone(ctx, "next.example.com") }()
		synctest.Wait()
		cancel()
		assert.ErrorIs(t, <-second, context.Canceled)
		assert.Equal(t, 1, exec.begins)
		close(exec.release)
		require.NoError(t, <-first)
		require.NoError(t, p.DeleteZone(context.Background(), "next.example.com"))
	})
}

func TestConfigurationTransactionFailureReleasesDaemon(t *testing.T) {
	for _, step := range []string{"conf-begin", "conf-unset", "conf-commit"} {
		for _, canceled := range []bool{false, true} {
			t.Run(step+map[bool]string{false: "/error", true: "/canceled"}[canceled], func(t *testing.T) {
				boom := errors.New("command failed")
				exec := &confExecutor{fail: step, failErr: boom}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if canceled {
					exec.cancel = cancel
				}
				p := knot.NewProvisioner(exec)
				require.ErrorIs(t, p.DeleteZone(ctx, "first.example.com"), boom)
				assert.False(t, exec.active, "a failed transaction must not block the next tenant")
				// A begin knotc did not answer may have opened the transaction,
				// so it is aborted like a failed mutation.
				assert.Equal(t, 1, exec.aborts)
				require.NoError(t, p.DeleteZone(context.Background(), "next.example.com"))
			})
		}
	}
}

// Knot answered the begin: it opened nothing, so nothing is aborted.
func TestConfigurationTransactionRefusedBeginIsNotAborted(t *testing.T) {
	exec := &confExecutor{active: true}
	p := knot.NewProvisioner(exec)
	require.ErrorContains(t, p.DeleteZone(context.Background(), "first.example.com"), "too many transactions")
	assert.Zero(t, exec.aborts, "never abort a transaction Knot refused to open")
	assert.True(t, exec.active)
}

func TestConfigurationTransactionReportsAbortFailure(t *testing.T) {
	boom, abortErr := errors.New("mutation failed"), errors.New("abort failed")
	exec := &confExecutor{fail: "conf-unset", failErr: boom, abortErr: abortErr}
	p := knot.NewProvisioner(exec)
	err := p.DeleteZone(context.Background(), "first.example.com")
	assert.ErrorIs(t, err, boom)
	assert.ErrorIs(t, err, abortErr)
}

// A failed commit validates the whole configuration and can echo a TSIG
// secret that the failing writer did not supply. The cluster apply's own
// key writes are covered by TestApplyClusterNeverExposesTSIGSecrets.
func TestConfigurationCommitFailureDoesNotExposeTSIGSecrets(t *testing.T) {
	const secret = "test-only-tsig-secret"
	exec := newMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		switch {
		case args[0] == "conf-read" && strings.HasPrefix(args[1], "zone["):
			return platform.CmdResult{ExitCode: 1, Stdout: "error: (invalid identifier)"}, nil
		case args[0] == "conf-commit":
			return platform.CmdResult{
				ExitCode: 1,
				Stdout:   "error: (invalid data) key[xfr].secret = " + secret,
				Stderr:   "invalid secret: " + secret,
			}, nil
		}
		return platform.CmdResult{}, nil
	})
	_, err := knot.NewProvisioner(exec).CreateZone(t.Context(), "example.com")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), secret)
	assert.ErrorContains(t, err, "exit 1")
	history := exec.History()
	assert.Equal(t, []string{"conf-abort"}, history[len(history)-1].Args)
}
