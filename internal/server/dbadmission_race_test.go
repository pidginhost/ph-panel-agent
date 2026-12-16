package server_test

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// probeGateExecutor is a MariaDB server on which nothing exists yet. The
// first existence probe for one database name blocks until the test opens
// the gate. Unlike MockExecutor it holds no lock while blocked, so another
// tenant's statements keep running.
type probeGateExecutor struct {
	database string
	entered  chan struct{}
	release  chan struct{}
	first    sync.Once
	opened   sync.Once
	mu       sync.Mutex
	calls    []string
}

func (e *probeGateExecutor) open() { e.opened.Do(func() { close(e.release) }) }

func (e *probeGateExecutor) Run(_ context.Context, _ string, args ...string) (platform.CmdResult, error) {
	joined := strings.Join(args, " ")
	e.mu.Lock()
	e.calls = append(e.calls, joined)
	e.mu.Unlock()
	if strings.Contains(joined, "information_schema.SCHEMATA") && strings.Contains(joined, "'"+e.database+"'") {
		gated := false
		e.first.Do(func() { gated = true })
		if gated {
			close(e.entered)
			<-e.release
		}
	}
	return platform.CmdResult{}, nil
}

// RunInput records DDL, which the engine passes on standard input.
func (e *probeGateExecutor) RunInput(ctx context.Context, stdin string, command string, args ...string) (platform.CmdResult, error) {
	return e.Run(ctx, command, append(append([]string(nil), args...), stdin)...)
}

func (e *probeGateExecutor) count(fragment string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, c := range e.calls {
		if strings.Contains(c, fragment) {
			n++
		}
	}
	return n
}

// TestConcurrentAdmissionOfOneDatabaseAdmitsOneTenant is the race per-tenant
// locking opens: two tenants' changes run in parallel, both pass the
// ownership check before either records a claim, and both probe the server.
// Only the first to record may keep the name; the other must be refused
// without running DDL.
func TestConcurrentAdmissionOfOneDatabaseAdmitsOneTenant(t *testing.T) {
	exec := &probeGateExecutor{database: "contended", entered: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(exec.open)

	reg := provisioner.NewRegistry()
	reg.Register(&noopProvisioner{name: "system"})
	reg.Register(db.NewProvisioner(map[string]platform.Executor{"mariadb": exec}))
	orch := orchestrator.New(reg, "/home", true, false, false)
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, orchestrator.SaveDesiredState(store, twoTenants(nil, nil)))
	client, _ := startProvisioningClient(t, orch, store, nil)

	aliceDone := make(chan *agentv1.ChangeResult, 1)
	go func() {
		res, err := client.ApplyChange(context.Background(), createDatabase("t-alice",
			&agentv1.Database{Name: "contended", Engine: "mariadb", Username: "alice_u"}))
		if err != nil {
			res = &agentv1.ChangeResult{Message: err.Error()}
		}
		aliceDone <- res
	}()
	select {
	case <-exec.entered: // alice passed the ownership check and is probing
	case <-time.After(10 * time.Second):
		t.Fatal("alice never probed the server")
	}

	bob, err := client.ApplyChange(context.Background(), createDatabase("t-bob",
		&agentv1.Database{Name: "contended", Engine: "mariadb", Username: "bob_u"}))
	require.NoError(t, err)
	require.True(t, bob.Success, "bob probed and claimed the free name first: %s", bob.Message)

	exec.open()
	var alice *agentv1.ChangeResult
	select {
	case alice = <-aliceDone:
	case <-time.After(10 * time.Second):
		t.Fatal("alice's change did not finish")
	}
	assert.False(t, alice.Success, "both tenants were admitted to the same database")
	assert.Contains(t, alice.Message, "another tenant")

	assert.Equal(t, 1, exec.count("CREATE DATABASE IF NOT EXISTS `contended`"), "only bob may create the database")
	saved, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	assert.Empty(t, saved.Tenants[0].Databases, "alice must not record the database")
	require.Len(t, saved.Tenants[1].Databases, 1)
}
