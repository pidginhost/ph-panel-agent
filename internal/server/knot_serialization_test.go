package server

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// Knot has one configuration transaction for the entire daemon, even when
// the operations address different zones. Model its rejection of overlapping
// transactions and retain committed zones independently of desired state.
type transactionalKnot struct {
	mu      sync.Mutex
	active  bool
	pending map[string]bool
	zones   map[string]bool
	entered chan struct{}
	release chan struct{}
}

func (e *transactionalKnot) Run(_ context.Context, _ string, args ...string) (platform.CmdResult, error) {
	if args[0] == "conf-set" && args[1] == "zone[alice.example.com]" {
		close(e.entered)
		<-e.release
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	switch args[0] {
	case "conf-read":
		zone := strings.TrimSuffix(strings.TrimPrefix(args[1], "zone["), "]")
		if e.zones[zone] {
			return platform.CmdResult{Stdout: args[1]}, nil
		}
		return platform.CmdResult{ExitCode: 1, Stderr: "not found"}, nil
	case "conf-begin":
		if e.active {
			return platform.CmdResult{ExitCode: 1, Stderr: "too many transactions"}, nil
		}
		e.active = true
		e.pending = make(map[string]bool)
	case "conf-set", "conf-unset":
		if !e.active {
			return platform.CmdResult{ExitCode: 1, Stderr: "no active transaction"}, nil
		}
		zone := strings.TrimSuffix(strings.TrimPrefix(args[1], "zone["), "]")
		e.pending[zone] = args[0] == "conf-set"
	case "conf-commit":
		for zone, exists := range e.pending {
			e.zones[zone] = exists
		}
		e.active = false
	case "conf-abort":
		e.active = false
	}
	return platform.CmdResult{}, nil
}

func TestApplyChange_ConcurrentKnotTransactions(t *testing.T) {
	for _, changeType := range []agentv1.ChangeType{agentv1.ChangeType_CREATE, agentv1.ChangeType_DELETE} {
		t.Run(changeType.String(), func(t *testing.T) {
			store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
			require.NoError(t, err)
			defer store.Close()
			bob := &agentv1.Tenant{Id: "bob", Username: "bob", Status: "active"}
			if changeType == agentv1.ChangeType_DELETE {
				bob.Domains = []*agentv1.Domain{{Name: "bob.example.com"}}
			}
			require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
				{Id: "alice", Username: "alice", Status: "active"}, bob,
			}}))
			synctest.Test(t, func(t *testing.T) {
				exec := &transactionalKnot{
					zones:   map[string]bool{"bob.example.com": changeType == agentv1.ChangeType_DELETE},
					entered: make(chan struct{}), release: make(chan struct{}),
				}
				reg := provisioner.NewRegistry()
				reg.Register(knot.NewProvisioner(exec))
				svc := newProvisioningService(orchestrator.New(reg, "/home", false, false, true), store, nil)
				apply := func(id string, ct agentv1.ChangeType) <-chan *agentv1.ChangeResult {
					out := make(chan *agentv1.ChangeResult, 1)
					go func() {
						res, err := svc.ApplyChange(context.Background(), &agentv1.ChangeRequest{
							TenantId: id, Type: ct,
							Change: &agentv1.ChangeRequest_Domain{Domain: &agentv1.Domain{Name: id + ".example.com"}},
						})
						assert.NoError(t, err)
						out <- res
					}()
					return out
				}
				aliceDone := apply("alice", agentv1.ChangeType_CREATE)
				<-exec.entered
				bobDone := apply("bob", changeType)
				synctest.Wait()
				close(exec.release)
				assert.True(t, (<-aliceDone).GetSuccess())
				assert.True(t, (<-bobDone).GetSuccess(), "another tenant's open Knot transaction must not fail this change")
				synctest.Wait()
				assert.True(t, exec.zones["alice.example.com"])
				assert.Equal(t, changeType == agentv1.ChangeType_CREATE, exec.zones["bob.example.com"])
			})
		})
	}
}
