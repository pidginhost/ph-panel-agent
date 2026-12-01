package reconciler_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/reconciler"
)

// waitingIssuer stands for an SSL stage whose DNS-01 order waits for the
// challenge record to reach every nameserver. Without a batch it waits
// inside the pass, as an issuance under the tenant lock would.
type waitingIssuer struct {
	entered, release chan struct{}
	once             sync.Once
	mu               sync.Mutex
	installed        []string
}

func (w *waitingIssuer) order(context.Context) ([]byte, []byte, error) {
	w.once.Do(func() { close(w.entered) })
	<-w.release
	return []byte("cert"), []byte("key"), nil
}

func (w *waitingIssuer) Name() string { return "system" }
func (w *waitingIssuer) Provision(ctx context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	cert := []byte(nil)
	if batch := provisioner.IssueBatchFrom(ctx); batch != nil {
		res, ok := batch.Result("order")
		if !ok {
			batch.Request("order", w.order)
			return &provisioner.Result{}, nil
		}
		cert = res.Cert
	} else {
		cert, _, _ = w.order(ctx)
	}
	w.mu.Lock()
	w.installed = append(w.installed, t.Username+":"+string(cert))
	w.mu.Unlock()
	return &provisioner.Result{Changed: 1}, nil
}
func (w *waitingIssuer) Deprovision(context.Context, *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{}, nil
}
func (w *waitingIssuer) Suspend(context.Context, *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{}, nil
}
func (w *waitingIssuer) Resume(context.Context, *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{}, nil
}
func (w *waitingIssuer) Validate(context.Context) error { return nil }

// A tenant's DNS change must not wait behind its DNS-01 wait: the tenant
// lock is free while the order waits, and the pass that installs the
// certificate reads the tenant as the change left it.
func TestTenantChangeProceedsDuringDNS01Wait(t *testing.T) {
	iss := &waitingIssuer{entered: make(chan struct{}), release: make(chan struct{})}
	orch, store := outcomeFixture(t, iss, &agentv1.Tenant{Id: "t1", Username: "alice", Status: "active"})

	r, err := reconciler.New(orch, store, time.Hour, nil)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		r.Run(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		closeOnce(iss.release)
		<-done
	}()

	select {
	case <-iss.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the order never started")
	}
	changed := make(chan struct{})
	go func() {
		changeTenant(t, store, "t1", &agentv1.Tenant{Id: "t1", Username: "alice2", Status: "active"})
		close(changed)
	}()
	select {
	case <-changed:
	case <-time.After(5 * time.Second):
		t.Fatal("the tenant change waited for the DNS-01 wait")
	}

	closeOnce(iss.release)
	require.Eventually(t, func() bool {
		iss.mu.Lock()
		defer iss.mu.Unlock()
		return len(iss.installed) > 0
	}, 10*time.Second, 10*time.Millisecond)
	iss.mu.Lock()
	assert.Equal(t, []string{"alice2:cert"}, iss.installed, "installed by a pass that read the change")
	iss.mu.Unlock()
}

var releaseMu sync.Mutex

func closeOnce(ch chan struct{}) {
	releaseMu.Lock()
	defer releaseMu.Unlock()
	select {
	case <-ch:
	default:
		close(ch)
	}
}
