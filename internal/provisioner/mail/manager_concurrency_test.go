package mail

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func TestProvisionSerializesAggregateRebuild(t *testing.T) {
	exec := platform.NewMockExecutor()
	postmapStarted := make(chan struct{})
	releasePostmap := make(chan struct{})
	var firstPostmap sync.Once
	exec.RegisterFunc("postmap", func(_ []string) (platform.CmdResult, error) {
		// Hold the first postmap call whatever the goroutine order. A
		// non-blocking send dropped the signal when Provision got here
		// before the test was waiting, and the test then timed out.
		firstPostmap.Do(func() {
			close(postmapStarted)
			<-releasePostmap
		})
		return platform.CmdResult{}, nil
	})
	exec.Register("systemctl", platform.CmdResult{}, nil)
	p := NewProvisioner(exec, t.TempDir())

	done := make(chan error, 1)
	go func() {
		_, err := p.Provision(context.Background(), &provisioner.TenantInfo{Username: "serialized"})
		done <- err
	}()

	// Provision writes and syncs 16 fragment and aggregate files before
	// its first postmap. CI runs where one synced write took 0.2-0.4s
	// spent longer than a 2s bound here, so the bound only catches a hang.
	select {
	case <-postmapStarted:
	case err := <-done:
		t.Fatalf("provision returned before aggregate compilation: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("provision did not reach aggregate compilation")
	}
	lockWasFree := p.reloadMu.TryLock()
	if lockWasFree {
		p.reloadMu.Unlock()
	}
	close(releasePostmap)

	require.NoError(t, <-done)
	assert.False(t, lockWasFree,
		"fragment writes, aggregate rebuilds, and reloads must share one critical section")
}
