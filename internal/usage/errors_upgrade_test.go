package usage

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func TestErrorReporterBaselinesPHPLogOnUpgrade(t *testing.T) {
	for _, tt := range []struct {
		name         string
		history      string
		maxReadBytes int64
	}{
		{name: "complete lines", history: "old error\nolder error\n", maxReadBytes: maxLogReadBytes},
		{name: "backlog beyond read bound", history: "old error\nolder error\n", maxReadBytes: 10},
		{name: "partial historical line", history: "old error\npartial", maxReadBytes: maxLogReadBytes},
	} {
		t.Run(tt.name, func(t *testing.T) {
			store := openTestStore(t)
			require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
				Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
			}))
			homeBase, domlogsBase := t.TempDir(), t.TempDir()
			nginx := writeErrorLog(t, domlogsBase, "alice", "example.com-error.log", "old nginx error")
			home := filepath.Join(homeBase, "alice")
			php := writeHomeLog(t, homeBase, "alice", filepath.Base(provisioner.PHPFPMLogPath(home)))
			require.NoError(t, os.WriteFile(php, []byte(tt.history), 0o600))
			legacy := writeHomeLog(t, homeBase, "alice", "php-fpm-error.log", "unrelated old log")

			// An older reporter persisted nginx and the obsolete PHP filename,
			// while the actual PHP log accumulated history without an offset.
			emitter := &captureEmitter{}
			r, err := NewErrorReporter(store, homeBase, domlogsBase, emitter)
			require.NoError(t, err)
			for _, path := range []string{nginx, legacy} {
				_, _, err := r.consumeFile(filepath.Dir(path), filepath.Base(path))
				require.NoError(t, err)
			}
			r.maxReadBytes = tt.maxReadBytes
			appendErrorLog(t, nginx, "new")
			require.NoError(t, r.CollectAndEmit(context.Background()))
			events := emitter.snapshot()
			require.Len(t, events, 1)
			assert.Equal(t, "1", events[0].Metadata["error_count_5min"], "only the new nginx error belongs to this interval")

			// Restarting must retain the PHP baseline, skip any historical
			// partial line, and count only later appends to the correct file.
			r, err = NewErrorReporter(store, homeBase, domlogsBase, emitter)
			require.NoError(t, err)
			r.maxReadBytes = tt.maxReadBytes
			appendErrorLog(t, php, "", "new")
			appendErrorLog(t, legacy, "ignored", "also ignored")
			require.NoError(t, r.CollectAndEmit(context.Background()))
			events = emitter.snapshot()
			require.Len(t, events, 2)
			assert.Equal(t, "1", events[1].Metadata["error_count_5min"])
			require.NoError(t, r.CollectAndEmit(context.Background()))
			events = emitter.snapshot()
			require.Len(t, events, 3)
			assert.Equal(t, "0", events[2].Metadata["error_count_5min"])
		})
	}
}
