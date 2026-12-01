package usage

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// stubExec returns a canned result for any command. Mirrors platform.Executor.
type stubExec struct {
	res platform.CmdResult
	err error
}

func (s *stubExec) Run(_ context.Context, _ string, _ ...string) (platform.CmdResult, error) {
	return s.res, s.err
}

const sampleDoveadmOutput = `Quota name                       Type    Value     Limit    %
user info@example.com            STORAGE 12345     250000   4
user info@example.com            MESSAGE 250       -        0
user admin@example.com           STORAGE 200000    250000   80
user admin@example.com           MESSAGE 4000      -        0
user noquota@example.com         STORAGE 50000     -        0
user nolimit@example.com         STORAGE 1024      -        0
user noattr                      STORAGE bad       250000   0
Username                         Quota name Type    Value  Limit     %
live@example.com                 User quota STORAGE     1 262144     0
live@example.com                 User quota MESSAGE     0      -     0
`

func TestNewMailboxReporter_RejectsNilExec(t *testing.T) {
	_, err := NewMailboxReporter(nil, nil)
	assert.Error(t, err)
}

func TestMailboxReporter_ParsesStorageRowsOnly(t *testing.T) {
	exec := &stubExec{res: platform.CmdResult{Stdout: sampleDoveadmOutput, ExitCode: 0}}
	emitter := &captureEmitter{}

	r, err := NewMailboxReporter(exec, emitter)
	require.NoError(t, err)
	require.NoError(t, r.CollectAndEmit(context.Background()))

	events := emitter.snapshot()
	require.Len(t, events, 3, "should only emit for STORAGE rows with numeric limits")

	byAddr := map[string]map[string]string{}
	for _, e := range events {
		byAddr[e.Metadata["address"]] = e.Metadata
	}
	// 12345 KiB → ceil(12345/1024) = 13 MB.
	assert.Equal(t, "13", byAddr["info@example.com"]["used_mb"])
	// 250000 KiB → ceil(250000/1024) = 245 MB.
	assert.Equal(t, "245", byAddr["info@example.com"]["quota_mb"])
	// 200000 KiB → ceil(200000/1024) = 196 MB.
	assert.Equal(t, "196", byAddr["admin@example.com"]["used_mb"])
	assert.Equal(t, "1", byAddr["live@example.com"]["used_mb"])
	assert.Equal(t, "256", byAddr["live@example.com"]["quota_mb"])
}

func TestMailboxReporter_NoQuotaRowsSkipped(t *testing.T) {
	exec := &stubExec{res: platform.CmdResult{Stdout: sampleDoveadmOutput, ExitCode: 0}}
	emitter := &captureEmitter{}

	r, err := NewMailboxReporter(exec, emitter)
	require.NoError(t, err)
	require.NoError(t, r.CollectAndEmit(context.Background()))

	events := emitter.snapshot()
	for _, e := range events {
		// noquota and nolimit had "-" limit columns; they must NOT
		// appear in the events.
		assert.NotEqual(t, "noquota@example.com", e.Metadata["address"])
		assert.NotEqual(t, "nolimit@example.com", e.Metadata["address"])
		// noattr had a non-numeric "used" — also skipped.
		assert.NotEqual(t, "noattr", e.Metadata["address"])
	}
}

func TestMailboxReporter_DoveadmFailureBubblesUp(t *testing.T) {
	exec := &stubExec{res: platform.CmdResult{ExitCode: 1, Stderr: "doveadm not found"}}
	emitter := &captureEmitter{}

	r, err := NewMailboxReporter(exec, emitter)
	require.NoError(t, err)
	err = r.CollectAndEmit(context.Background())
	assert.Error(t, err)
	assert.Empty(t, emitter.snapshot())
}

func TestMailboxReporter_NilEmitterDoesNotPanic(t *testing.T) {
	exec := &stubExec{res: platform.CmdResult{Stdout: sampleDoveadmOutput, ExitCode: 0}}
	r, err := NewMailboxReporter(exec, nil)
	require.NoError(t, err)
	assert.NoError(t, r.CollectAndEmit(context.Background()))
}
