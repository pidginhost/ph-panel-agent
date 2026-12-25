package usage

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
)

type commandStubExec struct {
	results map[string]platform.CmdResult
	errs    map[string]error
}

func (s *commandStubExec) Run(_ context.Context, command string, args ...string) (platform.CmdResult, error) {
	key := command + " " + strings.Join(args, " ")
	if err := s.errs[key]; err != nil {
		return platform.CmdResult{}, err
	}
	if res, ok := s.results[key]; ok {
		return res, nil
	}
	return platform.CmdResult{ExitCode: 127, Stderr: "unexpected command: " + key}, nil
}

const samplePostqueueJSON = `{"queue_name":"deferred","queue_id":"A1","sender":"alice@example.com","recipients":[{"address":"bob@example.net"}]}
{"queue_name":"active","queue_id":"A2","sender":"carol@example.com","recipients":[{"address":"dan@example.net"}]}
{"queue_name":"deferred","queue_id":"A3","sender":"erin@example.com","recipients":[{"address":"frank@example.net"}]}
`

const sampleRspamdStatJSON = `{
  "scanned": 125,
  "learned": 2,
  "actions": {
    "reject": 3,
    "soft reject": 1,
    "add header": 7,
    "no action": 114
  }
}`

func TestNewMailOpsReporterRejectsNilExec(t *testing.T) {
	_, err := NewMailOpsReporter(nil, nil)
	assert.Error(t, err)
}

func TestMailOpsReporterEmitsQueueAndRspamdMetrics(t *testing.T) {
	exec := &commandStubExec{results: map[string]platform.CmdResult{
		"postqueue -j":           {Stdout: samplePostqueueJSON, ExitCode: 0},
		"rspamc stat --json":     {Stdout: sampleRspamdStatJSON, ExitCode: 0},
		"rspamc stat --compact":  {ExitCode: 127},
		"postqueue -p":           {ExitCode: 127},
		"rspamc stat --json -v":  {ExitCode: 127},
		"postqueue -j --verbose": {ExitCode: 127},
	}}
	emitter := &captureEmitter{}

	r, err := NewMailOpsReporter(exec, emitter)
	require.NoError(t, err)
	require.NoError(t, r.CollectAndEmit(context.Background()))

	events := emitter.snapshot()
	require.Len(t, events, 5)

	queue := events[0]
	assert.Equal(t, "mail_queue_metrics", queue.Type)
	assert.Equal(t, "mail", queue.ResourceType)
	assert.Equal(t, "postfix", queue.ResourceID)
	assert.Equal(t, "3", queue.Metadata["queue_total"])
	assert.Equal(t, "1", queue.Metadata["queue_active"])
	assert.Equal(t, "2", queue.Metadata["queue_deferred"])
	assert.Equal(t, "0", queue.Metadata["queue_hold"])

	msg := events[1]
	assert.Equal(t, "mail_queue_message", msg.Type)
	assert.Equal(t, "mail", msg.ResourceType)
	assert.Equal(t, "A1", msg.ResourceID)
	assert.Equal(t, "deferred", msg.Metadata["queue_name"])
	assert.Equal(t, "alice@example.com", msg.Metadata["sender"])
	assert.Equal(t, "bob@example.net", msg.Metadata["recipients"])

	rspamd := events[4]
	assert.Equal(t, "rspamd_metrics", rspamd.Type)
	assert.Equal(t, "mail", rspamd.ResourceType)
	assert.Equal(t, "rspamd", rspamd.ResourceID)
	assert.Equal(t, "125", rspamd.Metadata["scanned"])
	assert.Equal(t, "2", rspamd.Metadata["learned"])
	assert.Equal(t, "3", rspamd.Metadata["action_reject"])
	assert.Equal(t, "1", rspamd.Metadata["action_soft_reject"])
	assert.Equal(t, "7", rspamd.Metadata["action_add_header"])
	assert.Equal(t, "114", rspamd.Metadata["action_no_action"])
}

func TestMailOpsReporterCapsQueueMessageEvents(t *testing.T) {
	exec := &commandStubExec{results: map[string]platform.CmdResult{
		"postqueue -j":       {Stdout: samplePostqueueJSON, ExitCode: 0},
		"rspamc stat --json": {Stdout: sampleRspamdStatJSON, ExitCode: 0},
	}}
	emitter := &captureEmitter{}

	r, err := NewMailOpsReporter(exec, emitter)
	require.NoError(t, err)
	r.QueueMessageLimit = 2
	require.NoError(t, r.CollectAndEmit(context.Background()))

	count := 0
	for _, event := range emitter.snapshot() {
		if event.Type == "mail_queue_message" {
			count++
		}
	}
	assert.Equal(t, 2, count)
}

// One queued message can have thousands of recipients; its sample must stay
// small, and its row must not hide the rest of the queue.
func TestMailOpsReporterBoundsRecipientsPerMessage(t *testing.T) {
	row := `{"queue_name":"deferred","queue_id":"BIG","sender":"alice@example.com","recipients":[` +
		strings.Repeat(`{"address":"`+strings.Repeat("a", 200)+`@example.net"},`, 5999) +
		`{"address":"last@example.net"}]}`
	exec := &commandStubExec{results: map[string]platform.CmdResult{
		"postqueue -j":       {Stdout: row + "\n" + samplePostqueueJSON, ExitCode: 0},
		"rspamc stat --json": {Stdout: sampleRspamdStatJSON, ExitCode: 0},
	}}
	emitter := &captureEmitter{}
	r, err := NewMailOpsReporter(exec, emitter)
	require.NoError(t, err)
	require.NoError(t, r.CollectAndEmit(context.Background()))

	events := emitter.snapshot()
	require.Len(t, events, 6)
	assert.Equal(t, "4", events[0].Metadata["queue_total"])
	big := events[1].Metadata["recipients"]
	assert.Equal(t, "BIG", events[1].ResourceID)
	assert.Less(t, len(big), 8<<10)
	assert.True(t, strings.HasSuffix(big, ",+5980 more"), "the rest is counted: %q", big[len(big)-40:])
}

func TestMailOpsReporterEmitsSuccessfulCollectorWhenOtherFails(t *testing.T) {
	exec := &commandStubExec{
		results: map[string]platform.CmdResult{
			"rspamc stat --json": {Stdout: sampleRspamdStatJSON, ExitCode: 0},
		},
		errs: map[string]error{
			"postqueue -j": errors.New("postfix not ready"),
		},
	}
	emitter := &captureEmitter{}

	r, err := NewMailOpsReporter(exec, emitter)
	require.NoError(t, err)
	err = r.CollectAndEmit(context.Background())
	require.Error(t, err)

	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "rspamd_metrics", events[0].Type)
}

func TestMailOpsReporterNilEmitterDoesNotPanic(t *testing.T) {
	exec := &commandStubExec{results: map[string]platform.CmdResult{
		"postqueue -j":       {Stdout: samplePostqueueJSON, ExitCode: 0},
		"rspamc stat --json": {Stdout: sampleRspamdStatJSON, ExitCode: 0},
	}}

	r, err := NewMailOpsReporter(exec, nil)
	require.NoError(t, err)
	assert.NoError(t, r.CollectAndEmit(context.Background()))
}
