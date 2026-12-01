package usage

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

func TestServiceHealthReporterEmitsBaselineAndTransitionsOnly(t *testing.T) {
	var nginxCalls int
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("systemctl", func(args []string) (platform.CmdResult, error) {
		if strings.Join(args, " ") != "is-active nginx" {
			return platform.CmdResult{ExitCode: 127, Stderr: "unexpected args"}, nil
		}
		nginxCalls++
		if nginxCalls < 3 {
			return platform.CmdResult{Stdout: "inactive\n", ExitCode: 3}, nil
		}
		return platform.CmdResult{Stdout: "active\n", ExitCode: 0}, nil
	})
	emitter := &captureEmitter{}

	reporter, err := NewServiceHealthReporter(exec, []ServiceUnit{{Name: "nginx", Unit: "nginx"}}, emitter)
	require.NoError(t, err)

	require.NoError(t, reporter.CollectAndEmit(context.Background()))
	require.NoError(t, reporter.CollectAndEmit(context.Background()))
	require.NoError(t, reporter.CollectAndEmit(context.Background()))

	events := emitter.snapshot()
	require.Len(t, events, 2)

	assert.Equal(t, "service_down", events[0].Type)
	assert.Equal(t, "error", events[0].Severity)
	assert.Equal(t, "service", events[0].ResourceType)
	assert.Equal(t, "nginx", events[0].ResourceID)
	assert.Equal(t, "inactive", events[0].Metadata["state"])
	assert.Equal(t, "unknown", events[0].Metadata["previous_state"])
	assert.Equal(t, "service-health", events[0].Metadata["runbook_key"])
	assert.Equal(t, "alerting.html#service-health-runbook", events[0].Metadata["runbook_path"])

	assert.Equal(t, "service_up", events[1].Type)
	assert.Equal(t, "info", events[1].Severity)
	assert.Equal(t, "active", events[1].Metadata["state"])
	assert.Equal(t, "inactive", events[1].Metadata["previous_state"])
}

func TestServiceHealthReporterChecksAllUnitsWhenOneFails(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("systemctl", func(args []string) (platform.CmdResult, error) {
		switch strings.Join(args, " ") {
		case "is-active postfix":
			return platform.CmdResult{}, errors.New("systemctl unavailable")
		case "is-active dovecot":
			return platform.CmdResult{Stdout: "active\n", ExitCode: 0}, nil
		default:
			return platform.CmdResult{ExitCode: 127, Stderr: "unexpected args"}, nil
		}
	})
	emitter := &captureEmitter{}

	reporter, err := NewServiceHealthReporter(exec, []ServiceUnit{
		{Name: "postfix", Unit: "postfix"},
		{Name: "dovecot", Unit: "dovecot"},
	}, emitter)
	require.NoError(t, err)

	err = reporter.CollectAndEmit(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "postfix")

	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "service_up", events[0].Type)
	assert.Equal(t, "dovecot", events[0].ResourceID)
}

func TestServiceHealthReporterNilEmitterDoesNotPanic(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("systemctl", platform.CmdResult{Stdout: "active\n", ExitCode: 0}, nil)

	reporter, err := NewServiceHealthReporter(exec, []ServiceUnit{{Name: "nginx", Unit: "nginx"}}, nil)
	require.NoError(t, err)
	assert.NoError(t, reporter.CollectAndEmit(context.Background()))
}

func TestNormalizeServiceUnitsDeduplicatesAndDerivesNames(t *testing.T) {
	got := normalizeServiceUnits([]ServiceUnit{
		{Name: " nginx ", Unit: " nginx "},
		{Name: "nginx-duplicate", Unit: "nginx"},
		{Unit: "csm.service"},
		{},
	})

	require.Len(t, got, 2)
	assert.Equal(t, ServiceUnit{Name: "nginx", Unit: "nginx"}, got[0])
	assert.Equal(t, ServiceUnit{Name: "csm", Unit: "csm.service"}, got[1])
}

func TestNewServiceHealthReporterRejectsNilExec(t *testing.T) {
	_, err := NewServiceHealthReporter(nil, nil, nil)
	assert.Error(t, err)
}
