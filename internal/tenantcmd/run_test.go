package tenantcmd_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
)

func TestRunStreamsStdinAndSplitsOutput(t *testing.T) {
	stdout, stderr, err := tenantcmd.Run(context.Background(), tenantcmd.Spec{
		Timeout:    10 * time.Second,
		Stdin:      strings.NewReader("payload"),
		Credential: testCredential(),
	}, "sh", "-c", "cat; echo diagnostic >&2")
	require.NoError(t, err)
	require.Equal(t, "payload", stdout)
	require.Contains(t, stderr, "diagnostic")
}

func TestRunAppliesTheEnvironment(t *testing.T) {
	stdout, _, err := tenantcmd.Run(context.Background(), tenantcmd.Spec{
		Timeout:    10 * time.Second,
		Env:        []string{"PHPANEL_TEST_VALUE=set"},
		Credential: testCredential(),
	}, "sh", "-c", "printf %s \"$PHPANEL_TEST_VALUE\"")
	require.NoError(t, err)
	require.Equal(t, "set", stdout)
}

func TestRunEnforcesTheOutputCeiling(t *testing.T) {
	_, _, err := tenantcmd.Run(context.Background(), tenantcmd.Spec{
		Timeout:     10 * time.Second,
		StdoutLimit: 8,
		Credential:  testCredential(),
	}, "sh", "-c", "printf '0123456789abcdef'")
	require.ErrorIs(t, err, tenantcmd.ErrOutputLimit)
}

func TestBufferedOutputBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name       string
		command    string
		wantStdout string
		wantStderr string
		wantLimit  bool
	}{
		{"below", "printf 123; printf 456 >&2", "123", "456", false},
		{"exact", "printf 1234; printf 5678 >&2", "1234", "5678", false},
		{"stdout overflow", "printf 12345", "1234", "", true},
		{"stderr overflow", "printf 56789 >&2", "", "5678", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout, stderr, err := tenantcmd.RunBufferedLimit(context.Background(), 5*time.Second, 4, 4, "sh", "-c", tc.command)
			if tc.wantLimit {
				require.ErrorIs(t, err, tenantcmd.ErrOutputLimit)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tc.wantStdout, stdout)
			assert.Equal(t, tc.wantStderr, stderr)
		})
	}
}

func TestBufferedCancellationClosesDescendantPipes(t *testing.T) {
	for _, command := range []string{"sleep 4 & wait", "sleep 4 &"} {
		t.Run(command, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			started := time.Now()
			_, _, err := tenantcmd.RunBufferedLimit(ctx, 5*time.Second, 4, 4, "sh", "-c", command)
			require.Error(t, err)
			assert.Less(t, time.Since(started), 2*time.Second, "a descendant must not extend the command deadline")
		})
	}
}

func TestRunTimesOutWithoutADeadlineOnTheContext(t *testing.T) {
	_, _, err := tenantcmd.Run(context.Background(), tenantcmd.Spec{
		Timeout:    50 * time.Millisecond,
		Credential: testCredential(),
	}, "sleep", "5")
	require.Error(t, err)
	require.Contains(t, err.Error(), "timed out")
}

func testCredential() *tenantcmd.Credential {
	if os.Geteuid() == 0 {
		return &tenantcmd.Credential{UID: 1001, GID: 1001}
	}
	return nil
}

func TestRunDropsUserAndGroups(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires a root agent")
	}
	for _, tc := range []struct {
		name string
		cred *tenantcmd.Credential
		want string
	}{
		{"tenant", &tenantcmd.Credential{UID: 1001, GID: 1002}, "1001\n1002\n1002"},
		{"missing", nil, ""},
		{"root uid", &tenantcmd.Credential{UID: 0, GID: 1001}, ""},
		{"root gid", &tenantcmd.Credential{UID: 1001, GID: 0}, ""},
		{"unresolved", &tenantcmd.Credential{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout, _, err := tenantcmd.Run(context.Background(), tenantcmd.Spec{
				Timeout: 10 * time.Second, Credential: tc.cred,
				StdoutLimit: 1024, StderrLimit: 1024,
			}, "sh", "-c", "id -u; id -g; id -G")
			if tc.want == "" {
				require.ErrorContains(t, err, "tenant")
				require.Empty(t, stdout, "the child must not start")
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, strings.TrimSpace(stdout), "must also discard the agent's supplementary groups")
		})
	}
}

// TestRunRefusesAnUnresolvedCredentialWhenPrivileged is the guarantee the
// cPanel import depends on. It can only be observed when the test itself runs
// as root, which is also the only situation in which it matters.
func TestRunRefusesAnUnresolvedCredentialWhenPrivileged(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the refusal only applies to a root agent")
	}
	_, _, err := tenantcmd.Run(context.Background(), tenantcmd.Spec{
		Timeout: 10 * time.Second,
	}, "true")
	require.Error(t, err)
	require.False(t, errors.Is(err, tenantcmd.ErrOutputLimit))
}

// TestRunStreamsStdoutToTheCallersWriter is how a multi-gigabyte dump leaves a
// client without passing through the agent's memory.
func TestRunStreamsStdoutToTheCallersWriter(t *testing.T) {
	var out bytes.Buffer
	stdout, stderr, err := tenantcmd.Run(context.Background(), tenantcmd.Spec{
		Timeout:    10 * time.Second,
		Stdout:     &out,
		Credential: testCredential(),
	}, "sh", "-c", "printf dump-bytes; echo diagnostic >&2")
	require.NoError(t, err)
	require.Equal(t, "dump-bytes", out.String())
	require.Empty(t, stdout, "streamed output must not also be captured")
	require.Contains(t, stderr, "diagnostic")
}

// TestRunHandsAFileToTheChild covers the dump path: the agent opens the file,
// and the dropped child writes through the descriptor it could not open itself.
func TestRunHandsAFileToTheChild(t *testing.T) {
	dir, err := os.MkdirTemp("", "tenantcmd-stdout-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	require.NoError(t, os.Chmod(dir, 0o700))
	path := filepath.Join(dir, "dump")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	require.NoError(t, err)

	_, _, err = tenantcmd.Run(context.Background(), tenantcmd.Spec{
		Timeout:     10 * time.Second,
		Stdout:      f,
		StdoutLimit: 1, // does not apply to a caller-supplied writer
		Credential:  testCredential(),
	}, "sh", "-c", "printf 'larger than the capture ceiling'")
	require.NoError(t, f.Close())
	require.NoError(t, err)
	body, err := os.ReadFile(path) // #nosec G304 -- test-owned temporary path
	require.NoError(t, err)
	require.Equal(t, "larger than the capture ceiling", string(body))
}

func TestRunStreamingStillBoundsStderr(t *testing.T) {
	var out bytes.Buffer
	_, _, err := tenantcmd.Run(context.Background(), tenantcmd.Spec{
		Timeout:     10 * time.Second,
		Stdout:      &out,
		StderrLimit: 8,
		Credential:  testCredential(),
	}, "sh", "-c", "printf '0123456789abcdef' >&2")
	require.ErrorIs(t, err, tenantcmd.ErrOutputLimit)
}

// The text goes into messages sent over gRPC, which refuses other encodings.
func TestExitOutputIsUTF8(t *testing.T) {
	assert.Equal(t, "fatal: caf\uFFFD", tenantcmd.ExitOutput("fatal: caf\xe9\n"))
}
