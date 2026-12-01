package knot

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

func TestSecretTransactionRejectsMalformedArguments(t *testing.T) {
	const item = "key[transfer].secret"
	valid := strings.Repeat("A", 43) + "="
	for name, args := range map[string][]string{
		"missing":          {"conf-set", item},
		"extra":            {"conf-set", item, "value", "extra"},
		"unset with value": {"conf-unset", item, "value"},
		"multiline name":   {"conf-set", "key[invalid\nname].secret", valid},
		"oversized":        {"conf-set", item, valid + valid},
		"malformed":        {"conf-set", item, strings.Repeat("!", 44)},
		"multiline value":  {"conf-set", item, "value\nnext"},
	} {
		t.Run(name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			err := NewProvisioner(exec).runKnotcInTxn(t.Context(), args...)
			require.Error(t, err)
			assert.Empty(t, exec.History(), "malformed secret commands must be rejected before execution")
		})
	}
}

func TestSecretTransactionReply(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reply  platform.CmdResult
		err    error
		wantOK bool
	}{
		{name: "acknowledgement", reply: platform.CmdResult{Stdout: "OK\n"}, wantOK: true},
		{name: "no answer"},
		{name: "extra line", reply: platform.CmdResult{Stdout: "OK\n\n"}},
		{name: "mixed answer", reply: platform.CmdResult{Stdout: "error: mock diagnostic\nOK\n"}},
		{name: "process failure", reply: platform.CmdResult{Stdout: "OK\n", Stderr: "mock diagnostic", ExitCode: 1}},
		{name: "executor failure", err: errors.New("mock diagnostic")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.RegisterInputFunc("knotc", func(string, []string) (platform.CmdResult, error) {
				return tc.reply, tc.err
			})
			err := NewProvisioner(exec).runKnotcInTxn(t.Context(), "conf-set", "key[transfer].secret", strings.Repeat("A", 43)+"=")
			if tc.wantOK {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "mock diagnostic")
		})
	}
}
