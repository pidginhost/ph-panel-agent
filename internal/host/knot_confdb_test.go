package host

import (
	"context"
	"errors"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type knotCommandResponse struct {
	output []byte
	err    error
}

func TestEnsureKnotListenConfdb(t *testing.T) {
	errExit := errors.New("exit status 1")
	errSocket := errors.New("connect: connection refused")
	errBegin := errors.New("transaction already exists")
	errSet := errors.New("exit status 1")
	errCommit := errors.New("semantic check failed")
	errAbort := errors.New("control timeout")

	tests := []struct {
		name        string
		responses   []knotCommandResponse
		wantChanged bool
		wantErr     string
		wantCalls   [][]string
	}{
		{
			name: "keeps an existing operator listener",
			responses: []knotCommandResponse{
				{output: []byte("server.listen = 198.51.100.8@53\n")},
			},
			wantCalls: [][]string{{"conf-read", "server.listen"}},
		},
		{
			name: "sets a missing listener transactionally",
			responses: []knotCommandResponse{
				{output: []byte("error: (item not found)\n"), err: errExit},
				{},
				{},
				{},
			},
			wantChanged: true,
			wantCalls: [][]string{
				{"conf-read", "server.listen"},
				{"conf-begin"},
				{"conf-set", "server.listen", "203.0.113.5@53", "203.0.113.6@53"},
				{"conf-commit"},
			},
		},
		{
			name: "sets an empty listener transactionally",
			responses: []knotCommandResponse{
				{},
				{},
				{},
				{},
			},
			wantChanged: true,
			wantCalls: [][]string{
				{"conf-read", "server.listen"},
				{"conf-begin"},
				{"conf-set", "server.listen", "203.0.113.5@53", "203.0.113.6@53"},
				{"conf-commit"},
			},
		},
		{
			name: "rejects a control socket failure",
			responses: []knotCommandResponse{
				{output: []byte("failed to connect to socket"), err: errSocket},
			},
			wantErr:   "read server.listen",
			wantCalls: [][]string{{"conf-read", "server.listen"}},
		},
		{
			name: "does not abort when beginning the transaction fails",
			responses: []knotCommandResponse{
				{output: []byte("error: (item not found)\n"), err: errExit},
				{output: []byte("error: (too many transactions)"), err: errBegin},
			},
			wantErr: "begin server.listen transaction",
			wantCalls: [][]string{
				{"conf-read", "server.listen"},
				{"conf-begin"},
			},
		},
		{
			name: "aborts a failed transaction",
			responses: []knotCommandResponse{
				{output: []byte("error: (item not found)\n"), err: errExit},
				{},
				{output: []byte("invalid address"), err: errSet},
				{},
			},
			wantErr: "set server.listen",
			wantCalls: [][]string{
				{"conf-read", "server.listen"},
				{"conf-begin"},
				{"conf-set", "server.listen", "203.0.113.5@53", "203.0.113.6@53"},
				{"conf-abort"},
			},
		},
		{
			name: "aborts a failed commit",
			responses: []knotCommandResponse{
				{output: []byte("error: (item not found)\n"), err: errExit},
				{},
				{},
				{output: []byte("configuration is invalid"), err: errCommit},
				{},
			},
			wantErr: "commit server.listen",
			wantCalls: [][]string{
				{"conf-read", "server.listen"},
				{"conf-begin"},
				{"conf-set", "server.listen", "203.0.113.5@53", "203.0.113.6@53"},
				{"conf-commit"},
				{"conf-abort"},
			},
		},
		{
			name: "reports an abort failure with the transaction error",
			responses: []knotCommandResponse{
				{output: []byte("error: (item not found)\n"), err: errExit},
				{},
				{output: []byte("invalid address"), err: errSet},
				{output: []byte("timeout aborting transaction"), err: errAbort},
			},
			wantErr: "abort server.listen transaction",
			wantCalls: [][]string{
				{"conf-read", "server.listen"},
				{"conf-begin"},
				{"conf-set", "server.listen", "203.0.113.5@53", "203.0.113.6@53"},
				{"conf-abort"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls [][]string
			next := 0
			run := func(_ context.Context, args ...string) ([]byte, error) {
				calls = append(calls, append([]string(nil), args...))
				require.Less(t, next, len(tt.responses), "unexpected command: %v", args)
				response := tt.responses[next]
				next++
				return response.output, response.err
			}

			changed, err := ensureKnotListenConfdb(
				context.Background(),
				[]string{"203.0.113.5@53", "203.0.113.6@53"},
				run,
			)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.wantChanged, changed)
			assert.Equal(t, tt.wantCalls, calls)
			assert.Equal(t, len(tt.responses), next)
		})
	}
}

func TestEnsureKnotListenConfdb_RejectsNoBinds(t *testing.T) {
	called := false
	run := func(_ context.Context, _ ...string) ([]byte, error) {
		called = true
		return nil, nil
	}

	changed, err := ensureKnotListenConfdb(context.Background(), nil, run)

	require.ErrorContains(t, err, "no listen addresses")
	assert.False(t, changed)
	assert.False(t, called)
}

func TestEnsureKnotDefaultTemplate(t *testing.T) {
	errExit := errors.New("exit status 1")
	tests := []struct {
		name      string
		read      map[string]knotCommandResponse
		failSet   bool
		wantSets  [][]string
		wantErr   string
		wantNoTxn bool
	}{
		{
			name: "keeps every value already on the default template",
			read: map[string]knotCommandResponse{
				"template[default].storage":         {output: []byte("template[default].storage = /srv/knot\n")},
				"template[default].file":            {output: []byte("template[default].file = %s.zone\n")},
				"template[default].journal-content": {output: []byte("template[default].journal-content = all\n")},
				"template[default].semantic-checks": {output: []byte("template[default].semantic-checks = on\n")},
			},
			wantNoTxn: true,
		},
		{
			name: "sets only the missing values",
			read: map[string]knotCommandResponse{
				"template[default].storage": {output: []byte("template[default].storage = /var/lib/knot\n")},
				"template[default].file":    {output: []byte("template[default].file = %s.zone\n")},
			},
			wantSets: [][]string{
				{"conf-set", "template[default].journal-content", "changes"},
				{"conf-set", "template[default].semantic-checks", "off"},
			},
		},
		{
			name: "creates a missing default template",
			read: map[string]knotCommandResponse{
				"template[default].storage":         {output: []byte("error: (invalid identifier) template[default].storage\n"), err: errExit},
				"template[default].file":            {output: []byte("error: (invalid identifier) template[default].file\n"), err: errExit},
				"template[default].journal-content": {output: []byte("error: (invalid identifier) template[default].journal-content\n"), err: errExit},
				"template[default].semantic-checks": {output: []byte("error: (invalid identifier) template[default].semantic-checks\n"), err: errExit},
			},
			wantSets: [][]string{
				{"conf-set", "template[default]"},
				{"conf-set", "template[default].storage", "/var/lib/knot"},
				{"conf-set", "template[default].file", "%s.zone"},
				{"conf-set", "template[default].journal-content", "changes"},
				{"conf-set", "template[default].semantic-checks", "off"},
			},
		},
		{
			name: "rejects an unreadable configuration",
			read: map[string]knotCommandResponse{
				"template[default].storage": {output: []byte("failed to connect to socket"), err: errExit},
			},
			wantErr:   "read template[default].storage",
			wantNoTxn: true,
		},
		{
			name:     "aborts a failed set",
			read:     map[string]knotCommandResponse{},
			failSet:  true,
			wantErr:  "set template[default].storage",
			wantSets: [][]string{{"conf-set", "template[default].storage", "/var/lib/knot"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var txn [][]string
			run := func(_ context.Context, args ...string) ([]byte, error) {
				switch args[0] {
				case "conf-read":
					r := tt.read[args[1]]
					return r.output, r.err
				case "conf-set":
					txn = append(txn, append([]string(nil), args...))
					if tt.failSet {
						return []byte("invalid value"), errExit
					}
				default:
					txn = append(txn, append([]string(nil), args...))
				}
				return nil, nil
			}
			err := ensureKnotDefaultTemplate(context.Background(), run)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			if tt.wantNoTxn {
				assert.Empty(t, txn)
				return
			}
			end := []string{"conf-commit"}
			if tt.failSet {
				end = []string{"conf-abort"}
			}
			want := append([][]string{{"conf-begin"}}, tt.wantSets...)
			assert.Equal(t, append(want, end), txn)
		})
	}
}

func TestKnotConfTransactionLostBegin(t *testing.T) {
	for _, step := range []string{"conf-begin", "conf-set", "conf-commit"} {
		t.Run(step, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			conf := newFakeKnotConf()
			run := func(ctx context.Context, args ...string) ([]byte, error) {
				if args[0] == "conf-abort" {
					assert.NoError(t, ctx.Err())
					deadline, bounded := ctx.Deadline()
					assert.True(t, bounded)
					assert.LessOrEqual(t, time.Until(deadline), 5*time.Second)
				}
				if args[0] == step {
					if step == "conf-begin" {
						_, err := conf.run(ctx, args...)
						require.NoError(t, err)
					}
					cancel()
					return nil, context.Canceled
				}
				return conf.run(ctx, args...)
			}
			err := knotConfTransaction(ctx, run, "test", [][]string{{"conf-set", "server.listen", "192.0.2.1"}})
			require.ErrorIs(t, err, context.Canceled)
			assert.Nil(t, conf.txn, "a canceled host setup must not block DNS provisioning")
			assert.Equal(t, 1, conf.commands("conf-abort"))
		})
	}
}

func TestKnotConfTransactionBeginProcessFailure(t *testing.T) {
	for _, tc := range []struct {
		name       string
		script     string
		opens      bool
		abortFails bool
	}{
		{"signal after begin", `kill -KILL "$$"`, true, false},
		{"daemon refusal", "exit 1", false, false},
		{"cleanup failure", `kill -KILL "$$"`, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := newFakeKnotConf()
			abortErr := errors.New("abort unavailable")
			run := func(ctx context.Context, args ...string) ([]byte, error) {
				switch args[0] {
				case "conf-begin":
					if tc.opens {
						_, err := conf.run(ctx, args...)
						require.NoError(t, err)
					}
					return exec.CommandContext(ctx, "sh", "-c", tc.script).CombinedOutput()
				case "conf-abort":
					if tc.abortFails {
						return nil, abortErr
					}
				}
				return conf.run(ctx, args...)
			}
			err := knotConfTransaction(t.Context(), run, "test", nil)
			require.Error(t, err)
			if tc.abortFails {
				require.ErrorIs(t, err, abortErr)
				assert.NotNil(t, conf.txn)
			} else {
				assert.Nil(t, conf.txn)
				if tc.opens {
					assert.Equal(t, 1, conf.commands("conf-abort"))
				} else {
					assert.Zero(t, conf.commands("conf-abort"))
				}
			}
		})
	}
}
