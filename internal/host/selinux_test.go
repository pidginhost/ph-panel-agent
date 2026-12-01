package host

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEnsureRHELNginxSELinuxEnablesHomeDirsAndLabelsSocketDir(t *testing.T) {
	var calls []string
	restore := stubHostCommandOutput(t, func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(append([]string{name}, args...), " "))
		switch name {
		case "getenforce":
			return []byte("Enforcing\n"), nil
		default:
			return nil, nil
		}
	})
	defer restore()

	err := ensureRHELNginxSELinux(context.Background(), "rhel", "/run/phpanel")
	require.NoError(t, err)

	assert.Equal(t, []string{
		"getenforce",
		"setsebool -P httpd_enable_homedirs on",
		"chcon -t httpd_var_run_t /run/phpanel",
	}, calls)
}

func TestEnsureRHELNginxSELinuxSkipsDisabledSELinux(t *testing.T) {
	var calls []string
	restore := stubHostCommandOutput(t, func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(append([]string{name}, args...), " "))
		return []byte("Disabled\n"), nil
	})
	defer restore()

	err := ensureRHELNginxSELinux(context.Background(), "rhel", "/run/phpanel")
	require.NoError(t, err)

	assert.Equal(t, []string{"getenforce"}, calls)
}

func TestEnsureRHELNginxSELinuxPropagatesCommandFailures(t *testing.T) {
	restore := stubHostCommandOutput(t, func(_ context.Context, name string, _ ...string) ([]byte, error) {
		if name == "getenforce" {
			return []byte("boom"), errors.New("failed")
		}
		return nil, nil
	})
	defer restore()

	err := ensureRHELNginxSELinux(context.Background(), "rhel", "/run/phpanel")
	require.ErrorContains(t, err, "getenforce")
}

func stubHostCommandOutput(t *testing.T, fn func(context.Context, string, ...string) ([]byte, error)) func() {
	t.Helper()
	old := hostCommandOutput
	hostCommandOutput = fn
	return func() {
		hostCommandOutput = old
	}
}
