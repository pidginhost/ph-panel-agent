package host

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

const listedUnitFiles = "nginx.service                 enabled  enabled\n" +
	"php8.5-fpm.service            enabled  enabled\n" +
	"php8.4-fpm.service            masked   enabled\n" +
	"phpanel-agent.service         enabled  enabled\n" +
	"php85-php-fpm.service         disabled disabled\n"

// stubDistroFPMListings answers the two systemctl listings and records every
// call.
func stubDistroFPMListings(t *testing.T, unitFiles, activeUnits string, calls *[]string) func() {
	t.Helper()
	return stubHostCommandOutput(t, func(_ context.Context, name string, args ...string) ([]byte, error) {
		*calls = append(*calls, strings.Join(append([]string{name}, args...), " "))
		switch args[0] {
		case "list-unit-files":
			return []byte(unitFiles), nil
		case "list-units":
			return []byte(activeUnits), nil
		}
		return nil, nil
	})
}

const listingCalls = "systemctl list-unit-files --type=service --no-legend|" +
	"systemctl list-units --type=service --state=active,activating,deactivating,reloading --no-legend --plain"

func TestEnsureDistroPHPFPMMaskedStopsDisablesAndMasks(t *testing.T) {
	var calls []string
	defer stubDistroFPMListings(t, listedUnitFiles,
		"nginx.service loaded active running nginx\nphp8.4-fpm.service masked active running The PHP 8.4 FastCGI Process Manager\n", &calls)()

	require.NoError(t, EnsureDistroPHPFPMMasked(context.Background()))

	assert.Equal(t, append(strings.Split(listingCalls, "|"),
		"systemctl disable php8.5-fpm.service",
		"systemctl mask php8.5-fpm.service",
		"systemctl stop php8.5-fpm.service",
		// Masked while it was running: stop it.
		"systemctl stop php8.4-fpm.service",
		"systemctl disable php85-php-fpm.service",
		"systemctl mask php85-php-fpm.service",
		"systemctl stop php85-php-fpm.service",
	), calls)
}

// The reconciler runs this every pass, so a converged host costs only the
// two listings.
func TestEnsureDistroPHPFPMMaskedIsCheapWhenConverged(t *testing.T) {
	var calls []string
	defer stubDistroFPMListings(t,
		"nginx.service enabled enabled\nphp8.5-fpm.service masked enabled\nphp8.4-fpm.service masked enabled\n",
		"nginx.service loaded active running nginx\n", &calls)()

	require.NoError(t, EnsureDistroPHPFPMMasked(context.Background()))
	assert.Equal(t, strings.Split(listingCalls, "|"), calls)
}

func TestEnsureDistroPHPFPMMaskedReportsFailures(t *testing.T) {
	t.Run("listing fails", func(t *testing.T) {
		restore := stubHostCommandOutput(t, func(context.Context, string, ...string) ([]byte, error) {
			return []byte("Failed to connect to bus"), errors.New("exit status 1")
		})
		defer restore()

		err := EnsureDistroPHPFPMMasked(context.Background())
		require.ErrorContains(t, err, "list-unit-files")
		require.ErrorIs(t, err, ErrDistroPHPFPM)
	})

	t.Run("active listing fails", func(t *testing.T) {
		restore := stubHostCommandOutput(t, func(_ context.Context, _ string, args ...string) ([]byte, error) {
			if args[0] == "list-units" {
				return []byte("Failed to connect to bus"), errors.New("exit status 1")
			}
			return []byte(listedUnitFiles), nil
		})
		defer restore()

		require.ErrorContains(t, EnsureDistroPHPFPMMasked(context.Background()), "list-units")
	})

	t.Run("a failed step does not skip the mask or other units", func(t *testing.T) {
		var calls []string
		restore := stubHostCommandOutput(t, func(_ context.Context, name string, args ...string) ([]byte, error) {
			calls = append(calls, strings.Join(append([]string{name}, args...), " "))
			switch {
			case args[0] == "list-unit-files":
				return []byte(listedUnitFiles), nil
			case args[0] == "stop" && args[1] == "php8.5-fpm.service":
				return []byte("Job failed"), errors.New("exit status 1")
			}
			return nil, nil
		})
		defer restore()

		err := EnsureDistroPHPFPMMasked(context.Background())
		require.ErrorContains(t, err, "php8.5-fpm.service")
		assert.Contains(t, calls, "systemctl mask php8.5-fpm.service")
		assert.Contains(t, calls, "systemctl mask php85-php-fpm.service")
	})
}

func TestEnsureDistroPHPFPMMaskedCoversLoadedUnits(t *testing.T) {
	for _, tc := range []struct {
		name, files, loaded string
	}{
		{
			name:   "masked service still starting",
			files:  "php8.5-fpm.service masked enabled\n",
			loaded: "php8.5-fpm.service masked activating start The PHP FastCGI Process Manager\n",
		},
		{
			name:   "running service whose unit file disappeared",
			loaded: "php8.5-fpm.service not-found active running The PHP FastCGI Process Manager\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			defer stubDistroFPMListings(t, tc.files, tc.loaded, &calls)()
			require.NoError(t, EnsureDistroPHPFPMMasked(context.Background()))
			assert.Contains(t, calls, "systemctl stop php8.5-fpm.service")
			assert.Contains(t, calls, "systemctl list-units --type=service --state=active,activating,deactivating,reloading --no-legend --plain")
			if tc.files == "" {
				assert.Contains(t, calls, "systemctl mask php8.5-fpm.service")
			}
		})
	}
}

func TestValidateDistroPHPFPM(t *testing.T) {
	for _, tc := range []struct {
		name       string
		system     string
		result     platform.CmdResult
		err        error
		wantStatus BootstrapValidationStatus
		wantDetail string
	}{
		{
			name:       "no distro pool running",
			result:     platform.CmdResult{Stdout: "nginx.service loaded active running nginx\nphpanel-agent.service loaded active running PHPanel Server Agent\n"},
			wantStatus: ValidationStatusPass,
		},
		{
			name:       "distro pool running",
			result:     platform.CmdResult{Stdout: "nginx.service loaded active running nginx\nphp8.5-fpm.service loaded active running The PHP 8.5 FastCGI Process Manager\n"},
			wantStatus: ValidationStatusFail,
			wantDetail: "php8.5-fpm.service",
		},
		{
			name:       "remi pool running",
			result:     platform.CmdResult{Stdout: "php85-php-fpm.service loaded active running The PHP FastCGI Process Manager\n"},
			wantStatus: ValidationStatusFail,
			wantDetail: "php85-php-fpm.service",
		},
		{
			name:       "systemctl exits non-zero",
			result:     platform.CmdResult{ExitCode: 1, Stderr: "Failed to connect to bus"},
			wantStatus: ValidationStatusFail,
		},
		{
			name:       "systemctl cannot run",
			err:        errors.New("systemctl not found"),
			wantStatus: ValidationStatusFail,
		},
		{
			name:       "system provisioner disabled",
			system:     "none",
			wantStatus: ValidationStatusSkip,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("systemctl", func(args []string) (platform.CmdResult, error) {
				assert.Equal(t, []string{"list-units", "--type=service", "--state=active,activating,deactivating,reloading", "--no-legend", "--plain"}, args)
				return tc.result, tc.err
			})
			cfg := validationConfig()
			if tc.system != "" {
				cfg.Provisioners.System = tc.system
			}
			var checks []BootstrapValidationCheck
			validateDistroPHPFPM(context.Background(), exec, cfg, func(name string, status BootstrapValidationStatus, detail string) {
				checks = append(checks, BootstrapValidationCheck{Name: name, Status: status, Detail: detail})
			})

			require.Len(t, checks, 1)
			assert.Equal(t, "distro php-fpm", checks[0].Name)
			assert.Equal(t, tc.wantStatus, checks[0].Status, checks[0].Detail)
			assert.Contains(t, checks[0].Detail, tc.wantDetail)
		})
	}
}
