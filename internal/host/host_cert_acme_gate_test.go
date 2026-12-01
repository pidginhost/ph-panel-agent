package host

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/acme"
	"github.com/pidginhost/phpanel-server-agent/internal/config"
)

// The ACME email can arrive from the panel over SetFleetConfig rather
// than from agent.yaml. main.go resolves the two into the address used
// to build the ACME client, so the configured client is the authoritative
// precondition and the local email field may legitimately be empty.
func TestHostCertPreconditions(t *testing.T) {
	client := acme.NewClient(nil, "admin@example.test", "letsencrypt")

	tests := []struct {
		name    string
		cfg     *config.Config
		client  *acme.Client
		wantErr string
	}{
		{
			name:   "fleet-configured client does not require local email",
			cfg:    &config.Config{},
			client: client,
		},
		{
			name:   "client following the fleet email does not require local email",
			cfg:    &config.Config{},
			client: acme.NewClient(nil, "", "letsencrypt").WithEmailSource(func() string { return "fleet@example.test" }),
		},
		{
			name:    "client without an email is refused",
			cfg:     &config.Config{},
			client:  acme.NewClient(nil, "", "letsencrypt").WithEmailSource(func() string { return "" }),
			wantErr: "no ACME email",
		},
		{
			name:    "nil client is refused even when local email exists",
			cfg:     &config.Config{SSL: config.SSLConfig{ACME: config.ACMEConfig{Email: "admin@example.test"}}},
			wantErr: "ACME not configured",
		},
		{
			name:    "nil config is refused",
			client:  client,
			wantErr: "no config",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := hostCertPreconditions(tc.cfg, tc.client)
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}
