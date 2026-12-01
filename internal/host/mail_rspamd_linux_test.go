//go:build linux

package host

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/config"
)

// Load the packaged modules with isolated overrides. No daemon or mail queue
// is changed, and no private signing keys are read.
func TestRspamdNetworkModulesLiveE2E(t *testing.T) {
	if os.Getenv("PHPANEL_MAIL_E2E") != "1" {
		t.Skip("set PHPANEL_MAIL_E2E=1 on the mail test VM")
	}
	rspamadm, err := exec.LookPath("rspamadm")
	require.NoError(t, err)
	dir := t.TempDir()
	local := filepath.Join(dir, "local.d")
	override := filepath.Join(dir, "override.d")
	keyMap := filepath.Join(dir, "signing_keys")
	require.NoError(t, os.WriteFile(keyMap, nil, 0600))
	ansi := regexp.MustCompile(`\x1b\[[0-9;]*m`)

	for _, tt := range []struct {
		name string
		spam string
	}{
		{name: "signing only"},
		{name: "enable spam filtering", spam: "rspamd"},
		{name: "disable spam filtering again"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := writeRspamdConfig(local, override, config.MailProvisionerConfig{Spam: tt.spam}, true)
			require.NoError(t, err)
			// Only the key map location differs from the production signer.
			signing := strings.ReplaceAll(rspamdDKIMSigningConf(true), rspamdSigningKeyMap, keyMap)
			require.NoError(t, os.WriteFile(filepath.Join(local, "dkim_signing.conf"), []byte(signing), 0600))

			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			args := []string{"--var=LOCAL_CONFDIR=" + dir, "--var=DBDIR=" + dir,
				"--var=RUNDIR=" + dir, "--var=LOGDIR=" + dir}
			check, err := exec.CommandContext(ctx, rspamadm, append(args, "configtest")...).CombinedOutput()
			require.NoError(t, err, "%s", check)
			out, err := exec.CommandContext(ctx, rspamadm, append(args, "configdump", "-m")...).CombinedOutput()
			require.NoError(t, err, "%s", out)
			states := map[string][]string{}
			for _, line := range strings.Split(ansi.ReplaceAllLiteralString(string(out), ""), "\n") {
				state, modules, found := strings.Cut(line, ": ")
				if found && strings.HasPrefix(state, "Modules ") {
					states[state] = strings.Split(modules, ", ")
				}
			}
			enabled := states["Modules enabled"]
			assert.Contains(t, enabled, "dkim")
			assert.Contains(t, enabled, "dkim_signing")
			// once_received issues PTR requests even without any DNSBL modules.
			for _, module := range []string{"arc", "asn", "dmarc", "fuzzy_check", "hfilter", "mid",
				"mime_types", "multimap", "once_received", "phishing", "rbl", "spf", "whitelist"} {
				if tt.spam == "" {
					assert.NotContains(t, enabled, module)
					assert.Contains(t, states["Modules disabled (explicitly)"], module)
				} else {
					assert.Contains(t, enabled, module)
				}
			}
		})
	}
}
