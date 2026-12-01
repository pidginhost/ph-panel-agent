//go:build linux

package databases

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// TestImportCpanelDumpCannotRunCommandsAsRootE2E is the live proof behind the
// database half of the cPanel migration fix. A cPanel dump is authored end to
// end by whoever owned the source account, and the mariadb client acts on
// meta-commands read from its input, so `system <cmd>` in a dump runs whatever
// the client runs as. Verified against a real MariaDB: fed to a root client
// the command succeeds; fed through the tenant's own account it is refused.
//
// Needs a live MariaDB and root, so it is opt-in. Set up before running:
//
//	CREATE DATABASE bob_wp;
//	CREATE USER 'bob_wp'@'localhost' IDENTIFIED BY 's3cret';
//	GRANT ALL ON bob_wp.* TO 'bob_wp'@'localhost';
//
// plus a system account for the tenant, named by PHPANEL_DB_E2E_TENANT_UID/GID.
func TestImportCpanelDumpCannotRunCommandsAsRootE2E(t *testing.T) {
	if os.Getenv("PHPANEL_DB_E2E") != "1" {
		t.Skip("set PHPANEL_DB_E2E=1 to run the live database privilege-drop test")
	}
	if os.Geteuid() != 0 {
		t.Skip("the drop only happens under a root agent, which is what this checks")
	}
	if _, err := exec.LookPath("mariadb"); err != nil {
		t.Skipf("mariadb client not found: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	uid := envInt(t, "PHPANEL_DB_E2E_TENANT_UID")
	gid := envInt(t, "PHPANEL_DB_E2E_TENANT_GID")

	// The negative check needs a positive control: a failed connection, a
	// missing client, or a refused launch must not count as a successful drop.
	cred := &tenantcmd.Credential{UID: uid, GID: gid}
	db := &agentv1.Database{
		Name: envString(t, "PHPANEL_DB_E2E_DATABASE"), Username: envString(t, "PHPANEL_DB_E2E_USERNAME"),
		Password: envString(t, "PHPANEL_DB_E2E_PASSWORD"),
	}
	resp, err := executeMySQL(ctx, cred, db, "SELECT 1 AS connected")
	require.NoError(t, err)
	require.Len(t, resp.Rows, 1)
	require.Equal(t, "1", resp.Rows[0].Values[0].Value)

	offersSandbox := slices.Contains(mariadbClientArgs(ctx), "--sandbox")
	modes := []bool{false}
	if offersSandbox {
		modes = append(modes, true)
	}
	for _, sandboxed := range modes {
		t.Run(map[bool]string{false: "privilege drop", true: "sandbox refusal"}[sandboxed], func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "root-only-marker")
			tenantDir, err := os.MkdirTemp("/tmp", "phpanel-cpanel-import-e2e-")
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, os.RemoveAll(tenantDir)) })
			require.NoError(t, os.Chown(tenantDir, uid, gid))
			tenantMarker := filepath.Join(tenantDir, "tenant-marker")

			svc := NewService(nil)
			if offersSandbox && !sandboxed {
				// Sandbox refusal alone would also pass for a root client.
				// Override the real client's sandbox only in this control so
				// the same import path must independently prove its uid drop.
				svc.runImport = func(ctx context.Context, cred *tenantcmd.Credential, env []string, dump io.Reader, command string, args ...string) (string, error) {
					return runCpanelImportCommand(ctx, cred, env, dump, command, append([]string{"--skip-sandbox"}, args...)...)
				}
			}
			// A semicolon ends MariaDB's client command before the second
			// touch. Keep both writes in one shell command with && instead.
			payload := "system touch '" + tenantMarker + "' && touch '" + marker + "'\nSELECT 1;\n"
			if !sandboxed {
				// Prove that the entire payload, including the root-only write,
				// runs when the real client retains the agent's root identity.
				command, args, env, err := cpanelImportCommand("mariadb", db.Name, db.Username, db.Password)
				require.NoError(t, err)
				if offersSandbox {
					args = append([]string{"--skip-sandbox"}, args...)
				}
				control := exec.CommandContext(ctx, command, args...)
				control.Env = env
				control.Stdin = strings.NewReader(payload)
				require.NoError(t, control.Run())
				require.FileExists(t, tenantMarker, "the root control must execute both shell commands")
				require.FileExists(t, marker, "the payload must reach the root-only write")
				require.NoError(t, os.Remove(tenantMarker))
				require.NoError(t, os.Remove(marker))
			}
			importErr := svc.ImportCpanelDump(ctx, cred, "alice", "mariadb", db.Name, db.Username, db.Password, strings.NewReader(payload))
			if sandboxed {
				require.ErrorContains(t, importErr, "sandbox mode", "the sandboxed client must refuse the dump's shell command")
				require.NoFileExists(t, tenantMarker, "sandbox mode must refuse every client shell command")
			} else {
				require.FileExists(t, tenantMarker, "client must execute the tenant-writable control; import error: %v", importErr)
			}

			_, err = os.Stat(marker)
			require.True(t, os.IsNotExist(err), "a dump's client meta-command must not run as root")
		})
	}
}

func envString(t *testing.T, key string) string {
	t.Helper()
	value := os.Getenv(key)
	if value == "" {
		t.Skipf("%s is required for the live database privilege-drop test", key)
	}
	return value
}

func envInt(t *testing.T, key string) int {
	t.Helper()
	value := envString(t, key)
	n, err := strconv.ParseUint(value, 10, 32)
	require.NoError(t, err, "%s must be a numeric uid/gid", key)
	require.True(t, n > 0 && n < 1<<32-1, "%s must name an unprivileged account", key)
	return int(n)
}
