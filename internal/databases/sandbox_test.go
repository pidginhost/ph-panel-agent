package databases

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
)

// The mariadb client runs `system` and `\!` from tenant SQL unless it is in
// sandbox mode. Every client that reads tenant SQL asks for it when the
// installed client offers it, and leaves it out when an older client would
// reject the option.
func TestMariaDBClientsUseSandboxWhenOffered(t *testing.T) {
	for _, offered := range []bool{true, false} {
		t.Run(map[bool]string{true: "offered", false: "older client"}[offered], func(t *testing.T) {
			bin, cred := databaseClientTestAccount(t)
			argv := filepath.Join(bin, "argv")
			// The client runs as the tenant and appends to this file.
			require.NoError(t, os.WriteFile(argv, nil, 0o666))
			require.NoError(t, os.Chmod(argv, 0o666))
			help := "  --safe-updates      Only allow UPDATE and DELETE that uses keys.\n"
			if offered {
				help += "  --sandbox           Disallow commands that access the file system (except \\P\n"
			}
			writeDatabaseTimeoutExecutable(t, filepath.Join(bin, "mariadb"), `#!/bin/sh
if [ "$1" = --no-defaults ] && [ "$2" = --help ]; then
    printf '%s' '`+help+`'
    exit 0
fi
printf '%s\n' "$@" >> `+argv+`
cat >/dev/null
printf 'column\nvalue\n'
`)
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			db := &agentv1.Database{Name: "app_db", Username: "alice", Password: "tenant-password", Engine: "mariadb"}

			_, err := executeSQLForDatabase(context.Background(), cred, db, "SELECT 1")
			require.NoError(t, err)
			require.NoError(t, importDatabaseDump(context.Background(), cred, db, []byte("SELECT 1;")))
			require.NoError(t, NewService(nil).ImportCpanelDump(context.Background(), cred, "alice", "mariadb", db.Name, db.Username, db.Password, strings.NewReader("SELECT 1;")))

			body, err := os.ReadFile(argv)
			require.NoError(t, err)
			assert.Equal(t, map[bool]int{true: 3, false: 0}[offered], strings.Count(string(body), "--sandbox\n"))
		})
	}
}

func TestMariaDBHelpOffersSandbox(t *testing.T) {
	assert.True(t, mariadbHelpOffersSandbox("  --safe-updates      x\n  --sandbox           Disallow commands\n"))
	assert.False(t, mariadbHelpOffersSandbox("  --connect-expired-password\n                      expired password sandbox mode even if --batch was\n"))
	assert.False(t, mariadbHelpOffersSandbox(""))
}

func TestMariaDBClientsDisableStatementEchoWhenOffered(t *testing.T) {
	for _, tc := range []struct {
		name, help string
		want       []string
	}{
		{"both", "  --sandbox  x\n  --print-query-on-error  y", []string{"--sandbox", "--skip-print-query-on-error", "--batch"}},
		{"echo only", "  --print-query-on-error  y", []string{"--skip-print-query-on-error", "--batch"}},
		{"older", "  --other  see --print-query-on-error", []string{"--batch"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := t.TempDir()
			writeDatabaseTimeoutExecutable(t, filepath.Join(bin, "mariadb"), "#!/bin/sh\nprintf '%s\\n' '"+tc.help+"'\n")
			t.Setenv("PATH", bin)
			assert.Equal(t, tc.want, mariadbClientArgs(t.Context(), "--batch"))
		})
	}
}
