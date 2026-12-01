package backup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// TestSkipForeignDefaultPrivileges pins the one pg_restore entry a tenant
// cannot replay. Earlier agent versions granted a tenant's extra database
// users default privileges as the postgres superuser, so an archive of such a
// database can carry "ALTER DEFAULT PRIVILEGES FOR ROLE postgres", which only
// a member of postgres may run. The restore skips that entry rather than
// failing on it.
func TestSkipForeignDefaultPrivileges(t *testing.T) {
	listing := strings.Join([]string{
		";",
		"; Archive created at 2026-09-24 10:00:00 UTC",
		";     dbname: alice_pg",
		";",
		"215; 1259 16386 TABLE public t alice_pg",
		"3345; 0 16386 TABLE DATA public t alice_pg",
		"3346; 0 0 ACL public TABLE t alice_pg",
		"3347; 826 16390 DEFAULT ACL public DEFAULT PRIVILEGES FOR TABLES postgres",
		"3348; 826 16391 DEFAULT ACL public DEFAULT PRIVILEGES FOR TABLES alice_pg",
		"3349; 826 16392 DEFAULT ACL - DEFAULT PRIVILEGES FOR SEQUENCES alice_ro",
		// A tenant-chosen name cannot make a table look like a default ACL:
		// the entry type follows the object ids, which pg_restore writes.
		"3350; 1259 16393 TABLE public DEFAULT ACL x postgres alice_pg",
		"",
	}, "\n")

	got := skipForeignDefaultPrivileges(listing, "alice_pg")
	lines := strings.Split(got, "\n")

	assert.Contains(t, lines, "215; 1259 16386 TABLE public t alice_pg")
	assert.Contains(t, lines, "3345; 0 16386 TABLE DATA public t alice_pg")
	assert.Contains(t, lines, "3346; 0 0 ACL public TABLE t alice_pg")
	assert.Contains(t, lines, ";3347; 826 16390 DEFAULT ACL public DEFAULT PRIVILEGES FOR TABLES postgres")
	assert.Contains(t, lines, "3348; 826 16391 DEFAULT ACL public DEFAULT PRIVILEGES FOR TABLES alice_pg")
	assert.Contains(t, lines, ";3349; 826 16392 DEFAULT ACL - DEFAULT PRIVILEGES FOR SEQUENCES alice_ro")
	assert.Contains(t, lines, "3350; 1259 16393 TABLE public DEFAULT ACL x postgres alice_pg")
	assert.Contains(t, lines, "; Archive created at 2026-09-24 10:00:00 UTC", "comments pass through")
	assert.Len(t, lines, len(strings.Split(listing, "\n")), "entries are commented out, never dropped or added")
}

func TestRestoreListIsPrivateAndCannotBeChangedByTenant(t *testing.T) {
	t.Setenv("TMPDIR", "/tmp")
	path, cleanup, err := writeRestoreList("private_table_names\n", &tenantcmd.Credential{UID: 1001, GID: 1001})
	require.NoError(t, err)
	defer cleanup()
	for _, name := range []string{path, filepath.Dir(path)} {
		info, err := os.Stat(name)
		require.NoError(t, err)
		assert.Zero(t, info.Mode().Perm()&0o007, "unrelated tenants must not read or traverse the restore list")
	}
	if os.Geteuid() != 0 {
		return
	}
	for _, tc := range []struct {
		name    string
		uid     int
		command string
		args    []string
		allowed bool
	}{
		{"owner reads", 1001, "cat", []string{path}, true},
		{"other tenant cannot read", 1002, "cat", []string{path}, false},
		{"owner cannot rewrite", 1001, "sh", []string{"-c", `printf modified > "$1"`, "sh", path}, false},
		{"owner cannot replace", 1001, "rm", []string{path}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, _, err := tenantcmd.Run(context.Background(), tenantcmd.Spec{
				Timeout: time.Second, Env: tenantcmd.DatabaseEnv(), Credential: &tenantcmd.Credential{UID: tc.uid, GID: tc.uid},
			}, tc.command, tc.args...)
			if tc.allowed {
				require.NoError(t, err)
				assert.Equal(t, "private_table_names\n", out)
			} else {
				require.Error(t, err)
			}
		})
	}
}
