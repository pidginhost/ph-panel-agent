package db_test

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
)

// mariadbHost models the parts of a MariaDB instance the engine probes:
// which schemas exist and which localhost users exist. CREATE ... IF NOT
// EXISTS gives no usable signal, so the engine has to ask first.
type mariadbHost struct {
	schemas map[string]bool
	users   map[string]bool
}

func newMariaDBHost() *mariadbHost {
	return &mariadbHost{schemas: map[string]bool{}, users: map[string]bool{}}
}

func (h *mariadbHost) exec() *platform.MockExecutor {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("mariadb", func(args []string) (platform.CmdResult, error) {
		sql := ""
		for i, a := range args {
			if a == "-e" && i+1 < len(args) {
				sql = args[i+1]
			}
		}
		return h.handle(sql)
	})
	exec.RegisterInputFunc("mariadb", func(stdin string, _ []string) (platform.CmdResult, error) {
		return h.handle(stdin)
	})
	return exec
}

// handle answers a probe or applies a batch, whether the engine passed the
// SQL with -e or on standard input.
func (h *mariadbHost) handle(sql string) (platform.CmdResult, error) {
	upper := strings.ToUpper(sql)
	switch {
	case strings.Contains(upper, "INFORMATION_SCHEMA.SCHEMATA"):
		return platform.CmdResult{ExitCode: 0, Stdout: h.match(h.schemas, sql)}, nil
	case strings.Contains(upper, "MYSQL.USER"):
		return platform.CmdResult{ExitCode: 0, Stdout: h.match(h.users, sql)}, nil
	}
	// Apply: record what the batch would have created.
	for name := range h.pending(sql, "CREATE DATABASE IF NOT EXISTS") {
		h.schemas[name] = true
	}
	for name := range h.pending(sql, "CREATE USER IF NOT EXISTS") {
		h.users[name] = true
	}
	return platform.CmdResult{ExitCode: 0}, nil
}

// match answers the engine's existence probe for whichever quoted name
// the probe carries.
func (h *mariadbHost) match(set map[string]bool, sql string) string {
	for name := range set {
		if strings.Contains(sql, "'"+name+"'") {
			return "1\n"
		}
	}
	return ""
}

// pending extracts the object names a batch statement would create.
func (h *mariadbHost) pending(sql, prefix string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, stmt := range strings.Split(sql, ";") {
		stmt = strings.TrimSpace(stmt)
		if !strings.HasPrefix(strings.ToUpper(stmt), prefix) {
			continue
		}
		rest := strings.TrimSpace(stmt[len(prefix):])
		rest = strings.TrimSuffix(strings.SplitN(rest, "@", 2)[0], " ")
		out[strings.Trim(rest, "`'\"")] = struct{}{}
	}
	return out
}

func mariaTenant() *provisioner.TenantInfo {
	return &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		Databases: []provisioner.DatabaseInfo{
			{Name: "alice_wp", Engine: "mariadb", Username: "alice_wp", Password: "sha256:deadbeef"},
		},
		DatabaseUsers: []provisioner.DatabaseUserInfo{
			{Username: "alice_ro", Engine: "mariadb", Password: "sha256:deadbeef",
				Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: "alice_wp", Privileges: []string{"SELECT"}}}},
		},
	}
}

// The reconciler re-applies desired state every tick and treats a
// non-zero Changed as drift it corrected. This provisioner counted every
// idempotent CREATE ... IF NOT EXISTS batch, so a converged node emitted
// a drift event every five minutes forever.
func TestMariaDBProvisionIsQuietOnceConverged(t *testing.T) {
	host := newMariaDBHost()
	p := db.NewProvisioner(map[string]platform.Executor{"mariadb": host.exec()})

	tenant := mariaTenant()
	first, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 2, first.Changed, "first pass creates the database and the extra user")

	// Re-provision the same desired state, with the previous state the
	// orchestrator supplies on an update pass.
	tenant.PreviousDatabases = tenant.Databases
	tenant.PreviousDatabaseUsers = tenant.DatabaseUsers

	second, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Zero(t, second.Changed,
		"a converged node must report no drift; reporting some emits a drift event every tick")
	assert.Empty(t, second.Messages, "a no-op pass must not claim it synced anything")
}

func TestMariaDBProvisionReportsRealChanges(t *testing.T) {
	host := newMariaDBHost()
	p := db.NewProvisioner(map[string]platform.Executor{"mariadb": host.exec()})

	tenant := mariaTenant()
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	tenant.PreviousDatabases = tenant.Databases
	tenant.PreviousDatabaseUsers = append([]provisioner.DatabaseUserInfo(nil), tenant.DatabaseUsers...)

	// A privilege change is real drift.
	tenant.DatabaseUsers = []provisioner.DatabaseUserInfo{
		{Username: "alice_ro", Engine: "mariadb", Password: "sha256:deadbeef",
			Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: "alice_wp", Privileges: []string{"SELECT", "INSERT"}}}},
	}

	third, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, third.Changed, "a grant change must still be reported")
}

// A brand new tenant has no previous state at all and must report the
// database and user it created.
func TestMariaDBProvisionReportsFirstProvision(t *testing.T) {
	host := newMariaDBHost()
	p := db.NewProvisioner(map[string]platform.Executor{"mariadb": host.exec()})

	result, err := p.Provision(context.Background(), mariaTenant())
	require.NoError(t, err)
	assert.Equal(t, 2, result.Changed)
}

func TestEquivalentSplitDatabaseUserGrantsAreQuiet(t *testing.T) {
	for _, engine := range []string{"mariadb", "postgresql"} {
		t.Run(engine, func(t *testing.T) {
			command := "mariadb"
			if engine == "postgresql" {
				command = "runuser"
			}
			exec := platform.NewMockExecutor()
			exec.Register(command, platform.CmdResult{ExitCode: 0, Stdout: "1\n"}, nil)
			p := db.NewProvisioner(map[string]platform.Executor{engine: exec})

			previous := provisioner.DatabaseUserInfo{
				Username: "alice_app", Engine: engine, Password: "sha256:old",
				Grants: []provisioner.DatabaseGrantInfo{
					{DatabaseName: "alice_db", Privileges: []string{"SELECT"}},
					{DatabaseName: "alice_db", Privileges: []string{"INSERT"}},
				},
			}
			desired := provisioner.DatabaseUserInfo{
				Username: "alice_app", Engine: engine, Password: "sha256:old",
				Grants: []provisioner.DatabaseGrantInfo{
					{DatabaseName: "alice_db", Privileges: []string{"insert", "select"}},
				},
			}

			result, err := p.Provision(context.Background(), &provisioner.TenantInfo{
				DatabaseUsers:         []provisioner.DatabaseUserInfo{desired},
				PreviousDatabaseUsers: []provisioner.DatabaseUserInfo{previous},
			})
			require.NoError(t, err)
			assert.Zero(t, result.Changed,
				"splitting the same privileges across duplicate database entries does not change the effective grant set")
		})
	}
}

func TestInvalidPreviousDatabaseUserGrantsFailBeforeMutation(t *testing.T) {
	for _, engine := range []string{"mariadb", "postgresql"} {
		t.Run(engine, func(t *testing.T) {
			command := "mariadb"
			if engine == "postgresql" {
				command = "runuser"
			}
			exec := platform.NewMockExecutor()
			exec.Register(command, platform.CmdResult{ExitCode: 0, Stdout: "1\n"}, nil)
			p := db.NewProvisioner(map[string]platform.Executor{engine: exec})

			_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
				DatabaseUsers: []provisioner.DatabaseUserInfo{{
					Username: "alice_app", Engine: engine,
					Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: "alice_db", Privileges: []string{"SELECT"}}},
				}},
				PreviousDatabaseUsers: []provisioner.DatabaseUserInfo{{
					Username: "alice_app", Engine: engine,
					Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: "alice_db", Privileges: []string{"SUPER"}}},
				}},
			})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "unsupported database privilege")
			assert.Empty(t, exec.History(), "invalid state must be rejected before existence probes or DDL")
		})
	}
}

// postgresHost models the parts of a PostgreSQL instance the engine
// probes: which roles and which databases exist.
type postgresHost struct {
	roles     map[string]bool
	databases map[string]bool
}

func newPostgresHost() *postgresHost {
	return &postgresHost{roles: map[string]bool{}, databases: map[string]bool{}}
}

func (h *postgresHost) exec() *platform.MockExecutor {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("runuser", func(args []string) (platform.CmdResult, error) {
		return h.handle(args[len(args)-1])
	})
	exec.RegisterInputFunc("runuser", func(stdin string, _ []string) (platform.CmdResult, error) {
		return h.handle(stdin)
	})
	return exec
}

// handle answers a probe or applies DDL, whether the engine passed the SQL
// with -c or on standard input.
func (h *postgresHost) handle(sql string) (platform.CmdResult, error) {
	switch {
	case strings.Contains(sql, "pg_is_in_recovery"):
		return platform.CmdResult{ExitCode: 0, Stdout: "f\n"}, nil
	case strings.HasPrefix(sql, "SELECT 1 FROM pg_roles WHERE rolname="):
		return platform.CmdResult{ExitCode: 0, Stdout: h.hit(h.roles, sql)}, nil
	case strings.HasPrefix(sql, "SELECT 1 FROM pg_database WHERE datname="):
		return platform.CmdResult{ExitCode: 0, Stdout: h.hit(h.databases, sql)}, nil
	}
	if strings.Contains(sql, "CREATE ROLE ") {
		h.roles[quotedName(sql, "CREATE ROLE ")] = true
	}
	if strings.Contains(sql, "CREATE DATABASE ") {
		h.databases[quotedName(sql, "CREATE DATABASE ")] = true
	}
	return platform.CmdResult{ExitCode: 0}, nil
}

func (h *postgresHost) hit(set map[string]bool, sql string) string {
	for name := range set {
		if strings.Contains(sql, "$$"+name+"$$") {
			return "1\n"
		}
	}
	return ""
}

// quotedName pulls the double-quoted identifier that follows prefix.
func quotedName(sql, prefix string) string {
	rest := sql[strings.Index(sql, prefix)+len(prefix):]
	rest = strings.TrimPrefix(rest, `"`)
	if end := strings.Index(rest, `"`); end >= 0 {
		return rest[:end]
	}
	return rest
}

func TestPostgreSQLProvisionIsQuietOnceConverged(t *testing.T) {
	host := newPostgresHost()
	p := db.NewProvisioner(map[string]platform.Executor{"postgresql": host.exec()})

	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		Databases: []provisioner.DatabaseInfo{
			{Name: "alice_app", Engine: "postgresql", Username: "alice_app", Password: "sha256:deadbeef"},
		},
		DatabaseUsers: []provisioner.DatabaseUserInfo{
			{Username: "alice_ro", Engine: "postgresql", Password: "sha256:deadbeef",
				Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: "alice_app", Privileges: []string{"SELECT"}}}},
		},
	}

	first, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 2, first.Changed, "first pass creates the database and the extra role")

	tenant.PreviousDatabases = tenant.Databases
	tenant.PreviousDatabaseUsers = tenant.DatabaseUsers

	second, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Zero(t, second.Changed,
		"a converged node must report no drift; reporting some emits a drift event every tick")
	assert.Empty(t, second.Messages, "a no-op pass must not claim it synced anything")
}

// Database passwords stay in the desired state in plaintext so database
// browsing and grants-only reconciliation survive an agent restart. A
// change signal keyed on "is this a plaintext password" therefore fired
// on every reconcile tick. What makes a rotation real is that the
// desired password differs from the state already applied.
func TestProvisionIsQuietWithAPlaintextPassword(t *testing.T) {
	host := newMariaDBHost()
	exec := host.exec()
	p := db.NewProvisioner(map[string]platform.Executor{"mariadb": exec})

	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		Databases: []provisioner.DatabaseInfo{
			{Name: "alice_wp", Engine: "mariadb", Username: "alice_wp", Password: "plaintext-secret"},
		},
	}

	first, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, first.Changed)
	assert.Contains(t, commandInput(exec.History()), "IDENTIFIED BY 'plaintext-secret'",
		"first provision must apply the panel-supplied credential")

	tenant.PreviousDatabases = tenant.Databases
	before := len(exec.History())
	second, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Zero(t, second.Changed,
		"an unchanged plaintext password is not drift; the panel has not asked for anything new")
	assert.NotContains(t, commandInput(exec.History()[before:]), "ALTER USER",
		"a quiet result must not hide a physical password rewrite")

	// A real rotation still reports.
	tenant.Databases = []provisioner.DatabaseInfo{
		{Name: "alice_wp", Engine: "mariadb", Username: "alice_wp", Password: "rotated-secret"},
	}
	third, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, third.Changed, "a rotated password is real drift")
	assert.Contains(t, commandInput(exec.History()[before:]), "IDENTIFIED BY 'rotated-secret'",
		"a panel-driven rotation must still be applied")
}

func TestProvisionUserIsQuietWithAPlaintextPassword(t *testing.T) {
	host := newMariaDBHost()
	exec := host.exec()
	p := db.NewProvisioner(map[string]platform.Executor{"mariadb": exec})

	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		DatabaseUsers: []provisioner.DatabaseUserInfo{
			{Username: "alice_ro", Engine: "mariadb", Password: "plaintext-secret"},
		},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	tenant.PreviousDatabaseUsers = tenant.DatabaseUsers
	before := len(exec.History())
	second, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Zero(t, second.Changed)
	assert.NotContains(t, commandInput(exec.History()[before:]), "ALTER USER")

	tenant.DatabaseUsers = []provisioner.DatabaseUserInfo{
		{Username: "alice_ro", Engine: "mariadb", Password: "rotated-secret"},
	}
	before = len(exec.History())
	third, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, third.Changed)
	assert.Contains(t, commandInput(exec.History()[before:]), "IDENTIFIED BY 'rotated-secret'")
}

func TestPostgreSQLProvisionIsQuietWithAPlaintextPassword(t *testing.T) {
	host := newPostgresHost()
	exec := host.exec()
	p := db.NewProvisioner(map[string]platform.Executor{"postgresql": exec})

	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		Databases: []provisioner.DatabaseInfo{
			{Name: "alice_app", Engine: "postgresql", Username: "alice_app", Password: "plaintext-secret"},
		},
	}

	first, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, first.Changed)
	assert.Contains(t, commandInput(exec.History()), "LOGIN PASSWORD $$plaintext-secret$$")

	tenant.PreviousDatabases = tenant.Databases
	before := len(exec.History())
	second, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Zero(t, second.Changed)
	assert.NotContains(t, commandInput(exec.History()[before:]), "ALTER ROLE",
		"a quiet result must not hide a freshly salted PostgreSQL verifier rewrite")

	tenant.Databases = []provisioner.DatabaseInfo{
		{Name: "alice_app", Engine: "postgresql", Username: "alice_app", Password: "rotated-secret"},
	}
	before = len(exec.History())
	third, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, third.Changed)
	assert.Contains(t, commandInput(exec.History()[before:]), "LOGIN PASSWORD $$rotated-secret$$")
}

func TestDatabaseOwnerRenameReappliesUnchangedPassword(t *testing.T) {
	tests := []struct {
		name       string
		engineName string
		command    string
		wantSQL    string
	}{
		{
			name: "MariaDB", engineName: "mariadb", command: "mariadb",
			wantSQL: "ALTER USER 'alice_new'@'localhost' IDENTIFIED BY 'same-secret'",
		},
		{
			name: "PostgreSQL", engineName: "postgresql", command: "runuser",
			wantSQL: `ALTER ROLE "alice_new" WITH LOGIN PASSWORD $$same-secret$$`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.Register(tt.command, platform.CmdResult{ExitCode: 0, Stdout: "1\n"}, nil)
			p := db.NewProvisioner(map[string]platform.Executor{tt.engineName: exec})
			tenant := &provisioner.TenantInfo{
				PreviousDatabases: []provisioner.DatabaseInfo{{
					Name: "alice_app", Engine: tt.engineName, Username: "alice_old", Password: "same-secret",
				}},
				Databases: []provisioner.DatabaseInfo{{
					Name: "alice_app", Engine: tt.engineName, Username: "alice_new", Password: "same-secret",
				}},
			}

			result, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Equal(t, 1, result.Changed)
			assert.Contains(t, commandInput(exec.History()), tt.wantSQL,
				"an existing replacement owner must receive the desired credential")
		})
	}
}

// commandInput joins everything the engines sent their clients: arguments
// and standard input.
func commandInput(history []platform.CmdRecord) string {
	var out strings.Builder
	for _, record := range history {
		for _, arg := range record.Args {
			out.WriteString(arg)
			out.WriteByte('\n')
		}
		out.WriteString(record.Stdin)
		out.WriteByte('\n')
	}
	return out.String()
}
