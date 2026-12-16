package server_test

import (
	"context"
	"maps"
	"regexp"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
)

var (
	probeDatabaseRE  = regexp.MustCompile(`SCHEMA_NAME = '([^']+)'`)
	probeUserRE      = regexp.MustCompile(`mysql\.user WHERE User = '([^']+)'`)
	createDatabaseRE = regexp.MustCompile("CREATE DATABASE IF NOT EXISTS `([^`]+)`")
	dropDatabaseRE   = regexp.MustCompile("DROP DATABASE IF EXISTS `([^`]+)`")
	createUserRE     = regexp.MustCompile(`CREATE USER IF NOT EXISTS '([^']+)'`)
	dropUserRE       = regexp.MustCompile(`DROP USER IF EXISTS '([^']+)'`)
)

// fakeMariaDB keeps the databases and users the agent's statements create
// and drop, and answers existence probes from them.
type fakeMariaDB struct {
	mu      sync.Mutex
	objects map[string]bool // "database:<name>" or "user:<name>"
}

func newFakeMariaDB(objects ...string) (*fakeMariaDB, *platform.MockExecutor) {
	f := &fakeMariaDB{objects: map[string]bool{}}
	for _, obj := range objects {
		f.objects[obj] = true
	}
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("mariadb", f.run)
	exec.RegisterInputFunc("mariadb", f.input)
	return f, exec
}

// run answers a probe, which passes its SQL with -e.
func (f *fakeMariaDB) run(args []string) (platform.CmdResult, error) {
	return f.apply(args[len(args)-1])
}

// input applies DDL, which arrives on standard input.
func (f *fakeMariaDB) input(stdin string, _ []string) (platform.CmdResult, error) {
	return f.apply(stdin)
}

func (f *fakeMariaDB) apply(sql string) (platform.CmdResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for re, kind := range map[*regexp.Regexp]string{probeDatabaseRE: "database:", probeUserRE: "user:"} {
		if m := re.FindStringSubmatch(sql); m != nil {
			if f.objects[kind+m[1]] {
				return platform.CmdResult{Stdout: "1\n"}, nil
			}
			return platform.CmdResult{}, nil
		}
	}
	for _, change := range []struct {
		re     *regexp.Regexp
		kind   string
		exists bool
	}{
		{createDatabaseRE, "database:", true},
		{createUserRE, "user:", true},
		{dropDatabaseRE, "database:", false},
		{dropUserRE, "user:", false},
	} {
		for _, m := range change.re.FindAllStringSubmatch(sql, -1) {
			if change.exists {
				f.objects[change.kind+m[1]] = true
			} else {
				delete(f.objects, change.kind+m[1])
			}
		}
	}
	return platform.CmdResult{}, nil
}

func (f *fakeMariaDB) snapshot() map[string]bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.objects)
}

func aliceWithDatabases(status string) *agentv1.DesiredState {
	return &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "t-alice", Username: "alice", Status: status,
		Databases:     []*agentv1.Database{{Name: "alice_shop", Engine: "mariadb", Username: "alice_shop_u", Password: "fake-a"}},
		DatabaseUsers: []*agentv1.DatabaseUser{{Username: "alice_ro", Engine: "mariadb", Password: "fake-b"}},
	}}}
}

// A suspended tenant's database deletes are reported done and release their
// names. They must drop the objects first: otherwise a deleted user keeps its
// password and grants, and recreating a deleted name fails forever as an
// object no tenant records.
func TestSuspendedTenantDatabaseDeletesDropAndAllowRecreate(t *testing.T) {
	server, exec := newFakeMariaDB("database:alice_shop", "user:alice_shop_u", "user:alice_ro")
	f := newDBOwnershipFixtureOn(t, aliceWithDatabases("suspended"), exec)

	res := f.apply(t, &agentv1.ChangeRequest{TenantId: "t-alice", Type: agentv1.ChangeType_DELETE, Change: &agentv1.ChangeRequest_DatabaseUser{DatabaseUser: &agentv1.DatabaseUser{
		Username: "alice_ro", Engine: "mariadb",
	}}})
	require.True(t, res.Success, res.Message)
	assert.False(t, server.snapshot()["user:alice_ro"], "the deleted user must be dropped")
	res = f.apply(t, &agentv1.ChangeRequest{TenantId: "t-alice", Type: agentv1.ChangeType_DELETE, Change: &agentv1.ChangeRequest_Database{Database: &agentv1.Database{Name: "alice_shop"}}})
	require.True(t, res.Success, res.Message)
	assert.Empty(t, server.snapshot(), "the deleted database and its owner must be dropped")

	res = f.apply(t, createDatabase("t-alice", &agentv1.Database{Name: "alice_shop", Engine: "mariadb", Username: "alice_shop_u", Password: "fake-c"}))
	require.True(t, res.Success, res.Message)
	res = f.apply(t, &agentv1.ChangeRequest{TenantId: "t-alice", Type: agentv1.ChangeType_CREATE, Change: &agentv1.ChangeRequest_DatabaseUser{DatabaseUser: &agentv1.DatabaseUser{
		Username: "alice_ro", Engine: "mariadb", Password: "fake-d",
	}}})
	require.True(t, res.Success, res.Message)

	res = f.apply(t, &agentv1.ChangeRequest{TenantId: "t-alice", Type: agentv1.ChangeType_UPDATE, Change: &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{
		Id: "t-alice", Status: "active",
	}}})
	require.True(t, res.Success, res.Message)
	assert.Equal(t, map[string]bool{"database:alice_shop": true, "user:alice_shop_u": true, "user:alice_ro": true}, server.snapshot(),
		"resume creates the recreated objects")
}

// A full sync can drop a database in the same push that suspends or resumes
// its tenant. That pass is the only one that sees the removal.
func TestSyncStateStatusFlipDropsRemovedDatabaseObjects(t *testing.T) {
	for _, tc := range []struct{ from, to string }{{"active", "suspended"}, {"suspended", "active"}} {
		t.Run(tc.from+" to "+tc.to, func(t *testing.T) {
			server, exec := newFakeMariaDB("database:alice_shop", "user:alice_shop_u", "user:alice_ro")
			f := newDBOwnershipFixtureOn(t, aliceWithDatabases(tc.from), exec)

			res, err := f.client.SyncState(context.Background(), &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
				Id: "t-alice", Username: "alice", Status: tc.to,
			}}})
			require.NoError(t, err)
			require.True(t, res.Success, "%v", res.Results)
			assert.Empty(t, server.snapshot())
		})
	}
}
