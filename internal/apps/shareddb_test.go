package apps_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/apps"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/db"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// sharedDBFixture builds a real state.Store + Encryptor on a t.TempDir() bolt
// file so each test gets an isolated, fresh backing store. Mirrors the harness
// in internal/backupcfg/store_test.go.
func sharedDBFixture(t *testing.T) (*state.Store, *state.Encryptor) {
	t.Helper()
	dir := t.TempDir()

	keyFile := filepath.Join(dir, "agent-key.pem")
	keyData := make([]byte, 64)
	_, err := rand.Read(keyData)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyFile, keyData, 0o600))

	machineIDFile := filepath.Join(dir, "machine-id")
	require.NoError(t, os.WriteFile(machineIDFile, []byte("test-machine-id-shareddb\n"), 0o644))

	store, err := state.Open(filepath.Join(dir, "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	enc, err := state.NewEncryptor(store, state.KeyFiles{StateKey: filepath.Join(t.TempDir(), "state.key"), LegacyAgentKey: keyFile, LegacyMachineID: machineIDFile})
	require.NoError(t, err)
	return store, enc
}

// TestSharedDBEnsureCreatesAndPersists verifies that the first Ensure call:
//   - invokes ensureDB exactly once
//   - returns creds with Name == "shared_<first12hex>"
//   - stores the value encrypted (raw bytes do NOT contain the cleartext password)
func TestSharedDBEnsureCreatesAndPersists(t *testing.T) {
	store, enc := sharedDBFixture(t)

	ensureCalls := 0
	var capturedCreds apps.SharedDBCreds
	var capturedTenant string
	fakeEnsureDB := func(_ context.Context, tenant string, c apps.SharedDBCreds) error {
		ensureCalls++
		capturedTenant = tenant
		capturedCreds = c
		return nil
	}

	tenantID := "2b17e0e5-5411-4e62-b7c3-000000000001"
	mgr := apps.NewSharedDBManager(store, enc, fakeEnsureDB)
	creds, err := mgr.Ensure(context.Background(), tenantID, "mariadb")
	require.NoError(t, err)

	// ensureDB called exactly once
	assert.Equal(t, 1, ensureCalls)

	// Returned creds have correct structure
	assert.Equal(t, "shared_2b17e0e55411", creds.Name)
	assert.Equal(t, "shared_2b17e0e55411", creds.User)
	assert.Equal(t, "localhost", creds.Host)
	assert.NotEmpty(t, creds.Password)
	assert.Regexp(t, `^shared_[0-9a-f]{1,12}$`, creds.Name)

	// The creds passed to ensureDB match what was returned, and ensureDB
	// learns which tenant they are for so it can refuse a name another
	// tenant holds.
	assert.Equal(t, creds, capturedCreds)
	assert.Equal(t, tenantID, capturedTenant)

	// The raw value stored in the bucket must NOT contain the cleartext password.
	raw, err := store.Get("shared_db", tenantID)
	require.NoError(t, err)
	require.NotEmpty(t, raw, "expected a stored blob")
	assert.False(t,
		strings.Contains(string(raw), creds.Password),
		"stored blob must not contain the cleartext password",
	)
}

// TestSharedDBEnsureReusesCreds verifies that a second Ensure call returns
// the exact same credentials and does NOT call ensureDB again.
func TestSharedDBEnsureReusesCreds(t *testing.T) {
	store, enc := sharedDBFixture(t)

	ensureCalls := 0
	fakeEnsureDB := func(_ context.Context, _ string, _ apps.SharedDBCreds) error {
		ensureCalls++
		return nil
	}

	tenantID := "2b17e0e5-5411-4e62-b7c3-000000000001"
	mgr := apps.NewSharedDBManager(store, enc, fakeEnsureDB)

	first, err := mgr.Ensure(context.Background(), tenantID, "mariadb")
	require.NoError(t, err)
	require.Equal(t, 1, ensureCalls)

	second, err := mgr.Ensure(context.Background(), tenantID, "mariadb")
	require.NoError(t, err)

	// ensureDB must NOT have been called again
	assert.Equal(t, 1, ensureCalls, "ensureDB must not be called on second Ensure")

	// Credentials must be identical
	assert.Equal(t, first, second)
}

// TestSharedDBEnsureRejectsBadTenant verifies that an empty tenantID is
// rejected before any DB or store access.
func TestSharedDBEnsureRejectsBadTenant(t *testing.T) {
	cases := []struct {
		name     string
		tenantID string
	}{
		{"empty", ""},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			store, enc := sharedDBFixture(t)

			ensureCalls := 0
			fakeEnsureDB := func(_ context.Context, _ string, _ apps.SharedDBCreds) error {
				ensureCalls++
				return nil
			}

			mgr := apps.NewSharedDBManager(store, enc, fakeEnsureDB)
			_, err := mgr.Ensure(context.Background(), tc.tenantID, "mariadb")
			assert.Error(t, err, "expected error for %q", tc.tenantID)
			assert.Equal(t, 0, ensureCalls, "ensureDB must not be called for invalid tenant")
		})
	}
}

// TestSharedDBNameDerivation verifies the sharedDBName helper produces
// deterministic, SQL-safe, ≤32-char identifiers.
func TestSharedDBNameDerivation(t *testing.T) {
	cases := []struct {
		tenantID string
		want     string
	}{
		{"2b17e0e5-5411-4e62-b7c3-000000000001", "shared_2b17e0e55411"},
		{"00000000-0000-0000-0000-000000000000", "shared_000000000000"},
		{"ffffffff-ffff-ffff-ffff-ffffffffffff", "shared_ffffffffffff"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.tenantID, func(t *testing.T) {
			// Access via Ensure to test the exported path, or call sharedDBName directly
			// if exported. Since sharedDBName is unexported, test via the Ensure output.
			store, enc := sharedDBFixture(t)
			fakeEnsureDB := func(_ context.Context, _ string, _ apps.SharedDBCreds) error { return nil }
			mgr := apps.NewSharedDBManager(store, enc, fakeEnsureDB)
			creds, err := mgr.Ensure(context.Background(), tc.tenantID, "mariadb")
			require.NoError(t, err)
			assert.Equal(t, tc.want, creds.Name)
			assert.Equal(t, tc.want, creds.User)
			// Must be ≤32 chars and match SQL identifier pattern.
			assert.LessOrEqual(t, len(creds.Name), 32)
			assert.Regexp(t, `^[a-z][a-z0-9_]{0,31}$`, creds.Name)
		})
	}
}

func TestSharedDatabaseProvisioningRequiresAdmission(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(fmt.Sprint(existing), func(t *testing.T) {
			store, _ := sharedDBFixture(t)
			exec := platform.NewMockExecutor()
			out := ""
			if existing {
				out = "1\n"
			}
			exec.Register("mariadb", platform.CmdResult{Stdout: out}, nil)
			tenantID := "2b17e0e5-5411-4e62-b7c3-000000000001"
			creds := apps.SharedDBCreds{Name: db.SharedDatabaseName(tenantID), User: db.SharedDatabaseName(tenantID), Password: "pw"}
			err := apps.EnsureSharedDatabase(context.Background(), store, exec, tenantID, creds)
			if existing {
				require.ErrorIs(t, err, db.ErrUnrecordedObject)
			} else {
				require.NoError(t, err)
			}
			if !existing {
				exec.Register("mariadb", platform.CmdResult{Stdout: "1\n"}, nil)
				require.NoError(t, apps.EnsureSharedDatabase(context.Background(), store, exec, tenantID, creds))
				other := "2b17e0e5-5411-4e62-b7c3-000000000002"
				require.ErrorIs(t, apps.EnsureSharedDatabase(context.Background(), store, exec, other, creds), db.ErrOwnership)
			}
		})
	}
}

// A state key reset discards these credentials because the key that sealed
// them is gone. The shared-database keys are also the ownership record of
// databases created before admission records existed, which must survive.
func TestDiscardSealedCredentialsKeepsSharedDatabaseOwnership(t *testing.T) {
	store, enc := sharedDBFixture(t)
	ctx := context.Background()
	tenantID := "01234567-89ab-4cde-8000-000000000001"
	shared := apps.NewSharedDBManager(store, enc, func(context.Context, string, apps.SharedDBCreds) error { return nil })
	_, err := shared.Ensure(ctx, tenantID, "mariadb")
	require.NoError(t, err)
	redis := apps.NewRedisACLManager(store, enc, func(context.Context, apps.RedisACLCreds, string) error { return nil })
	_, err = redis.Ensure(ctx, "tenant-b")
	require.NoError(t, err)

	var sharedTenants, redisTenants []string
	require.NoError(t, store.Transact(func(tx *state.Tx) error {
		var err error
		sharedTenants, redisTenants, err = apps.DiscardSealedCredentials(tx)
		return err
	}))
	assert.Equal(t, []string{tenantID}, sharedTenants)
	assert.Equal(t, []string{"tenant-b"}, redisTenants)

	for _, bucket := range []string{"shared_db", "redis_acl"} {
		var keys int
		require.NoError(t, store.ForEach(bucket, func(_, _ []byte) error { keys++; return nil }))
		assert.Zero(t, keys, bucket)
	}
	name := db.SharedDatabaseName(tenantID)
	objects := []db.Object{{Engine: db.FamilyMariaDB, Kind: db.KindDatabase, Name: name}, {Engine: db.FamilyMariaDB, Kind: db.KindUser, Name: name}}
	require.NoError(t, orchestrator.RequireDatabaseObjects(store, tenantID, objects))
	require.ErrorIs(t, orchestrator.RequireDatabaseObjects(store, "other", objects), db.ErrOwnership)
}
