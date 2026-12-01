package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

const resetSharedTenant = "01234567-89ab-4cde-8000-000000000003"

// sealedRecords are the records a node sealed under its data key, as
// bucket and key pairs.
var sealedRecords = [][2]string{
	{"certs", "acme-account"},
	{"backup_config", "current"},
	{"dovecot_master", "phpanel-webmail.password"},
	{"dovecot_master", "phpanel-webmail.salt"},
	{"shared_db", resetSharedTenant},
	{"redis_acl", "tenant-b"},
	{"dns_cluster", "desired"},
	{"dns_cluster", "applied_snapshot"},
}

// keptRecords are unsealed records the reset must leave in place.
var keptRecords = [][2]string{
	{"agent", "id"},
	{"dns_cluster", "enrolled"},
	{"dns_cluster", "generation_high_water"},
	{"dns_cluster", "generation_high_water_digest"},
	{"dns_cluster", "owned"},
	{"dns_cluster", "journal"},
}

type resetFixture struct {
	configPath, statePath, keyPath, certsDir, auditPath string
}

func newResetFixture(t *testing.T) resetFixture {
	t.Helper()
	dir := t.TempDir()
	f := resetFixture{
		configPath: filepath.Join(dir, "agent.yaml"),
		statePath:  filepath.Join(dir, "agent.state"),
		keyPath:    filepath.Join(dir, "state.key"),
		certsDir:   filepath.Join(dir, "certs"),
		auditPath:  filepath.Join(dir, "audit.log"),
	}
	data := fmt.Sprintf("certs_dir: %q\nstate:\n  path: %q\n  key_path: %q\n", f.certsDir, f.statePath, f.keyPath)
	require.NoError(t, os.WriteFile(f.configPath, []byte(data), 0o600))
	return f
}

// seedLostNode writes a state database whose data key has only its legacy
// wrapping while certs_dir holds no agent key, which the agent reports as
// ErrLegacyKeyLost.
func (f resetFixture) seedLostNode(t *testing.T) {
	t.Helper()
	store, err := state.Open(f.statePath)
	require.NoError(t, err)
	defer store.Close()
	require.NoError(t, store.Set("encryption", "encrypted_dek", bytes.Repeat([]byte{7}, 60)))
	for _, rec := range sealedRecords {
		require.NoError(t, store.Set(rec[0], rec[1], []byte("sealed under the lost data key")))
	}
	for _, rec := range keptRecords {
		require.NoError(t, store.Set(rec[0], rec[1], []byte("kept")))
	}
}

func TestResetStateKey_RequiresConfirmation(t *testing.T) {
	f := newResetFixture(t)
	f.seedLostNode(t)
	before, err := os.ReadFile(f.statePath)
	require.NoError(t, err)

	var out, errBuf bytes.Buffer
	code := runResetStateKey([]string{"--config", f.configPath, "--audit-log", f.auditPath}, &out, &errBuf)

	assert.Equal(t, exitValidationErr, code)
	assert.Contains(t, errBuf.String(), "--discard-secrets")
	after, err := os.ReadFile(f.statePath)
	require.NoError(t, err)
	assert.Equal(t, before, after)
	assert.NoFileExists(t, f.keyPath)
}

func TestResetStateKey_ResetsLostLegacyKey(t *testing.T) {
	f := newResetFixture(t)
	f.seedLostNode(t)

	var out, errBuf bytes.Buffer
	code := runResetStateKey([]string{"--config", f.configPath, "--audit-log", f.auditPath, "--discard-secrets"}, &out, &errBuf)
	require.Equal(t, exitOK, code, "stderr: %s", errBuf.String())

	report := out.String()
	assert.Contains(t, report, f.statePath+state.PreResetSuffix)
	assert.Contains(t, report, f.keyPath)
	assert.Contains(t, report, "backup settings")
	assert.Contains(t, report, resetSharedTenant)
	assert.Contains(t, report, "tenant-b")
	assert.Contains(t, report, "DNS cluster")
	assert.Contains(t, report, "DNS-01 issuance through local Knot stays refused until the panel sends the cluster snapshot again")
	rec := mustReadLastAuditRecord(t, f.auditPath)
	assert.Equal(t, "reset-state-key", rec["action"])
	assert.Equal(t, "ok", rec["result"])

	store, err := state.Open(f.statePath)
	require.NoError(t, err)
	defer store.Close()
	for _, rec := range sealedRecords {
		v, err := store.Get(rec[0], rec[1])
		require.NoError(t, err)
		assert.Nil(t, v, "%s/%s", rec[0], rec[1])
	}
	for _, rec := range keptRecords {
		v, err := store.Get(rec[0], rec[1])
		require.NoError(t, err)
		assert.Equal(t, []byte("kept"), v, "%s/%s", rec[0], rec[1])
	}
	_, err = state.NewEncryptor(store, state.AgentKeyFiles(f.keyPath, f.certsDir))
	require.NoError(t, err, "the agent opens the new data key with the new state key")
}

// A node that never took part in the DNS cluster has nothing to replay:
// the report must not tell the operator its issuance is refused.
func TestResetStateKey_NeverEnrolledNodeHasNoClusterStep(t *testing.T) {
	f := newResetFixture(t)
	store, err := state.Open(f.statePath)
	require.NoError(t, err)
	require.NoError(t, store.Set("encryption", "encrypted_dek", bytes.Repeat([]byte{7}, 60)))
	require.NoError(t, store.Set("certs", "acme-account", []byte("sealed under the lost data key")))
	require.NoError(t, store.Close())

	var out, errBuf bytes.Buffer
	code := runResetStateKey([]string{"--config", f.configPath, "--audit-log", f.auditPath, "--discard-secrets"}, &out, &errBuf)
	require.Equal(t, exitOK, code, "stderr: %s", errBuf.String())
	assert.Contains(t, out.String(), "- DNS cluster state: nothing to do; this node never joined the DNS cluster.")
	assert.NotContains(t, out.String(), "DNS-01 issuance")
	assert.NotContains(t, out.String(), "reports blocked")
}

func TestResetStateKey_RefusesRecoverableKey(t *testing.T) {
	f := newResetFixture(t)
	store, err := state.Open(f.statePath)
	require.NoError(t, err)
	_, err = state.NewEncryptor(store, state.AgentKeyFiles(f.keyPath, f.certsDir))
	require.NoError(t, err)
	require.NoError(t, store.Set("certs", "acme-account", []byte("sealed")))
	require.NoError(t, store.Close())

	var out, errBuf bytes.Buffer
	code := runResetStateKey([]string{"--config", f.configPath, "--audit-log", f.auditPath, "--discard-secrets"}, &out, &errBuf)

	assert.Equal(t, exitRuntimeErr, code)
	assert.Contains(t, errBuf.String(), "not lost")
	assert.Equal(t, "error", mustReadLastAuditRecord(t, f.auditPath)["result"])
	store, err = state.Open(f.statePath)
	require.NoError(t, err)
	defer store.Close()
	v, err := store.Get("certs", "acme-account")
	require.NoError(t, err)
	assert.Equal(t, []byte("sealed"), v)
}
