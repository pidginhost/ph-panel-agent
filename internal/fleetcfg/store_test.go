package fleetcfg

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func openTestStore(t *testing.T) *state.Store {
	t.Helper()
	dir := t.TempDir()
	store, err := state.Open(filepath.Join(dir, "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestOpen_RejectsNilStore(t *testing.T) {
	_, err := Open(nil)
	assert.Error(t, err)
}

func TestStore_DefaultsToEmptyOnFreshStore(t *testing.T) {
	fs, err := Open(openTestStore(t))
	require.NoError(t, err)
	assert.Equal(t, Settings{}, fs.Get())
	assert.Equal(t, "local@example.com", fs.EffectiveACMEEmail("local@example.com"))
}

func TestStore_SetPersistsAndCaches(t *testing.T) {
	store := openTestStore(t)
	fs, err := Open(store)
	require.NoError(t, err)

	require.NoError(t, fs.Set(Settings{ACMEEmail: "fleet@example.com"}))

	// In-memory cache reflects the write.
	assert.Equal(t, "fleet@example.com", fs.Get().ACMEEmail)

	// A fresh handle reading the same bbolt file rehydrates the value.
	fs2, err := Open(store)
	require.NoError(t, err)
	assert.Equal(t, "fleet@example.com", fs2.Get().ACMEEmail)
}

func TestStore_FleetWinsOverLocalFallback(t *testing.T) {
	fs, err := Open(openTestStore(t))
	require.NoError(t, err)
	require.NoError(t, fs.Set(Settings{ACMEEmail: "fleet@example.com"}))
	assert.Equal(t, "fleet@example.com", fs.EffectiveACMEEmail("local@example.com"))
}

func TestStore_EmptyFleetFallsBackToLocal(t *testing.T) {
	fs, err := Open(openTestStore(t))
	require.NoError(t, err)
	require.NoError(t, fs.Set(Settings{ACMEEmail: ""}))
	assert.Equal(t, "local@example.com", fs.EffectiveACMEEmail("local@example.com"))
}

func TestStore_NilReceiverReturnsLocal(t *testing.T) {
	var fs *Store
	assert.Equal(t, "local@example.com", fs.EffectiveACMEEmail("local@example.com"))
}

func TestStore_SignalsACMEEmailChange(t *testing.T) {
	fs, err := Open(openTestStore(t))
	require.NoError(t, err)
	changed := fs.ACMEEmailChanged()

	require.NoError(t, fs.Set(Settings{AgentTargetVersion: "1.2.3"}))
	assertNoSignal(t, changed, "a push that keeps the ACME email must not signal")

	require.NoError(t, fs.Set(Settings{ACMEEmail: "fleet@example.com"}))
	require.NoError(t, fs.Set(Settings{ACMEEmail: "other@example.com"}))
	select {
	case <-changed:
	default:
		t.Fatal("an ACME email change must signal")
	}
	assertNoSignal(t, changed, "changes the consumer has not read yet coalesce into one signal")

	require.NoError(t, fs.Set(Settings{ACMEEmail: "other@example.com", AgentUpdateChannel: "beta"}))
	assertNoSignal(t, changed, "an unchanged ACME email must not signal")
}

func assertNoSignal(t *testing.T, ch <-chan struct{}, msg string) {
	t.Helper()
	select {
	case <-ch:
		t.Fatal(msg)
	default:
	}
}
