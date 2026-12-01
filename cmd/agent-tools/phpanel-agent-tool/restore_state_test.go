package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// restoreFixture writes a minimal agent.yaml pointing state.path at a
// temp file and builds a valid snapshot to restore from. It returns the
// config path, the (not-yet-created) state path, and the snapshot path.
func restoreFixture(t *testing.T) (configPath, statePath, snapPath, auditPath string) {
	t.Helper()
	dir := t.TempDir()
	statePath = filepath.Join(dir, "agent.state")
	configPath = filepath.Join(dir, "agent.yaml")
	require.NoError(t, os.WriteFile(configPath, []byte("state:\n  path: "+statePath+"\n"), 0o600))
	auditPath = filepath.Join(dir, "audit.log")

	// Build a real snapshot from a seeded source store.
	srcPath := filepath.Join(dir, "source.state")
	src, err := state.Open(srcPath)
	require.NoError(t, err)
	require.NoError(t, src.Set("agent", "id", []byte("node-xyz")))
	snapPath = filepath.Join(dir, "agent.state.snapshot")
	_, err = src.SnapshotToFile(snapPath)
	require.NoError(t, err)
	require.NoError(t, src.Close())
	return configPath, statePath, snapPath, auditPath
}

type failingPromptReader struct{}

func (failingPromptReader) Read([]byte) (int, error) {
	return 0, errors.New("input unavailable")
}

func TestRestoreState_MissingFrom(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := runRestoreState([]string{"--config", "/tmp/x.yaml"}, strings.NewReader(""), &out, &errBuf)
	assert.Equal(t, exitValidationErr, code)
	assert.Contains(t, errBuf.String(), "--from is required")
}

func TestRestoreState_YesHappyPath(t *testing.T) {
	configPath, statePath, snapPath, auditPath := restoreFixture(t)
	var out, errBuf bytes.Buffer
	code := runRestoreState(
		[]string{"--config", configPath, "--from", snapPath, "--audit-log", auditPath, "--yes"},
		strings.NewReader(""), &out, &errBuf)
	require.Equal(t, exitOK, code, "stderr: %s", errBuf.String())

	restored, err := state.Open(statePath)
	require.NoError(t, err)
	defer restored.Close()
	got, err := restored.Get("agent", "id")
	require.NoError(t, err)
	assert.Equal(t, []byte("node-xyz"), got)
	assert.Contains(t, out.String(), "restored agent state")
}

func TestRestoreState_BadSnapshot(t *testing.T) {
	configPath, _, _, auditPath := restoreFixture(t)
	bad := filepath.Join(t.TempDir(), "bad")
	require.NoError(t, os.WriteFile(bad, []byte("junk"), 0o600))

	var out, errBuf bytes.Buffer
	code := runRestoreState(
		[]string{"--config", configPath, "--from", bad, "--audit-log", auditPath, "--yes"},
		strings.NewReader(""), &out, &errBuf)
	assert.Equal(t, exitRuntimeErr, code)
}

func TestRestoreState_PromptRejected(t *testing.T) {
	configPath, statePath, snapPath, auditPath := restoreFixture(t)
	var out, errBuf bytes.Buffer
	code := runRestoreState(
		[]string{"--config", configPath, "--from", snapPath, "--audit-log", auditPath},
		strings.NewReader("no\n"), &out, &errBuf)
	assert.Equal(t, exitValidationErr, code)
	assert.NoFileExists(t, statePath, "rejected restore must not touch state")
}

func TestRestoreState_PromptReadErrorDoesNotTouchState(t *testing.T) {
	configPath, statePath, snapPath, auditPath := restoreFixture(t)
	var out, errBuf bytes.Buffer
	code := runRestoreState(
		[]string{"--config", configPath, "--from", snapPath, "--audit-log", auditPath},
		failingPromptReader{}, &out, &errBuf)

	assert.Equal(t, exitRuntimeErr, code)
	assert.Contains(t, errBuf.String(), "read confirmation")
	assert.NoFileExists(t, statePath, "failed prompt read must not touch state")
	rec := mustReadLastAuditRecord(t, auditPath)
	assert.Equal(t, "restore-state", rec["action"])
	assert.Equal(t, "error", rec["result"])
	assert.Contains(t, rec["message"], "read confirmation")
}

func TestRestoreState_PromptAccepted(t *testing.T) {
	configPath, statePath, snapPath, auditPath := restoreFixture(t)
	var out, errBuf bytes.Buffer
	code := runRestoreState(
		[]string{"--config", configPath, "--from", snapPath, "--audit-log", auditPath},
		strings.NewReader("yes\n"), &out, &errBuf)
	require.Equal(t, exitOK, code, "stderr: %s", errBuf.String())
	assert.FileExists(t, statePath)
}
