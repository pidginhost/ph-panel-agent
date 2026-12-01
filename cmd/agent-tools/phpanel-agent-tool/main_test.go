package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"

	"github.com/pidginhost/phpanel-server-agent/internal/config"
)

func TestProvisionerRejectsUnsafeStateKeyBeforeOpeningState(t *testing.T) {
	for _, location := range []string{"certs", "snapshot"} {
		t.Run(location, func(t *testing.T) {
			dir := t.TempDir()
			certs := filepath.Join(dir, "certs")
			dbPath := filepath.Join(dir, "agent.state")
			keyPath := filepath.Join(certs, "state.key")
			if location == "snapshot" {
				keyPath = dbPath + ".snapshot"
			}
			cfgPath := filepath.Join(dir, "agent.yaml")
			data := fmt.Sprintf("certs_dir: %q\nstate:\n  path: %q\n  key_path: %q\n", certs, dbPath, keyPath)
			require.NoError(t, os.WriteFile(cfgPath, []byte(data), 0o600))
			_, err := newProvisioner(cfgPath)
			require.ErrorContains(t, err, "state.key_path")
			assert.NoFileExists(t, keyPath)
			assert.NoFileExists(t, dbPath, "the tool must validate before mutating either state file")
		})
	}
}

func TestOperatorDefaultsKeepStateKeyOutsideCertificateDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte("{}"), 0o600))
	cfg, err := config.Load(path)
	require.NoError(t, err)
	require.NoError(t, cfg.ValidateStateKeyPath())
}

func TestProvisionerReleasesStateAfterInvalidKey(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "agent.state")
	keyPath := filepath.Join(dir, "state.key")
	require.NoError(t, os.WriteFile(keyPath, []byte("short"), 0o600))
	cfgPath := filepath.Join(dir, "agent.yaml")
	data := fmt.Sprintf("certs_dir: %q\nstate:\n  path: %q\n  key_path: %q\n", filepath.Join(dir, "certs"), dbPath, keyPath)
	require.NoError(t, os.WriteFile(cfgPath, []byte(data), 0o600))
	_, err := newProvisioner(cfgPath)
	require.ErrorContains(t, err, "32 bytes")
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: 100 * time.Millisecond})
	require.NoError(t, err, "failed encryptor initialization must release the database lock")
	require.NoError(t, db.Close())
}

// TestRun_NoArgsPrintsUsage covers the bare-invocation path. The
// help text must list both subcommands so an operator who runs the
// binary by accident knows what is available.
func TestRun_NoArgsPrintsUsage(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run(nil, &out, &errBuf)
	assert.Equal(t, exitValidationErr, code)
	combined := errBuf.String() + out.String()
	assert.Contains(t, combined, "rotate-dovecot-master")
	assert.Contains(t, combined, "remove-dovecot-master")
	assert.Contains(t, combined, "unblock-maildir-migrating")
}

// TestRun_UnknownSubcommandRejected guards against silent typos.
func TestRun_UnknownSubcommandRejected(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"frobnicate"}, &out, &errBuf)
	assert.Equal(t, exitValidationErr, code)
	assert.Contains(t, errBuf.String(), `unknown subcommand "frobnicate"`)
}

// TestRun_HelpFlag exits 0 and prints usage to stdout.
func TestRun_HelpFlag(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"--help"}, &out, &errBuf)
	assert.Equal(t, exitOK, code)
	assert.Contains(t, out.String(), "phpanel-agent-tool")
}

func TestRun_SubcommandHelpFlagExitsOK(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{
			name: "rotate",
			args: []string{"rotate-dovecot-master", "--help"},
		},
		{
			name: "remove",
			args: []string{"remove-dovecot-master", "--help"},
		},
		{
			name: "unblock",
			args: []string{"unblock-maildir-migrating", "--help"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer

			code := run(tc.args, &out, &errBuf)

			assert.Equal(t, exitOK, code)
			assert.Contains(t, errBuf.String()+out.String(), "Usage of")
		})
	}
}

// TestRun_RotateRejectsWrongUser is the validation gate that prevents
// the tool from touching any other master entry by typo. It must
// short-circuit before any state-store access.
func TestRun_RotateRejectsWrongUser(t *testing.T) {
	audit := filepath.Join(t.TempDir(), "audit.log")
	var out, errBuf bytes.Buffer
	code := run([]string{"rotate-dovecot-master", "--user", "wrong-user", "--audit-log", audit}, &out, &errBuf)
	assert.Equal(t, exitValidationErr, code)
	assert.Contains(t, errBuf.String(), `--user must be "phpanel-webmail"`)
	assert.NotContains(t, errBuf.String(), "wrong-user-password",
		"error must not echo back anything that could be a credential")

	rec := mustReadLastAuditRecord(t, audit)
	assert.Equal(t, "rotate-dovecot-master", rec["action"])
	assert.Equal(t, "<unsupported>", rec["user"])
	assert.Equal(t, "rejected", rec["result"])
}

func TestRun_RotateRejectsSecretLikeWrongUserWithoutLeaking(t *testing.T) {
	secretLikeUser := strings.Repeat("A", 43)
	audit := filepath.Join(t.TempDir(), "audit.log")
	var out, errBuf bytes.Buffer

	code := run([]string{"rotate-dovecot-master", "--user", secretLikeUser, "--audit-log", audit}, &out, &errBuf)

	assert.Equal(t, exitValidationErr, code)
	assert.NotContains(t, errBuf.String(), secretLikeUser)
	data, readErr := os.ReadFile(audit)
	require.NoError(t, readErr)
	assert.NotContains(t, string(data), secretLikeUser)
	rec := mustReadLastAuditRecord(t, audit)
	assert.Equal(t, "<unsupported>", rec["user"])
}

// TestRun_RemoveRejectsWrongUser mirrors the rotate variant.
func TestRun_RemoveRejectsWrongUser(t *testing.T) {
	audit := filepath.Join(t.TempDir(), "audit.log")
	var out, errBuf bytes.Buffer
	code := run([]string{"remove-dovecot-master", "--user", "other", "--audit-log", audit}, &out, &errBuf)
	assert.Equal(t, exitValidationErr, code)
	assert.Contains(t, errBuf.String(), `--user must be "phpanel-webmail"`)

	rec := mustReadLastAuditRecord(t, audit)
	assert.Equal(t, "remove-dovecot-master", rec["action"])
	assert.Equal(t, "rejected", rec["result"])
}

// TestRun_MissingUserFlag rejects the call before opening state.
func TestRun_MissingUserFlag(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"rotate-dovecot-master"}, &out, &errBuf)
	assert.Equal(t, exitValidationErr, code)
	assert.Contains(t, errBuf.String(), "--user is required")
}

func TestRun_RejectsUnexpectedPositionalArgs(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{
			name: "rotate",
			args: []string{"rotate-dovecot-master", "--user", expectedMasterUser, "extra"},
		},
		{
			name: "remove",
			args: []string{"remove-dovecot-master", "--user", expectedMasterUser, "extra"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer

			code := run(tc.args, &out, &errBuf)

			assert.Equal(t, exitValidationErr, code)
			assert.Contains(t, errBuf.String(), "unexpected positional argument")
		})
	}
}

func TestRun_InvalidAuditLogPathStopsBeforeConfigLoad(t *testing.T) {
	auditPath := t.TempDir()
	var out, errBuf bytes.Buffer

	code := run([]string{"rotate-dovecot-master", "--user", expectedMasterUser, "--audit-log", auditPath}, &out, &errBuf)

	assert.Equal(t, exitRuntimeErr, code)
	assert.Contains(t, errBuf.String(), "audit log")
	assert.NotContains(t, errBuf.String(), "load config")
}

// TestRedactError confirms the defensive scrub trims anything that
// could plausibly be a credential token. The dovecot_master error
// paths never embed credentials today; this test exists to keep that
// guarantee under regression pressure.
func TestRedactError(t *testing.T) {
	const fakeToken = "abcdefghijklmnopqrstuvwxyz0123456789ABCD" // 40 chars, base64url alphabet
	err := errors.New("rotate failed: token=" + fakeToken + " path=/etc/dovecot")
	got := redactError(err)
	assert.NotContains(t, got, fakeToken)
	assert.Contains(t, got, "<redacted>")
	assert.Contains(t, got, "path=/etc/dovecot")
}

func TestRedactError_NilSafe(t *testing.T) {
	assert.Equal(t, "", redactError(nil))
}

// TestAuditWriterRotatesAcrossCalls ensures consecutive invocations
// append to the same file instead of overwriting it.
func TestAuditWriterRotatesAcrossCalls(t *testing.T) {
	audit := filepath.Join(t.TempDir(), "audit.log")
	for i, label := range []string{"first", "second", "third"} {
		audit_helper(t, audit, "test-action", "phpanel-webmail", "ok", label)
		_ = i
	}
	data, err := os.ReadFile(audit)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	require.Len(t, lines, 3, "audit log must hold three appended records")
	for _, line := range lines {
		var rec map[string]string
		require.NoError(t, json.Unmarshal([]byte(line), &rec))
		assert.Equal(t, "test-action", rec["action"])
		assert.NotEmpty(t, rec["ts"])
	}
}

func audit_helper(t *testing.T, path, action, user, result, message string) {
	t.Helper()
	require.NoError(t, writeAudit(path, action, user, result, message))
}

func mustReadLastAuditRecord(t *testing.T, path string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	require.NotEmpty(t, lines)
	var rec map[string]string
	require.NoError(t, json.Unmarshal([]byte(lines[len(lines)-1]), &rec))
	return rec
}
