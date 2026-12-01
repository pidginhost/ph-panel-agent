package packaging

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPostgresCIService(t *testing.T) {
	job := readGitLabConfig(t).TestPG
	require.Len(t, job.Services, 1)
	assert.Contains(t, job.Services[0].Command, "listen_addresses=127.0.0.1")

	for _, tc := range []struct {
		name   string
		status string
	}{
		{"ready", "0"},
		{"unavailable", "2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := "apk() { :; }\nsleep() { :; }\npg_isready() { return " + tc.status + "; }\n"
			cmd := exec.CommandContext(t.Context(), "sh", "-ec", script+strings.Join(job.BeforeScript, "\n"))
			output, err := cmd.CombinedOutput()
			if tc.status == "0" {
				require.NoError(t, err, "%s", output)
			} else {
				require.Error(t, err, "%s", output)
			}
		})
	}
}

func TestPostgresCIRejectsSkippedTests(t *testing.T) {
	job := readGitLabConfig(t).TestPG
	root := t.TempDir()
	pkg := filepath.Join(root, "internal", "provisioner", "db")
	require.NoError(t, os.MkdirAll(pkg, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.org/fixture\n"), 0600))
	const fixture = `package db
import ("os"; "testing")
func TestCatalog(t *testing.T) {
	t.Run("query", func(t *testing.T) {
		switch os.Getenv("CATALOG_RESULT") {
		case "skip": t.Skip("fixture unavailable")
		case "fail": t.Fatal("query failed")
		default: t.Log("ordinary output mentioning --- SKIP")
		}
	})
}
`
	require.NoError(t, os.WriteFile(filepath.Join(pkg, "catalog_test.go"), []byte(fixture), 0600))
	// Alpine uses BusyBox sh. On hosts where sh lacks pipefail, use Bash.
	shell, err := exec.LookPath("bash")
	if err != nil {
		shell = "sh"
	}
	for _, result := range []string{"pass", "skip", "fail"} {
		t.Run(result, func(t *testing.T) {
			// A following command must never mask a failing check under errexit.
			cmd := exec.CommandContext(t.Context(), shell, "-ec", strings.Join(job.Script, "\n")+"\n:")
			cmd.Dir = root
			cmd.Env = append(cmd.Environ(), "GOWORK=off", "CATALOG_RESULT="+result)
			output, err := cmd.CombinedOutput()
			require.Contains(t, string(output), "TestCatalog/query")
			if result == "pass" {
				require.NoError(t, err, "%s", output)
			} else {
				require.Error(t, err, "%s", output)
			}
		})
	}
}
