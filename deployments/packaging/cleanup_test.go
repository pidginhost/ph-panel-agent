package packaging

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegistryCleanupSharesPublishLock(t *testing.T) {
	config := readGitLabConfig(t)
	require.NotEmpty(t, config.Publish.ResourceGroup)
	assert.Equal(t, config.Publish.ResourceGroup, config.Cleanup.ResourceGroup)
}

func TestRegistryCleanupRequests(t *testing.T) {
	const packages = "/api/v4/projects/1/packages"
	const files = packages + "/2/package_files"
	const packageRows = `[
		{"id":20,"name":"phpanel-agent-tool","version":"latest"},
		{"id":22,"name":"phpanel-agent-tool","version":"abcdef0"},
		{"id":1,"name":"phpanel-agent","version":"v1.0.0-rc.1"},
		{"id":2,"name":"phpanel-agent","version":"latest"},
		{"id":3,"name":"phpanel-agent","version":"abc1111","created_at":"2026-01-01"},
		{"id":4,"name":"phpanel-agent","version":"abc2222","created_at":"2026-01-02"},
		{"id":5,"name":"phpanel-agent","version":"abc3333","created_at":"2026-01-03"},
		{"id":6,"name":"phpanel-agent","version":"v1.0.0"},
		{"id":7,"name":"phpanel-agent","version":"abc4444","created_at":"2026-01-04"},
		{"id":8,"name":"phpanel-agent","version":"preview"}
	]`
	const filePage1 = `[
		{"id":10,"file_name":"phpanel-agent_0.0.0+gitabc1111_amd64.deb"},
		{"id":11,"file_name":"phpanel-agent_0.0.0_x86_64.rpm"},
		{"id":12,"file_name":"SHA256SUMS"},
		{"id":13,"file_name":"phpanel-agent-linux-arm64"},
		{"id":14,"file_name":"phpanel-agent-linux-arm64.sha256"},
		{"id":15,"file_name":"phpanel-agent_amd64.deb"},
		{"id":16,"file_name":"phpanel-agent_0.0.0+gitabc1111_arm64.deb"},
		{"id":17,"file_name":"phpanel-agent_0.0.0_aarch64.rpm"}
	]`
	const filePage2 = `[
		{"id":17,"file_name":"phpanel-agent_0.0.0_aarch64.rpm"},
		{"id":18,"file_name":"phpanel-agent_0.0.0+git20261110091732.abc2222_amd64.deb"},
		{"id":19,"file_name":"phpanel-agent_0.0.0+git20261110091732.abc2222_x86_64.rpm"},
		{"id":20,"file_name":"phpanel-agent-linux-arm64"},
		{"id":21,"file_name":"phpanel-agent-linux-arm64.sha256"},
		{"id":22,"file_name":"SHA256SUMS"},
		{"id":23,"file_name":"phpanel-agent_0.0.0+git20261110091733.abc3333_amd64.deb"}
	]`
	for _, tc := range []struct {
		name, packages, first, second string
		refuseDelete, wantError       bool
		wantDeleted                   []string
	}{
		{name: "retention across pages and interrupted upload", packages: packageRows,
			first: filePage1, second: filePage2, wantDeleted: []string{packages + "/3", packages + "/4",
				files + "/10", files + "/11", files + "/12", files + "/13", files + "/14"}},
		{name: "empty registry", packages: "[]"},
		{name: "empty latest", packages: `[{"name":"phpanel-agent","id":2,"version":"latest"}]`},
		{name: "latest without stale builds", packages: `[{"name":"phpanel-agent","id":2,"version":"latest"}]`,
			first: filePage1, second: filePage2, wantDeleted: []string{files + "/10", files + "/11", files + "/12", files + "/13", files + "/14"}},
		{name: "unpublished files", packages: `[{"name":"phpanel-agent","id":2,"version":"latest"}]`,
			first: `[{"id":9,"file_name":"agent"},{"id":10,"file_name":"agent"}]`},
		{name: "invalid file page", packages: packageRows, first: filePage1, second: "{}", wantError: true},
		{name: "failed file deletion", packages: `[{"name":"phpanel-agent","id":2,"version":"latest"}]`,
			first: filePage1, second: filePage2, refuseDelete: true, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pages := map[string]string{packages + "?1": tc.packages, files + "?1": tc.first, files + "?2": tc.second}
			var mu sync.Mutex
			var deleted []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodGet:
					page := r.URL.Query().Get("page")
					if (r.URL.Path == files || r.URL.Path == packages) && page != "" {
						body := pages[r.URL.Path+"?"+page]
						if body == "" {
							body = "[]"
						}
						_, err := fmt.Fprintln(w, body)
						assert.NoError(t, err)
						return
					}
				case http.MethodDelete:
					if tc.refuseDelete {
						http.Error(w, "forbidden", http.StatusForbidden)
						return
					}
					mu.Lock()
					deleted = append(deleted, r.URL.Path)
					mu.Unlock()
					w.WriteHeader(http.StatusNoContent)
					return
				}
				http.NotFound(w, r)
			}))
			defer server.Close()
			cmd := exec.CommandContext(t.Context(), "sh", "-ec", strings.Join(readGitLabConfig(t).Cleanup.Script, "\n"))
			cmd.Dir = "../.."
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "CI_API_V4_URL=" + server.URL + "/api/v4",
				"CI_PROJECT_ID=1", "BINARY_NAME=phpanel-agent", "CI_JOB_TOKEN=unused"}
			out, err := cmd.CombinedOutput()
			if tc.wantError {
				assert.Error(t, err, "%s", out)
			} else {
				assert.NoError(t, err, "%s", out)
			}
			mu.Lock()
			defer mu.Unlock()
			assert.ElementsMatch(t, tc.wantDeleted, deleted, "%s", out)
		})
	}
}
