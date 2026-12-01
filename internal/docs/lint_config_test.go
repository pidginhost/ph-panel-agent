package docs

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const repositoryModulePath = "github.com/pidginhost/phpanel-server-agent"

type lintConfig struct {
	Version    string `yaml:"version"`
	Formatters struct {
		Enable   []string `yaml:"enable"`
		Settings struct {
			Goimports struct {
				LocalPrefixes []string `yaml:"local-prefixes"`
			} `yaml:"goimports"`
		} `yaml:"settings"`
	} `yaml:"formatters"`
	Issues map[string]any `yaml:"issues"`
}

func TestLintConfigurationEnforcesRepositoryImportGroup(t *testing.T) {
	data, err := os.ReadFile(repoRootPath(t, ".golangci.yml"))
	require.NoError(t, err, "read .golangci.yml")

	var config lintConfig
	require.NoError(t, yaml.Unmarshal(data, &config), "parse .golangci.yml")
	var topLevelKeys map[string]yaml.Node
	require.NoError(t, yaml.Unmarshal(data, &topLevelKeys), "parse top-level .golangci.yml keys")

	checks := []struct {
		name  string
		check func(*testing.T)
	}{
		{
			name: "v2 schema",
			check: func(t *testing.T) {
				assert.Equal(t, "2", config.Version)
			},
		},
		{
			name: "goimports enabled",
			check: func(t *testing.T) {
				assert.Contains(t, config.Formatters.Enable, "goimports")
			},
		},
		{
			name: "repository imports are local",
			check: func(t *testing.T) {
				assert.Equal(t, []string{repositoryModulePath}, config.Formatters.Settings.Goimports.LocalPrefixes)
			},
		},
		{
			name: "legacy formatter settings removed",
			check: func(t *testing.T) {
				assert.NotContains(t, topLevelKeys, "formatters-settings")
			},
		},
		{
			name: "legacy default exclusions removed",
			check: func(t *testing.T) {
				assert.NotContains(t, config.Issues, "exclude-use-default")
			},
		},
	}

	for _, tc := range checks {
		t.Run(tc.name, tc.check)
	}
}

func TestLintCommandsVerifyConfigurationBeforeRun(t *testing.T) {
	makefile, err := os.ReadFile(repoRootPath(t, "Makefile"))
	require.NoError(t, err, "read Makefile")
	makeLintRecipe := makeRecipe(t, string(makefile), "lint")

	gitLab, err := os.ReadFile(repoRootPath(t, ".gitlab-ci.yml"))
	require.NoError(t, err, "read .gitlab-ci.yml")
	var pipeline struct {
		Lint struct {
			Script []string `yaml:"script"`
		} `yaml:"lint"`
	}
	require.NoError(t, yaml.Unmarshal(gitLab, &pipeline), "parse .gitlab-ci.yml")

	tests := []struct {
		name   string
		script string
	}{
		{name: "local Make target", script: makeLintRecipe},
		{name: "GitLab lint job", script: strings.Join(pipeline.Lint.Script, "\n")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			verifyAt := strings.Index(tt.script, "golangci-lint config verify")
			runAt := strings.Index(tt.script, "golangci-lint run")
			require.NotEqual(t, -1, verifyAt, "lint command must validate .golangci.yml")
			require.NotEqual(t, -1, runAt, "lint command must run the configured checks")
			assert.Less(t, verifyAt, runAt, "configuration validation must run before linting")
		})
	}
}

func makeRecipe(t *testing.T, makefile, target string) string {
	t.Helper()

	pattern := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(target) + `:\s*\n((?:\t[^\n]*\n?)+)`)
	match := pattern.FindStringSubmatch(makefile)
	require.Len(t, match, 2, "find %s target recipe", target)
	return match[1]
}

func repoRootPath(t *testing.T, path string) string {
	t.Helper()
	return filepath.Join(repoRoot(t), path)
}

// The lint budget lives in .golangci.yml alone. A --timeout on a call site
// drifts from it silently, which is how a clean lint came to fail on main with
// "Timeout exceeded" right after printing "0 issues".
func TestLintTimeoutBudgetLivesOnlyInTheConfig(t *testing.T) {
	data, err := os.ReadFile(repoRootPath(t, ".golangci.yml"))
	require.NoError(t, err, "read .golangci.yml")

	var run struct {
		Run struct {
			Timeout string `yaml:"timeout"`
		} `yaml:"run"`
	}
	require.NoError(t, yaml.Unmarshal(data, &run), "parse .golangci.yml")
	assert.NotEmpty(t, run.Run.Timeout, ".golangci.yml must set run.timeout")

	for _, name := range []string{"Makefile", ".gitlab-ci.yml"} {
		t.Run(name, func(t *testing.T) {
			content, err := os.ReadFile(repoRootPath(t, name))
			require.NoError(t, err, "read %s", name)
			assert.NotRegexp(t, regexp.MustCompile(`golangci-lint[^\n]*run[^\n]*--timeout`), string(content),
				"%s hardcodes a golangci-lint --timeout; set run.timeout in .golangci.yml", name)
		})
	}
}
