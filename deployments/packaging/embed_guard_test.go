package packaging

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// Run the actual guard in tiny modules so both missed payloads and rejected
// valid embeds are regressions, without modifying the working repository.
func TestEmbeddedPayloadGuard(t *testing.T) {
	tests := []struct {
		name      string
		directive string
		source    string
		filename  string
		files     []string
		rules     []string
		wantOK    bool
	}{
		{
			name: "exact file", directive: "//go:embed assets/file.txt",
			files: []string{"assets/file.txt"}, rules: []string{"assets/file.txt"}, wantOK: true,
		},
		{
			name: "uncovered file", directive: "//go:embed assets/file.txt",
			files: []string{"assets/file.txt"}, rules: []string{"other/**/*"},
		},
		{
			name: "directory recursion", directive: "//go:embed assets",
			files: []string{"assets/nested/file.txt"}, rules: []string{"assets/**/*"}, wantOK: true,
		},
		{
			name: "directory name is not file coverage", directive: "//go:embed assets",
			files: []string{"assets/nested/file.txt"}, rules: []string{"assets"},
		},
		{
			name: "globbed directories", directive: "//go:embed assets/*",
			files: []string{"assets/nested/file.txt"}, rules: []string{"assets/nested/file.txt"}, wantOK: true,
		},
		{
			name: "quoted paths", directive: "//go:embed \"assets/space name.txt\" `assets/raw name.txt`",
			files: []string{"assets/space name.txt", "assets/raw name.txt"}, rules: []string{"assets/**/*"}, wantOK: true,
		},
		{
			name: "tab separator", directive: "//go:embed\tassets/file.txt",
			files: []string{"assets/file.txt"}, rules: []string{"assets/**/*"}, wantOK: true,
		},
		{
			name: "all includes hidden files", directive: "//go:embed all:assets",
			files: []string{"assets/.hidden/file.txt", "assets/_file.txt"}, rules: []string{"assets/**/*"}, wantOK: true,
		},
		{
			name: "ordinary directory excludes hidden files", directive: "//go:embed assets",
			files: []string{"assets/file.txt", "assets/.hidden.txt", "assets/_hidden.txt"},
			rules: []string{"assets/file.txt"}, wantOK: true,
		},
		{
			name: "test embeds", directive: "//go:embed assets/file.txt", filename: "embed_test.go",
			files: []string{"assets/file.txt"}, rules: []string{"assets/**/*"}, wantOK: true,
		},
		{
			name: "external test embeds", filename: "embed_test.go",
			source: "package fixture_test\nimport \"embed\"\n//go:embed assets/file.txt\nvar payload embed.FS\n",
			files:  []string{"assets/file.txt"}, rules: []string{"assets/**/*"}, wantOK: true,
		},
		{
			name: "linux amd64 embeds", directive: "//go:embed assets/file.txt", filename: "embed_linux_amd64.go",
			files: []string{"assets/file.txt"}, rules: []string{"assets/**/*"}, wantOK: true,
		},
		{
			name: "linux arm64 embeds", directive: "//go:embed assets/file.txt", filename: "embed_linux_arm64.go",
			files: []string{"assets/file.txt"}, rules: []string{"assets/**/*"}, wantOK: true,
		},
		{
			name: "race build embeds",
			source: "//go:build race\n\npackage fixture\nimport \"embed\"\n" +
				"//go:embed assets/file.txt\nvar payload embed.FS\n",
			files: []string{"assets/file.txt"}, rules: []string{"assets/**/*"}, wantOK: true,
		},
		{
			name: "directive in string is ignored",
			source: "package fixture\nimport \"embed\"\n//go:embed assets/file.txt\nvar payload embed.FS\n" +
				"const example = `\n//go:embed nonexistent\n`\n",
			files: []string{"assets/file.txt"}, rules: []string{"assets/**/*"}, wantOK: true,
		},
		{
			name: "missing payload fails", directive: "//go:embed nonexistent",
			rules: []string{"assets/**/*"},
		},
		{
			name: "embedded Go source", directive: "//go:embed testdata/example.go",
			files: []string{"testdata/example.go"}, rules: []string{"**/*.go"}, wantOK: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			write := func(name, content string) {
				t.Helper()
				file := filepath.Join(root, name)
				require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o700))
				require.NoError(t, os.WriteFile(file, []byte(content), 0o600))
			}
			write("go.mod", "module example.com/embed-fixture\n")
			write("fixture.go", "package fixture\n")
			filename := tt.filename
			if filename == "" {
				filename = "embed.go"
			}
			source := tt.source
			if source == "" {
				source = "package fixture\nimport \"embed\"\n" + tt.directive + "\nvar payload embed.FS\n"
			}
			write(filename, source)
			for _, name := range tt.files {
				write(name, "payload\n")
			}
			config, err := yaml.Marshal(map[string][]string{".go_changes": tt.rules})
			require.NoError(t, err)
			write(".gitlab-ci.yml", string(config))
			cwd := filepath.Join(root, "deployments", "packaging")
			require.NoError(t, os.MkdirAll(cwd, 0o700))
			executable, err := os.Executable()
			require.NoError(t, err)
			cmd := exec.CommandContext(t.Context(), executable, "-test.run=^TestEmbeddedPayloadsTriggerPipeline$")
			cmd.Dir = cwd
			cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=")
			output, err := cmd.CombinedOutput()
			if tt.wantOK {
				assert.NoError(t, err, "%s", output)
			} else {
				assert.Error(t, err, "guard accepted uncovered or invalid payloads: %s", output)
			}
		})
	}
}

func TestCoveredByChanges(t *testing.T) {
	tests := []struct {
		rule string
		file string
		want bool
	}{
		{"assets/file.txt", "assets/file.txt", true},
		{"assets", "assets/file.txt", false},
		{"assets/**/*", "assets/file.txt", true},
		{"assets/**/*", "assets/nested/file.txt", true},
		{"assets/**/*", "assets/.hidden/file.txt", true},
		{"assets/**/*", "assets-other/file.txt", false},
		{"assets/**", "assets/nested/file.txt", false},
		{"**/*.go", "main.go", true},
		{"**/*.go", "testdata/nested/example.go", true},
		{"**/*.go", "assets/file.txt", false},
	}
	for _, tt := range tests {
		t.Run(tt.rule+"/"+tt.file, func(t *testing.T) {
			assert.Equal(t, tt.want, coveredByChanges([]string{tt.rule}, tt.file))
		})
	}
}
