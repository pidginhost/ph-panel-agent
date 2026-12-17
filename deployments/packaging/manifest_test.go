// Package packaging holds drift guards for the release packaging so the .deb and
// .rpm can never ship an incomplete agent runtime.
package packaging

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// manifestLine matches the "<binary-name> <go-package-path>" rows the shared
// binaries.sh manifest emits, ignoring the shell scaffolding around them.
var manifestLine = regexp.MustCompile(`^(phpanel-[a-z-]+)\s+(\./cmd/\S+)$`)

// manifestBinaries parses the shared binaries.sh manifest and returns the
// binary-name -> go-package-path pairs it declares. Parsing the file directly
// (rather than sourcing it through a shell) keeps the guard free of any
// subprocess.
func manifestBinaries(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile("binaries.sh")
	require.NoError(t, err, "read binaries.sh")
	got := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if m := manifestLine.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			got[m[1]] = m[2]
		}
	}
	require.NotEmpty(t, got, "no binaries parsed from binaries.sh")
	return got
}

// TestManifestDeclaresEveryRuntimeBinary pins the full runtime set. The agent is
// non-functional without the tool and cgexec helpers, so all three must be in
// the manifest that Make and CI build+package from.
func TestManifestDeclaresEveryRuntimeBinary(t *testing.T) {
	got := manifestBinaries(t)
	want := map[string]string{
		"phpanel-agent":      "./cmd/agent",
		"phpanel-agent-tool": "./cmd/agent-tools/phpanel-agent-tool",
		"phpanel-cgexec":     "./cmd/cgexec",
	}
	assert.Equal(t, want, got)
}

// TestManifestPackagePathsExist ensures every declared go package actually
// exists so CI does not fail late in the build stage.
func TestManifestPackagePathsExist(t *testing.T) {
	for name, path := range manifestBinaries(t) {
		dir := strings.TrimPrefix(path, "./")
		_, err := os.Stat("../../" + dir)
		assert.NoError(t, err, "binary %q package %q does not exist", name, path)
	}
}

// TestRPMSpecShipsEveryManifestBinary is the drift guard: the RPM %install and
// %files sections must reference every binary in the manifest. This is exactly
// the class of bug where phpanel-cgexec was in the manifest but omitted from the
// spec, publishing a broken package.
func TestRPMSpecShipsEveryManifestBinary(t *testing.T) {
	spec, err := os.ReadFile("rpm/phpanel-agent.spec")
	require.NoError(t, err, "read spec")
	specStr := string(spec)
	install, files, ok := splitRPMSections(specStr)
	require.True(t, ok, "spec missing install or files section")
	for name := range manifestBinaries(t) {
		assert.Contains(t, strings.Fields(install), "cp")
		assert.Contains(t, install, "%{_sourcedir}/"+name+" %{buildroot}/usr/share/phpanel-agent/",
			"%%install does not stage binary %q", name)
		assert.Contains(t, strings.Fields(files), "/usr/share/phpanel-agent/"+name,
			"%%files does not ship binary %q", name)
	}
}

// TestRPMSpecLicenseIsAGPL guards against the placeholder "Proprietary" license
// on an AGPL-3.0 codebase.
func TestRPMSpecLicenseIsAGPL(t *testing.T) {
	spec, err := os.ReadFile("rpm/phpanel-agent.spec")
	require.NoError(t, err, "read spec")
	assert.Contains(t, string(spec), "License:        AGPL-3.0-or-later")
}

func TestRPMPreunOnlyStopsServiceOnRemoval(t *testing.T) {
	spec, err := os.ReadFile("rpm/phpanel-agent.spec")
	require.NoError(t, err, "read spec")
	preun, ok := rpmSection(string(spec), "%preun")
	require.True(t, ok, "spec missing preun section")

	tests := []struct {
		name      string
		remaining string
		wantCalls []string
	}{
		{
			name:      "package removal",
			remaining: "0",
			wantCalls: []string{
				"stop phpanel-agent.service",
				"disable phpanel-agent.service",
			},
		},
		{
			name:      "package upgrade",
			remaining: "1",
			wantCalls: nil,
		},
	}

	// Sequential: a parallel subtest forking while this one still holds its
	// stub open for writing makes the stub's exec fail with ETXTBSY, and
	// %preun ignores a failed systemctl call.
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			logPath := filepath.Join(dir, "systemctl.log")
			stub := filepath.Join(dir, "systemctl")
			require.NoError(t, os.WriteFile(stub, []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$SYSTEMCTL_LOG\"\n"), 0o755))

			cmd := exec.Command("sh", "-c", preun, "rpm-preun", tt.remaining)
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "SYSTEMCTL_LOG="+logPath)
			output, err := cmd.CombinedOutput()
			require.NoError(t, err, "run %%preun: %s", output)

			data, err := os.ReadFile(logPath)
			if len(tt.wantCalls) == 0 && os.IsNotExist(err) {
				return
			}
			require.NoError(t, err, "read systemctl calls")
			assert.Equal(t, tt.wantCalls, strings.FieldsFunc(strings.TrimSpace(string(data)), func(r rune) bool {
				return r == '\n'
			}))
		})
	}
}

// TestPackageVersionFromTag pins the tag-to-package version conversion both
// .deb and .rpm use: a prerelease must sort below its release in dpkg and rpm.
func TestPackageVersionFromTag(t *testing.T) {
	tests := []struct {
		name    string
		tag     string
		want    string
		wantErr bool
	}{
		{name: "stable", tag: "v1.2.3", want: "1.2.3"},
		{name: "prerelease", tag: "v1.2.3-rc.1", want: "1.2.3~rc.1"},
		{name: "hyphenated prerelease", tag: "v1.2.3-beta-feature.2", want: "1.2.3~beta.feature.2"},
		{name: "invalid path separator", tag: "v1.2.3/rc1", wantErr: true},
		{name: "empty version", tag: "v", wantErr: true},
		{name: "empty prerelease", tag: "v1.2.3-", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cmd := exec.Command("sh", "-c", ". ./binaries.sh; phpanel_package_version \"$1\"", "package-version", tt.tag)
			output, err := cmd.CombinedOutput()
			if tt.wantErr {
				require.Error(t, err, "invalid tag must be rejected: %s", output)
				return
			}
			require.NoError(t, err, "convert package version: %s", output)
			assert.Equal(t, tt.want, strings.TrimSpace(string(output)))
		})
	}
}

// TestBuildVersionFromGit pins the version the binaries report. A clean build of
// a release tag reports its package version, because the update reconciler
// treats a node as converged only when that equals the pinned package version.
func TestBuildVersionFromGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("git is required to test the build version: %v", err)
	}
	helper, err := filepath.Abs("binaries.sh")
	require.NoError(t, err)
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "git %v: %s", args, out)
		return strings.TrimSpace(string(out))
	}
	version := func() string {
		t.Helper()
		cmd := exec.Command("sh", "-c", ". \"$1\"; phpanel_build_version", "build-version", helper)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "CI_COMMIT_TAG=")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "build version: %s", out)
		return strings.TrimSpace(string(out))
	}
	file := filepath.Join(dir, "f")

	run("init", "-q")
	require.NoError(t, os.WriteFile(file, []byte("a"), 0o600))
	run("add", "f")
	run("commit", "-q", "-m", "a")
	assert.Equal(t, run("rev-parse", "--short", "HEAD"), version(), "untagged build")

	run("tag", "v1.0.0-rc.1")
	assert.Equal(t, "1.0.0~rc.1", version(), "release candidate tag")

	require.NoError(t, os.WriteFile(file, []byte("b"), 0o600))
	assert.Equal(t, "v1.0.0-rc.1-dirty", version(), "modified tag checkout is not the release")

	run("commit", "-q", "-am", "b")
	assert.Regexp(t, `^v1\.0\.0-rc\.1-1-g[0-9a-f]+$`, version(), "commit after the tag")

	run("tag", "v1.0.0")
	assert.Equal(t, "1.0.0", version(), "release tag")

	// git describe prefers an annotated tag, even when the pipeline is for a
	// different lightweight tag on the same commit.
	run("tag", "-a", "v1.0.0-rc.2", "-m", "candidate")
	for _, tc := range []struct{ tag, want string }{
		{"v1.0.0", "1.0.0"},
		{"v1.0.0-rc.2", "1.0.0~rc.2"},
	} {
		t.Run(tc.tag, func(t *testing.T) {
			cmd := exec.Command("sh", "-c", ". \"$1\"; phpanel_build_version", "build-version", helper)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "CI_COMMIT_TAG="+tc.tag)
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, "build version: %s", out)
			assert.Equal(t, tc.want, strings.TrimSpace(string(out)))
		})
	}
}

// An untagged build's package version leads with its commit time, so package
// managers order development builds by commit rather than by hash.
func TestDevVersionFromCommit(t *testing.T) {
	tests := []struct {
		name    string
		stamp   string
		sha     string
		want    string
		wantErr bool
	}{
		{name: "commit", stamp: "2026-10-15T04:12:34Z", sha: "eddcf347", want: "0.0.0+git20261015041234.eddcf347"},
		{name: "gitlab utc offset", stamp: "2026-10-15T04:12:34+00:00", sha: "eddcf347", want: "0.0.0+git20261015041234.eddcf347"},
		// GitLab writes a merge commit's time in the merging user's time zone.
		{name: "local offset", stamp: "2026-10-15T07:12:34+03:00", sha: "eddcf347", want: "0.0.0+git20261015041234.eddcf347"},
		{name: "offset crosses a day", stamp: "2026-12-17T01:00:13+02:00", sha: "778c3bb6", want: "0.0.0+git20261216230013.778c3bb6"},
		{name: "offset crosses a year", stamp: "2026-12-31T22:30:00-05:30", sha: "778c3bb6", want: "0.0.0+git20270101040000.778c3bb6"},
		{name: "offset crosses a leap day", stamp: "2028-03-01T00:15:00+01:00", sha: "778c3bb6", want: "0.0.0+git20280229231500.778c3bb6"},
		{name: "before Unix epoch", stamp: "1970-01-01T00:00:01+00:30", sha: "eddcf347", want: "0.0.0+git19691231233001.eddcf347"},
		{name: "leading zeros", stamp: "0800-02-29T08:09:08-00:45", sha: "eddcf347", want: "0.0.0+git08000229085408.eddcf347"},
		{name: "common century", stamp: "2100-03-01T00:00:00+00:01", sha: "eddcf347", want: "0.0.0+git21000228235900.eddcf347"},
		{name: "end of leap February", stamp: "2000-02-29T23:59:59-00:01", sha: "eddcf347", want: "0.0.0+git20000301000059.eddcf347"},
		{name: "malformed offset", stamp: "2026-10-15T07:12:34+3:00", sha: "eddcf347", wantErr: true},
		{name: "invalid offset hour", stamp: "2026-10-15T07:12:34+24:00", sha: "eddcf347", wantErr: true},
		{name: "invalid offset minute", stamp: "2026-10-15T07:12:34-00:60", sha: "eddcf347", wantErr: true},
		{name: "impossible date", stamp: "2026-13-15T07:12:34Z", sha: "eddcf347", wantErr: true},
		{name: "short month", stamp: "2026-04-31T00:00:00+01:00", sha: "eddcf347", wantErr: true},
		{name: "non-leap February", stamp: "2026-02-29T07:12:34Z", sha: "eddcf347", wantErr: true},
		{name: "non-leap century", stamp: "2100-02-29T07:12:34Z", sha: "eddcf347", wantErr: true},
		{name: "invalid second", stamp: "2026-10-15T07:12:60Z", sha: "eddcf347", wantErr: true},
		{name: "year zero", stamp: "0000-01-01T00:00:00Z", sha: "eddcf347", wantErr: true},
		{name: "UTC year underflow", stamp: "0001-01-01T00:00:00+00:01", sha: "eddcf347", wantErr: true},
		{name: "UTC year overflow", stamp: "9999-12-31T23:59:59-00:01", sha: "eddcf347", wantErr: true},
		{name: "empty time", stamp: "", sha: "eddcf347", wantErr: true},
		{name: "empty sha", stamp: "2026-10-15T04:12:34Z", sha: "", wantErr: true},
		{name: "not a sha", stamp: "2026-10-15T04:12:34Z", sha: "abc/def", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cmd := exec.Command("sh", "-c", ". ./binaries.sh; phpanel_dev_version \"$1\" \"$2\"", "dev-version", tt.stamp, tt.sha)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			output, err := cmd.Output()
			if tt.wantErr {
				require.Error(t, err, "invalid input must be rejected: %s", output)
				assert.Empty(t, output)
				assert.Contains(t, stderr.String(), "invalid commit")
				return
			}
			require.NoError(t, err, "build dev version: %s", &stderr)
			assert.Empty(t, stderr.String())
			assert.Equal(t, tt.want+"\n", string(output))
		})
	}
}

type gitLabRule struct {
	If      string         `yaml:"if"`
	Changes []string       `yaml:"changes"`
	Exists  []string       `yaml:"exists"`
	Other   map[string]any `yaml:",inline"`
}

type gitLabLink struct {
	Name string `yaml:"name"`
	URL  string `yaml:"url"`
}

type gitLabJob struct {
	Stage         string       `yaml:"stage"`
	When          string       `yaml:"when"`
	AllowFailure  any          `yaml:"allow_failure"`
	ResourceGroup string       `yaml:"resource_group"`
	Dependencies  *[]string    `yaml:"dependencies"`
	Needs         []string     `yaml:"needs"`
	Rules         []gitLabRule `yaml:"rules"`
	BeforeScript  []string     `yaml:"before_script"`
	Script        []string     `yaml:"script"`
	Services      []struct {
		Command []string `yaml:"command"`
	} `yaml:"services"`
	Release struct {
		Description string `yaml:"description"`
		Assets      struct {
			Links []gitLabLink `yaml:"links"`
		} `yaml:"assets"`
	} `yaml:"release"`
}

type gitLabConfig struct {
	GoChanges     []string `yaml:".go_changes"`
	TestChanges   []string `yaml:".test_changes"`
	ScriptChanges []string `yaml:".script_changes"`
	MirrorChanges []string `yaml:".mirror_changes"`
	Stages        []string `yaml:"stages"`
	Workflow      struct {
		Rules []gitLabRule `yaml:"rules"`
	} `yaml:"workflow"`
	Scripts       gitLabJob `yaml:"scripts"`
	Lint          gitLabJob `yaml:"lint"`
	Sec           gitLabJob `yaml:"sec"`
	Vuln          gitLabJob `yaml:"vuln"`
	Test          gitLabJob `yaml:"test"`
	TestPG        gitLabJob `yaml:"test:pg"`
	ReleaseNotes  gitLabJob `yaml:"release:notes"`
	Build         gitLabJob `yaml:"build"`
	PackageDeb    gitLabJob `yaml:"package:deb"`
	PackageRPM    gitLabJob `yaml:"package:rpm"`
	Publish       gitLabJob `yaml:"publish"`
	Cleanup       gitLabJob `yaml:"cleanup:packages"`
	RepoTest      gitLabJob `yaml:"repo:test"`
	RepoPublish   gitLabJob `yaml:"repo:publish"`
	Release       gitLabJob `yaml:"release"`
	MirrorTest    gitLabJob `yaml:"mirror:test"`
	DeployGitHub  gitLabJob `yaml:"deploy:github"`
	ReleaseGitHub gitLabJob `yaml:"release:github"`
}

func runsOnTags(job gitLabJob) bool {
	for _, rule := range job.Rules {
		if strings.Contains(rule.If, "$CI_COMMIT_TAG =~ /^v/") {
			return true
		}
	}
	return false
}

func readGitLabConfig(t *testing.T) gitLabConfig {
	t.Helper()
	data, err := os.ReadFile("../../.gitlab-ci.yml")
	require.NoError(t, err, "read .gitlab-ci.yml")
	var config gitLabConfig
	require.NoError(t, yaml.Unmarshal(data, &config), "parse .gitlab-ci.yml")
	return config
}

func TestPackagingInputsTriggerPipeline(t *testing.T) {
	config := readGitLabConfig(t)
	for _, path := range []string{
		"deployments/packaging/**/*",
		"deployments/systemd/**/*",
		"configs/agent.example.yaml",
		"api/proto/**/*",
	} {
		assert.Contains(t, config.GoChanges, path)
	}
}

// Embedded payloads are compiled into the binaries and tests, so changing one
// must run the Go jobs like a source change does. Let Go resolve directives,
// including directory recursion, quoted patterns and test-only embeds.
func TestEmbeddedPayloadsTriggerPipeline(t *testing.T) {
	config := readGitLabConfig(t)
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	embedded := make(map[string]bool)
	// Include the race-enabled test configuration and both static release targets.
	// A native-only query on macOS would omit the Linux BPF object.
	for _, targetEnv := range [][]string{
		nil,
		{"GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0"},
		{"GOOS=linux", "GOARCH=arm64", "CGO_ENABLED=0"},
	} {
		args := []string{"list", "-test", "-mod=readonly", "-json=Dir,EmbedFiles,TestEmbedFiles,XTestEmbedFiles"}
		if targetEnv == nil {
			args = append(args, "-race")
		}
		cmd := exec.CommandContext(t.Context(), "go", append(args, "./...")...)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), targetEnv...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		output, err := cmd.Output()
		require.NoError(t, err, "resolve embeds for %v: %s", targetEnv, &stderr)
		decoder := json.NewDecoder(bytes.NewReader(output))
		for {
			var pkg struct {
				Dir             string
				EmbedFiles      []string
				TestEmbedFiles  []string
				XTestEmbedFiles []string
			}
			err := decoder.Decode(&pkg)
			if err == io.EOF {
				break
			}
			require.NoError(t, err, "decode Go embed metadata")
			for _, files := range [][]string{pkg.EmbedFiles, pkg.TestEmbedFiles, pkg.XTestEmbedFiles} {
				for _, file := range files {
					rel, err := filepath.Rel(root, filepath.Join(pkg.Dir, file))
					require.NoError(t, err)
					embedded[filepath.ToSlash(rel)] = true
				}
			}
		}
	}
	require.NotEmpty(t, embedded, "found no go:embed payloads")
	for file := range embedded {
		assert.True(t, coveredByChanges(config.GoChanges, file),
			".go_changes does not cover embedded %s", file)
	}
}

// coveredByChanges understands the shapes .go_changes uses: exact paths,
// "**/*.go" and "<dir>/**/*", which GitLab matches at any depth.
// A trailing "/**" does not cover descendants at arbitrary depth.
func coveredByChanges(rules []string, file string) bool {
	for _, rule := range rules {
		if rule == "**/*.go" && strings.HasSuffix(file, ".go") {
			return true
		}
		if dir, ok := strings.CutSuffix(rule, "/**/*"); ok && strings.HasPrefix(file, dir+"/") {
			return true
		}
		if rule == file {
			return true
		}
	}
	return false
}

func TestCIManifestLoopsDoNotUsePipelines(t *testing.T) {
	config := readGitLabConfig(t)
	for name, job := range map[string]gitLabJob{
		"build":       config.Build,
		"package:deb": config.PackageDeb,
		"package:rpm": config.PackageRPM,
		"publish":     config.Publish,
	} {
		script := strings.Join(job.Script, "\n")
		assert.NotContains(t, script, "phpanel_agent_binaries | while", "%s masks loop failures", name)
		assert.Contains(t, script, "done < /tmp/phpanel-binaries.txt", "%s must read the manifest from a file", name)
	}
}

func TestRPMArtifactsReachRegistryAndRelease(t *testing.T) {
	config := readGitLabConfig(t)
	assert.Contains(t, config.Publish.Needs, "package:rpm")
	assert.Contains(t, strings.Join(config.Publish.Script, "\n"), "RPM_FILE")
	for name, job := range map[string]gitLabJob{
		"package:deb": config.PackageDeb,
		"package:rpm": config.PackageRPM,
		"publish":     config.Publish,
	} {
		script := strings.Join(job.Script, "\n")
		assert.Contains(t, script, "phpanel_package_version \"$CI_COMMIT_TAG\"",
			"%s must use the shared tag conversion", name)
		assert.NotContains(t, script, "${CI_COMMIT_TAG#v}",
			"%s must not package the raw tag: dpkg sorts 1.0.0-rc.1 above 1.0.0", name)
	}

	var publishOnTags bool
	for _, rule := range config.Publish.Rules {
		publishOnTags = publishOnTags || strings.Contains(rule.If, "CI_COMMIT_TAG")
	}
	assert.True(t, publishOnTags, "publish job must run for release tags")

	links := make([]string, 0, len(config.Release.Release.Assets.Links))
	for _, link := range config.Release.Release.Assets.Links {
		links = append(links, link.Name)
		if strings.HasSuffix(link.Name, ".deb") || strings.HasSuffix(link.Name, ".rpm") {
			assert.Contains(t, link.URL, "${CI_COMMIT_TAG}", "%s must use a predefined release variable", link.Name)
			assert.NotContains(t, link.URL, "${DEB_VERSION}")
			assert.NotContains(t, link.URL, "${RPM_VERSION}")
		}
	}
	for _, arch := range []string{"x86_64", "aarch64"} {
		assert.Contains(t, links, "phpanel-agent_"+arch+".rpm")
	}
}

// The CI build and every Makefile build stamp binaries with the shared version.
func TestBuildsUseSharedVersion(t *testing.T) {
	config := readGitLabConfig(t)
	assert.Contains(t, strings.Join(config.Build.Script, "\n"), "phpanel_build_version")
	assert.NotContains(t, strings.Join(config.Build.Script, "\n"), "git describe")
	makefile, err := os.ReadFile("../../Makefile")
	require.NoError(t, err)
	assert.Contains(t, string(makefile), "phpanel_build_version")
	assert.NotContains(t, string(makefile), "git describe")
}

// GitLab uses the first matching workflow rule. The fallback must come after
// the main rule so later pushes cannot cancel checks that are still pending.
func TestMainPipelineWorkflow(t *testing.T) {
	config := readGitLabConfig(t)
	assert.Equal(t, []gitLabRule{
		{If: `$CI_COMMIT_BRANCH == "main"`, Other: map[string]any{
			"auto_cancel": map[string]any{"on_new_commit": "none"},
		}},
		{Other: map[string]any{"when": "always"}},
	}, config.Workflow.Rules)
}

// The test job runs the documentation drift tests (internal/docs), which
// read the docs tree and the project and contributor guides.
func TestDocChangesRunTheTestJob(t *testing.T) {
	config := readGitLabConfig(t)
	assert.Subset(t, config.TestChanges, config.GoChanges)
	for _, file := range []string{"docs/STATUS.md", "docs/book/src/dns-clustering.md", "AGENTS.md", "CONTRIBUTING.md"} {
		assert.True(t, coveredByChanges(config.TestChanges, file), file)
		assert.False(t, coveredByChanges(config.GoChanges, file), file)
	}
	for name, job := range map[string]gitLabJob{
		"build": config.Build, "package:deb": config.PackageDeb,
		"package:rpm": config.PackageRPM, "publish": config.Publish,
	} {
		assert.Equal(t, []gitLabRule{
			{If: `$CI_COMMIT_BRANCH == "main"`, Changes: config.GoChanges},
			{If: `$CI_COMMIT_TAG =~ /^v/`},
		}, job.Rules, name)
	}
}

func TestMainPipelineChecks(t *testing.T) {
	config := readGitLabConfig(t)
	require.NotEmpty(t, config.GoChanges)
	require.NotEmpty(t, config.ScriptChanges)
	require.NotEmpty(t, config.MirrorChanges)
	for _, tc := range []struct {
		name      string
		job       gitLabJob
		mrChanges []string
	}{
		{"scripts", config.Scripts, config.ScriptChanges},
		{"lint", config.Lint, config.GoChanges},
		{"sec", config.Sec, config.GoChanges},
		{"vuln", config.Vuln, config.GoChanges},
		{"test", config.Test, config.TestChanges},
		{"test:pg", config.TestPG, config.GoChanges},
		{"repo:test", config.RepoTest, config.ScriptChanges},
		{"mirror:test", config.MirrorTest, config.MirrorChanges},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, "check", tc.job.Stage)
			assert.Contains(t, []string{"", "on_success", "always"}, tc.job.When)
			assert.Contains(t, []any{nil, false}, tc.job.AllowFailure)
			// Branch, merge request and tag conditions are mutually exclusive.
			// Only the merge request rule may filter by changed paths.
			var exists []string
			if tc.name == "mirror:test" {
				exists = []string{"ci/github-mirror/mirror_test.sh"}
			}
			assert.ElementsMatch(t, []gitLabRule{
				{Exists: exists, If: `$CI_COMMIT_BRANCH == "main"`},
				{If: `$CI_PIPELINE_SOURCE == "merge_request_event"`, Exists: exists, Changes: tc.mrChanges},
				{Exists: exists, If: `$CI_COMMIT_TAG =~ /^v/`},
			}, tc.job.Rules)
		})
	}
}

// A release tag runs every check, and the CHANGELOG section, before anything
// is built or published.
func TestReleaseTagsRunEveryCheck(t *testing.T) {
	config := readGitLabConfig(t)
	for name, job := range map[string]gitLabJob{
		"scripts":       config.Scripts,
		"lint":          config.Lint,
		"sec":           config.Sec,
		"vuln":          config.Vuln,
		"test":          config.Test,
		"test:pg":       config.TestPG,
		"release:notes": config.ReleaseNotes,
		"repo:test":     config.RepoTest,
		"mirror:test":   config.MirrorTest,
	} {
		assert.True(t, runsOnTags(job), "%s must run on release tags", name)
		assert.Equal(t, "check", job.Stage, "%s must gate the build stage", name)
	}
	assert.Contains(t, strings.Join(config.ReleaseNotes.Script, "\n"), `scripts/release-notes.sh "$CI_COMMIT_TAG"`)
	assert.Contains(t, strings.Join(config.Scripts.Script, "\n"), "scripts/test-release-notes.sh")
	assert.Equal(t, "check", config.RepoTest.Stage)
}

// Release artifacts live in a registry version named after the tag, so release
// links never point at a commit folder that cleanup prunes. Only main moves
// latest.
func TestReleaseArtifactsUseTagVersion(t *testing.T) {
	config := readGitLabConfig(t)
	script := strings.Join(config.Publish.Script, "\n")
	assert.Contains(t, script, `REGISTRY_VERSION="${CI_COMMIT_TAG:-$CI_COMMIT_SHORT_SHA}"`)
	assert.Contains(t, script, "SHA256SUMS")
	assert.Contains(t, script, "bash scripts/sign-release.sh dist/SHA256SUMS")
	assert.Contains(t, script, "upload dist/SHA256SUMS.sig SHA256SUMS.sig")

	names := map[string]bool{}
	for _, link := range config.Release.Release.Assets.Links {
		names[link.Name] = true
		assert.Contains(t, link.URL, "${PACKAGE_REGISTRY_URL}/${CI_COMMIT_TAG}/", "%s must use the tag version", link.Name)
	}
	assert.True(t, names["SHA256SUMS"], "release must link the checksum file")
	assert.True(t, names["SHA256SUMS.sig"], "release must link the checksum signature")
	assert.Equal(t, "release-notes.md", config.Release.Release.Description)
	assert.Contains(t, config.Release.Needs, "release:notes")
}

// A tag publishes the signed apt repository after its packages reach the
// registry, one pipeline at a time, and the GitLab release waits for it.
func TestReleaseTagsPublishSignedRepository(t *testing.T) {
	config := readGitLabConfig(t)
	assert.Contains(t, strings.Join(config.RepoTest.Script, "\n"), "scripts/test-apt-repo.sh")
	assert.True(t, runsOnTags(config.RepoPublish), "repo:publish must run on release tags")
	assert.Len(t, config.RepoPublish.Rules, 1, "repo:publish must run on release tags only")
	assert.Contains(t, config.RepoPublish.Needs, "publish")
	assert.NotEmpty(t, config.RepoPublish.ResourceGroup, "concurrent tags must not interleave mirror pushes")
	assert.Contains(t, strings.Join(config.RepoPublish.Script, "\n"), "scripts/publish-apt-repo.sh")
	assert.Contains(t, config.Release.Needs, "repo:publish")
}

func TestEveryManifestBinaryIsPublished(t *testing.T) {
	config := readGitLabConfig(t)
	script := strings.Join(config.Publish.Script, "\n")
	assert.Contains(t, script, ". deployments/packaging/binaries.sh")
	assert.Contains(t, script, "${name}-linux-${arch}")
}

// splitRPMSections returns the text of the %install and %files sections.
func splitRPMSections(spec string) (install, files string, ok bool) {
	install, hasInstall := rpmSection(spec, "%install")
	files, hasFiles := rpmSection(spec, "%files")
	return install, files, hasInstall && hasFiles
}

func rpmSection(spec, wanted string) (string, bool) {
	sections := map[string]string{}
	var cur string
	var b strings.Builder
	flush := func() {
		if cur != "" {
			sections[cur] = b.String()
		}
		b.Reset()
	}
	for _, line := range strings.Split(spec, "\n") {
		if strings.HasPrefix(line, "%") && !strings.HasPrefix(line, "%{") {
			flush()
			cur = strings.Fields(line)[0]
			continue
		}
		b.WriteString(line + "\n")
	}
	flush()
	section, ok := sections[wanted]
	return section, ok
}

// The GitHub mirror runs last: on a release tag once every other job has
// passed, and on main only on request. A manual main run must not leave the
// pipeline blocked, and two runs never push at once.
func TestGitHubMirror(t *testing.T) {
	config := readGitLabConfig(t)
	require.NotEmpty(t, config.Stages)
	assert.Equal(t, "github", config.Stages[len(config.Stages)-1])
	job := config.DeployGitHub
	assert.Equal(t, "github", job.Stage)
	assert.Equal(t, "github-mirror", job.ResourceGroup)
	// It uses no artifacts; expired ones would fail a later manual run.
	if assert.NotNil(t, job.Dependencies, "deploy:github must set dependencies: []") {
		assert.Empty(t, *job.Dependencies)
	}
	assert.Equal(t, []gitLabRule{
		{Exists: []string{"ci/github-mirror/mirror.sh"}, If: `$CI_COMMIT_REF_PROTECTED == "true" && $CI_COMMIT_TAG =~ /^v/`},
		{Exists: []string{"ci/github-mirror/mirror.sh"}, If: `$CI_COMMIT_REF_PROTECTED == "true" && $CI_COMMIT_BRANCH == "main"`, Other: map[string]any{"when": "manual", "allow_failure": true}},
	}, job.Rules)
	assert.Contains(t, strings.Join(job.Script, "\n"), "sh ci/github-mirror/mirror.sh")
	assert.Contains(t, config.MirrorChanges, "ci/github-mirror/**/*")
	assert.Contains(t, strings.Join(config.MirrorTest.Script, "\n"), "sh ci/github-mirror/mirror_test.sh")
	assert.Equal(t, job.BeforeScript, config.MirrorTest.BeforeScript, "the test must use the tools the mirror uses")
	assert.NotEmpty(t, job.BeforeScript)
	assert.Contains(t, strings.Join(config.MirrorTest.Script, "\n"), "sh ci/github-mirror/release_test.sh")

	// The GitHub release follows the mirror push of its tag, on protected tags only.
	release := config.ReleaseGitHub
	assert.Equal(t, "github", release.Stage)
	assert.Equal(t, job.ResourceGroup, release.ResourceGroup, "serialize GitHub writes for every supported tag name")
	assert.Equal(t, []string{"deploy:github"}, release.Needs)
	assert.Equal(t, []gitLabRule{
		{Exists: []string{"ci/github-mirror/release.sh"}, If: `$CI_COMMIT_REF_PROTECTED == "true" && $CI_COMMIT_TAG =~ /^v/`},
	}, release.Rules)
	assert.Equal(t, []string{"sh ci/github-mirror/publish-release.sh"}, release.Script)
	assert.Contains(t, config.MirrorTest.Script, "sh ci/github-mirror/publish-release_test.sh")
}
