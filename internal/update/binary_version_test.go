package update

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildVersion(t *testing.T) {
	for _, tc := range []struct{ ldflags, want string }{
		{"-s -w -X main.version=1.1.0 -X main.buildHash=abc", "1.1.0"},
		{"-X=main.version=1.2.0~rc.1", "1.2.0~rc.1"},
		{"-X main.version=1.2.0 -X main.version=1.1.0", "1.1.0"},
		{"-X main.version=1.2.0 -X 'main.version=1.1.0'", "1.1.0"},
		{`-X "main.version=1.2.0"`, "1.2.0"},
		{`'-X=main.version=1.2.0'`, "1.2.0"},
		{`-extldflags '-Wl,--as-needed -X main.version=1.2.0'`, ""},
		{`-extldflags '-X=main.version=1.2.0'`, ""},
		{`-X main.version=1.1.0 -extldflags '-X=main.version=1.2.0'`, "1.1.0"},
		{`--X=main.version=1.2.0 --X main.version=1.1.0`, "1.1.0"},
		{`-X main.version=1.2.0 -X 'main.version=1.1.0`, ""},
		{"-X main.buildHash=abc", ""},
		{"", ""},
	} {
		info := &debug.BuildInfo{}
		if tc.ldflags != "" {
			info.Settings = []debug.BuildSetting{{Key: "-ldflags", Value: tc.ldflags}}
		}
		assert.Equal(t, tc.want, BuildVersion(info), tc.ldflags)
	}
}

func TestBinaryVersionMatchesLinkedVersion(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "main.go")
	require.NoError(t, os.WriteFile(source, []byte("package main\nvar version string\nfunc main() { println(version) }\n"), 0o600))
	for _, flags := range []string{
		"-X main.version=1.2.0 -X main.version=1.1.0",
		"-X main.version=1.2.0 -X 'main.version=1.1.0'",
	} {
		t.Run(flags, func(t *testing.T) {
			binary := filepath.Join(dir, "agent")
			out, err := exec.Command("go", "build", "-race", "-ldflags", flags, "-o", binary, source).CombinedOutput()
			require.NoError(t, err, "%s", out)
			assert.Equal(t, "1.1.0", BinaryVersion(binary))
			require.ErrorIs(t, checkBinaryFloor(binary, enrolled(true, nil), nil), ErrClusterDowngrade)
		})
	}
}

// A hot-patch is checked against the version the downloaded binary carries,
// not the one the request names: a signed 1.1.x binary sent as "1.2.0" must
// not replace the agent on an enrolled node.
func TestCheckDownloadedBinaryFloor(t *testing.T) {
	// The test binary carries no main.version, which never passes the floor.
	self, err := os.Executable()
	require.NoError(t, err)
	garbage := filepath.Join(t.TempDir(), "agent")
	require.NoError(t, os.WriteFile(garbage, []byte("not an executable"), 0o600))

	for _, tc := range []struct {
		name     string
		path     string
		enrolled func() (bool, error)
		refused  bool
	}{
		{"enrolled, binary below the floor", self, enrolled(true, nil), true},
		{"enrolled, no build information", garbage, enrolled(true, nil), true},
		{"never enrolled", self, enrolled(false, nil), false},
		{"no enrollment reader", self, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkBinaryFloor(tc.path, tc.enrolled, nil)
			if tc.refused {
				require.ErrorIs(t, err, ErrClusterDowngrade)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
