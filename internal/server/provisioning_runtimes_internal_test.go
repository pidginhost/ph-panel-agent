package server

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
)

type stubRuntimeReloader struct {
	dir string
}

func (s stubRuntimeReloader) OperatorDefsDir() string { return s.dir }

func (s stubRuntimeReloader) LoadAll() (map[string]*runtime.Definition, error) {
	return map[string]*runtime.Definition{}, nil
}

func (s stubRuntimeReloader) SetDefinitions(map[string]*runtime.Definition) {}

// A runtime name becomes a file name in the root-owned operator directory.
// A name that is not a single plain segment is refused before anything is
// written, so the panel can never steer the agent's write elsewhere.
func TestSetRuntimesRejectsUnsafeRuntimeNames(t *testing.T) {
	for _, name := range []string{"", "../escape", "a/b", "/absolute", "..", ".", ".hidden", "a\\b", "nul\x00", "sp ace", "a\n", "a\r", "a\t", "nødé", strings.Repeat("a", 65)} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dir := filepath.Join(parent, "operator")
			svc := newProvisioningService(nil, nil, nil).withRuntimes(stubRuntimeReloader{dir: dir})

			_, err := svc.SetRuntimes(context.Background(), &agentv1.SetRuntimesRequest{
				Runtimes: []*agentv1.RuntimeDef{
					{Name: "php", Version: "8.4", Binary: "/usr/sbin/php-fpm8.4"},
					{Name: name, Version: "1", Binary: "/bin/true"},
				},
			})
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.NoFileExists(t, filepath.Join(parent, "escape.yaml"))
			_, statErr := os.Stat(dir)
			assert.ErrorIs(t, statErr, os.ErrNotExist, "a refused request must not create the operator directory")
		})
	}
}

func TestSetRuntimesRejectsIncompleteEntriesWithoutReconcile(t *testing.T) {
	for _, tt := range []struct {
		name string
		def  *agentv1.RuntimeDef
	}{
		{name: "nil entry"},
		{name: "empty entry", def: &agentv1.RuntimeDef{}},
		{name: "missing name", def: &agentv1.RuntimeDef{Version: "1", Binary: "/bin/true"}},
		{name: "missing version", def: &agentv1.RuntimeDef{Name: "node", Binary: "/usr/bin/node"}},
		{name: "unsafe name", def: &agentv1.RuntimeDef{Name: "../escape", Version: "1", Binary: "/bin/true"}},
		{name: "binds the socket path", def: &agentv1.RuntimeDef{
			Name: "python", Version: "3.12", Binary: "/usr/bin/python3.12", SocketType: "unix",
			Args: []string{"-m", "gunicorn", "--bind", "unix:{{.SocketPath}}", "app:app"},
		}},
		{name: "conditional socket field", def: &agentv1.RuntimeDef{
			Name: "node", Version: "24", Binary: "/usr/bin/node", SocketType: "unix",
			Env: map[string]string{"APP": "{{if .Settings}}{{.SocketPath}}{{end}}"},
		}},
		{name: "transformed socket field", def: &agentv1.RuntimeDef{
			Name: "node", Version: "24", Binary: "/usr/bin/node", SocketType: "unix",
			Args: []string{"{{len $.SocketDir}}"},
		}},
		{name: "env names the socket dir", def: &agentv1.RuntimeDef{
			Name: "node", Version: "24", Binary: "/usr/bin/node", SocketType: "unix",
			Env: map[string]string{"PHPANEL_SOCKET": "{{.SocketDir}}/app.sock"},
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reloader := runtime.NewProvisioner(nil, "", "", "", "", nil, nil, nil).WithDefsDir(t.TempDir())
			dir := reloader.OperatorDefsDir()
			svc := newProvisioningService(nil, nil, nil).withRuntimes(reloader)
			_, err := svc.SetRuntimes(context.Background(), &agentv1.SetRuntimesRequest{
				Runtimes: []*agentv1.RuntimeDef{
					{Name: "php", Version: "8.4", Binary: "/usr/sbin/php-fpm8.4"},
					{Name: "node", Version: "22", Binary: "/usr/bin/node"},
				},
			})
			require.NoError(t, err)
			before := reloader.Definitions()
			files := make(map[string][]byte)
			for _, name := range []string{"php.yaml", "node.yaml"} {
				files[name], err = os.ReadFile(filepath.Join(dir, name))
				require.NoError(t, err)
			}

			res, err := svc.SetRuntimes(context.Background(), &agentv1.SetRuntimesRequest{
				Runtimes: []*agentv1.RuntimeDef{
					{Name: "php", Version: "8.5", Binary: "/usr/sbin/php-fpm8.5"},
					{Name: "new-runtime", Version: "1", Binary: "/bin/true"},
					tt.def,
				},
			})
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.Nil(t, res)
			assert.Equal(t, before, reloader.Definitions(), "rejection must preserve the active registry")
			for name, want := range files {
				got, readErr := os.ReadFile(filepath.Join(dir, name))
				assert.NoError(t, readErr)
				assert.Equal(t, want, got, "rejection must preserve %s", name)
			}
			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			assert.Len(t, entries, len(files), "rejection must not add runtime files")
		})
	}
}

func TestSetRuntimesEmptyListClearsOperatorLayer(t *testing.T) {
	for _, runtimes := range [][]*agentv1.RuntimeDef{nil, {}} {
		t.Run(fmt.Sprintf("nil=%t", runtimes == nil), func(t *testing.T) {
			reloader := runtime.NewProvisioner(nil, "", "", "", "", nil, nil, nil).WithDefsDir(t.TempDir())
			svc := newProvisioningService(nil, nil, nil).withRuntimes(reloader)
			_, err := svc.SetRuntimes(context.Background(), &agentv1.SetRuntimesRequest{
				Runtimes: []*agentv1.RuntimeDef{{Name: "custom", Version: "1", Binary: "/bin/true"}},
			})
			require.NoError(t, err)
			require.Contains(t, reloader.Definitions(), "custom")

			res, err := svc.SetRuntimes(context.Background(), &agentv1.SetRuntimesRequest{Runtimes: runtimes})
			require.NoError(t, err)
			assert.True(t, res.Success)
			assert.Equal(t, []string{filepath.Join(reloader.OperatorDefsDir(), "custom.yaml")}, res.Removed)
			assert.NotContains(t, reloader.Definitions(), "custom")
			entries, err := os.ReadDir(reloader.OperatorDefsDir())
			require.NoError(t, err)
			assert.Empty(t, entries)
		})
	}
}

func TestSetRuntimesWritesPlainNames(t *testing.T) {
	reloader := runtime.NewProvisioner(nil, "", "", "", "", nil, nil, nil).WithDefsDir(t.TempDir())
	dir := reloader.OperatorDefsDir()
	svc := newProvisioningService(nil, nil, nil).withRuntimes(reloader)

	req := &agentv1.SetRuntimesRequest{
		Runtimes: []*agentv1.RuntimeDef{
			{Name: "php", Version: "8.4", Binary: "/usr/sbin/php-fpm8.4"},
			{Name: "php", Version: "8.5", Binary: "/usr/sbin/php-fpm8.5"},
			{Name: "node_22-lts.x", Version: "22", Binary: "/usr/bin/node"},
			{Name: "9", Version: "1", Binary: "/bin/true"},
			{Name: strings.Repeat("A", 64), Version: "1", Binary: "/bin/true"},
		},
	}
	res, err := svc.SetRuntimes(context.Background(), req)
	require.NoError(t, err)
	assert.True(t, res.Success)
	for _, rd := range req.Runtimes {
		def, err := runtime.LoadDefinition(filepath.Join(dir, rd.Name+".yaml"))
		require.NoError(t, err)
		assert.Equal(t, rd.Name, def.Name)
		version, err := def.GetVersion(rd.Version)
		require.NoError(t, err)
		assert.Equal(t, rd.Binary, version.Binary)
		active := reloader.Definitions()[rd.Name]
		require.NotNil(t, active)
		activeVersion, err := active.GetVersion(rd.Version)
		require.NoError(t, err)
		assert.Equal(t, version, activeVersion)
	}
}
