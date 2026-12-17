package runtime_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
)

func TestListenContractTemplateBranches(t *testing.T) {
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice"}
	for name, value := range map[string]string{
		"inactive branch": "{{if .Settings}}{{.SocketPath}}{{end}}",
		"named template":  `{{define "bind"}}{{len .SocketDir}}{{end}}{{template "bind" .}}`,
		"chained field":   "{{len (.).SocketPath}}",
		"variable":        "{{$r := .}}{{if $r.SocketDir}}yes{{end}}",
	} {
		t.Run(name, func(t *testing.T) {
			v := &runtime.VersionDef{Binary: "/bin/app", Env: map[string]string{"APP": "private literal " + value}}
			_, err := runtime.RenderLaunchSpec(tenant, &runtime.Definition{Name: "custom"}, v, "/run/phpanel", "/etc/phpanel/runtime")
			require.ErrorContains(t, err, "uses the socket path")
			assert.NotContains(t, err.Error(), "private literal")
		})
	}
	v := &runtime.VersionDef{Binary: "/bin/app", SocketPath: "{{.SocketPath}}", Args: []string{`{{index .Settings "SocketDir"}}`}}
	spec, err := runtime.RenderLaunchSpec(tenant, &runtime.Definition{Name: "custom"}, v, "/run/phpanel", "/etc/phpanel/runtime")
	require.NoError(t, err)
	assert.Equal(t, "/run/phpanel/alice/alice.sock", spec.SocketPath)
}
