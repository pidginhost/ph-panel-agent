package acme

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/acme/solver"
)

func TestRenewalWebrootsServeStaticDomainsFromAgentDirectory(t *testing.T) {
	base := t.TempDir()
	prev := staticWebroot
	staticWebroot = func(domain string) (solver.Webroot, error) {
		dir := filepath.Join(base, domain)
		return solver.Webroot{Base: dir, Dir: dir}, nil
	}
	t.Cleanup(func() { staticWebroot = prev })
	home := filepath.Join(t.TempDir(), "alice")

	roots, err := renewalWebroots(home, []*agentv1.Domain{
		{Name: "static.example", Aliases: []string{"www.static.example"}, DocumentRoot: "sites/static.example/current", StaticSite: &agentv1.StaticSite{Site: "static.example"}},
		{Name: "php.example", DocumentRoot: "sites/php"},
		{Name: "other.example", StaticSite: &agentv1.StaticSite{Site: "other.example"}},
	}, []string{"static.example", "php.example"})
	require.NoError(t, err)
	assert.Equal(t, map[string]solver.Webroot{
		"www.static.example": {Base: filepath.Join(base, "static.example"), Dir: filepath.Join(base, "static.example")},
		"static.example":     {Base: filepath.Join(base, "static.example"), Dir: filepath.Join(base, "static.example")},
		"php.example":        {Base: home, Dir: filepath.Join(home, "sites", "php")},
	}, roots)
}

func TestRenewalWebrootsServeAliasesOfEverySite(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	roots, err := renewalWebroots(home, []*agentv1.Domain{
		{Name: "php.example", Aliases: []string{"www.php.example"}, DocumentRoot: "sites/php", CanonicalName: "www.php.example"},
	}, []string{"php.example"})
	require.NoError(t, err)
	root := solver.Webroot{Base: home, Dir: filepath.Join(home, "sites", "php")}
	assert.Equal(t, map[string]solver.Webroot{"php.example": root, "www.php.example": root}, roots)
}
