package ssl

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/acme/solver"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// useStaticWebroots points static challenge directories at base until the
// test ends.
func useStaticWebroots(t *testing.T, base string) {
	t.Helper()
	prev := staticWebroot
	staticWebroot = func(domain string) (solver.Webroot, error) {
		dir := filepath.Join(base, domain)
		return solver.Webroot{Base: dir, Dir: dir}, nil
	}
	t.Cleanup(func() { staticWebroot = prev })
}

func TestWebrootsServeStaticDomainsFromAgentDirectory(t *testing.T) {
	base := t.TempDir()
	useStaticWebroots(t, base)
	home := filepath.Join(t.TempDir(), "alice")

	roots, err := webroots(home, []provisioner.DomainInfo{
		{Name: "static.example", Aliases: []string{"www.static.example"}, DocumentRoot: "sites/static.example/current", StaticSite: &provisioner.StaticSiteInfo{Site: "static.example"}},
		{Name: "parked.example", DocumentRoot: "sites/static.example/current", StaticSite: &provisioner.StaticSiteInfo{Site: "static.example"}},
		{Name: "php.example", DocumentRoot: "sites/php"},
	})
	require.NoError(t, err)
	assert.Equal(t, map[string]solver.Webroot{
		"www.static.example": {Base: filepath.Join(base, "static.example"), Dir: filepath.Join(base, "static.example")},
		"static.example":     {Base: filepath.Join(base, "static.example"), Dir: filepath.Join(base, "static.example")},
		"parked.example":     {Base: filepath.Join(base, "parked.example"), Dir: filepath.Join(base, "parked.example")},
		"php.example":        {Base: home, Dir: filepath.Join(home, "sites", "php")},
	}, roots)
}

// A canonical name gives any site an alias, which shares its certificate.
func TestWebrootsServeAliasesOfEverySite(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	roots, err := webroots(home, []provisioner.DomainInfo{
		{Name: "php.example", Aliases: []string{"www.php.example"}, DocumentRoot: "sites/php", CanonicalName: "www.php.example"},
	})
	require.NoError(t, err)
	root := solver.Webroot{Base: home, Dir: filepath.Join(home, "sites", "php")}
	assert.Equal(t, map[string]solver.Webroot{"php.example": root, "www.php.example": root}, roots)
	assert.Equal(t, []string{"php.example", "www.php.example"}, certificateNames(provisioner.DomainInfo{Name: "php.example", Aliases: []string{"www.php.example"}}))
}
