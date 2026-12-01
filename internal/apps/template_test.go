package apps_test

import (
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/apps"
)

func ctx() apps.Context {
	return apps.Context{
		Input:   map[string]string{"site_title": "My Site", "admin_password": "p@ss"},
		DB:      map[string]string{"name": "wp", "user": "wpu", "password": "dbpw", "host": "localhost"},
		Site:    map[string]string{"domain": "ex.com", "url": "https://ex.com", "path": "/"},
		Tenant:  map[string]string{"username": "alice", "home": "/home/alice"},
		Docroot: "/home/alice/public_html",
		Version: "6.7.1",
		Sizing:  map[string]string{"php_memory_limit": "256M"},
	}
}

func TestRenderResolvesSections(t *testing.T) {
	out, err := apps.Render("{{ site.url }}/wp-admin v{{ version }} mem={{ sizing.php_memory_limit }}", ctx())
	require.NoError(t, err)
	assert.Equal(t, "https://ex.com/wp-admin v6.7.1 mem=256M", out)
}

func TestRenderUnknownRefIsError(t *testing.T) {
	_, err := apps.Render("{{ input.nope }}", ctx())
	assert.ErrorContains(t, err, "nope")
}

// EnvVars must export every context value AND the rendered manifest env block,
// so the setup script never needs {{…}} interpolation.
func TestEnvVarsExportsContextAndManifestEnv(t *testing.T) {
	env, err := ctx().EnvVars(map[string]string{"WP_ADMIN_PASS": "{{ input.admin_password }}", "DB_PASS": "{{ db.password }}"})
	require.NoError(t, err)
	m := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	assert.Equal(t, "My Site", m["INPUT_SITE_TITLE"])
	assert.Equal(t, "wp", m["DB_NAME"])
	assert.Equal(t, "localhost", m["DB_HOST"])
	assert.Equal(t, "https://ex.com", m["SITE_URL"])
	assert.Equal(t, "alice", m["TENANT_USERNAME"])
	assert.Equal(t, "/home/alice/public_html", m["DOCROOT"])
	assert.Equal(t, "p@ss", m["WP_ADMIN_PASS"]) // manifest env, rendered
	assert.Equal(t, "dbpw", m["DB_PASS"])
	assert.True(t, sort.StringsAreSorted(env), "EnvVars output must be sorted/deterministic")
}

// A shell-injection attempt in an input is just an inert env value.
func TestEnvVarsDoesNotInterpretInputValues(t *testing.T) {
	c := ctx()
	c.Input["site_title"] = `"; rm -rf / #`
	env, err := c.EnvVars(nil)
	require.NoError(t, err)
	found := ""
	for _, kv := range env {
		if strings.HasPrefix(kv, "INPUT_SITE_TITLE=") {
			found = strings.TrimPrefix(kv, "INPUT_SITE_TITLE=")
		}
	}
	assert.Equal(t, `"; rm -rf / #`, found)
}

// Render must report all unknown references, not just the last one.
func TestRenderReportsAllUnknownRefs(t *testing.T) {
	_, err := apps.Render("{{ input.nope }} {{ db.gone }}", ctx())
	require.Error(t, err)
	assert.ErrorContains(t, err, "input.nope")
	assert.ErrorContains(t, err, "db.gone")
}

// TestRenderResolvesRedisSection verifies that {{ redis.host }} resolves when
// Context.Redis is populated.
func TestRenderResolvesRedisSection(t *testing.T) {
	c := ctx()
	c.Redis = map[string]string{
		"available": "true",
		"host":      "h",
		"port":      "6379",
		"prefix":    "ph_x_",
	}
	out, err := apps.Render("{{ redis.host }}", c)
	require.NoError(t, err)
	assert.Equal(t, "h", out)
}

// TestEnvVarsEmitsRedisVars verifies that EnvVars emits REDIS_* env vars
// for all keys in Context.Redis.
func TestEnvVarsEmitsRedisVars(t *testing.T) {
	c := ctx()
	c.Redis = map[string]string{
		"available": "true",
		"host":      "h",
		"port":      "6379",
		"prefix":    "ph_x_",
	}
	env, err := c.EnvVars(nil)
	require.NoError(t, err)
	m := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	assert.Equal(t, "true", m["REDIS_AVAILABLE"])
	assert.Equal(t, "h", m["REDIS_HOST"])
	assert.Equal(t, "6379", m["REDIS_PORT"])
	assert.Equal(t, "ph_x_", m["REDIS_PREFIX"])
	assert.True(t, sort.StringsAreSorted(env), "EnvVars output must be sorted/deterministic")
}
