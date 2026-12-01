package apps

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

type Context struct {
	Input   map[string]string
	DB      map[string]string
	Site    map[string]string
	Tenant  map[string]string
	Docroot string
	Version string
	Sizing  map[string]string
	Redis   map[string]string
}

var refRe = regexp.MustCompile(`\{\{\s*([a-z_]+)(?:\.([a-z0-9_]+))?\s*\}\}`)

// Render resolves {{ section.key }} (and bare {{ docroot }}/{{ version }}) against
// ctx. Unknown references are an error — a manifest must not silently render "".
// Render is used ONLY for env values, fetch.url, files and success — never for the
// setup script (see Global Constraints).
func Render(tmpl string, ctx Context) (string, error) {
	var bad []string
	out := refRe.ReplaceAllStringFunc(tmpl, func(match string) string {
		g := refRe.FindStringSubmatch(match)
		section, key := g[1], g[2]
		v, ok := ctx.lookup(section, key)
		if !ok {
			bad = append(bad, strings.TrimSpace(match))
			return match
		}
		return v
	})
	if len(bad) > 0 {
		return "", fmt.Errorf("template: unknown reference(s): %s", strings.Join(bad, ", "))
	}
	return out, nil
}

func (c Context) lookup(section, key string) (string, bool) {
	switch section {
	case "input":
		v, ok := c.Input[key]
		return v, ok
	case "db":
		v, ok := c.DB[key]
		return v, ok
	case "site":
		v, ok := c.Site[key]
		return v, ok
	case "tenant":
		v, ok := c.Tenant[key]
		return v, ok
	case "sizing":
		v, ok := c.Sizing[key]
		return v, ok
	case "redis":
		v, ok := c.Redis[key]
		return v, ok
	case "docroot":
		return c.Docroot, key == ""
	case "version":
		return c.Version, key == ""
	}
	return "", false
}

// EnvVars returns the full "KEY=VALUE" environment for the setup script: every
// context value as INPUT_*/DB_*/SITE_*/TENANT_*/DOCROOT/VERSION, plus each
// manifest `env` entry with its {{…}} rendered. The setup script references these
// by name so input values are never spliced into the shell.
func (c Context) EnvVars(manifestEnv map[string]string) ([]string, error) {
	env := map[string]string{}
	add := func(prefix string, m map[string]string) {
		for k, v := range m {
			env[prefix+strings.ToUpper(k)] = v
		}
	}
	add("INPUT_", c.Input)
	add("DB_", c.DB)
	add("SITE_", c.Site)
	add("TENANT_", c.Tenant)
	add("REDIS_", c.Redis)
	env["DOCROOT"] = c.Docroot
	env["VERSION"] = c.Version
	for k, tmpl := range manifestEnv {
		rendered, err := Render(tmpl, c)
		if err != nil {
			return nil, fmt.Errorf("env %s: %w", k, err)
		}
		env[k] = rendered
	}
	out := make([]string, 0, len(env))
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	sort.Strings(out) // deterministic
	return out, nil
}
