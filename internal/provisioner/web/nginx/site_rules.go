package nginx

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
)

// A domain's own rules are untrusted panel input. They go through the
// checks of a static site's pidgin.toml and render with the same builders.
const (
	maxSiteRedirectRules = 500
	maxSiteHeaderRules   = 100
	maxSiteDenyPaths     = 100
	maxFrontControllers  = 50
	maxSitePathLen       = 1024
	// assetCacheControl lets browsers keep static files for 30 days.
	assetCacheControl = "public, max-age=2592000"
)

// A catch-all redirect can match the empty string. Exclude it explicitly
// when the normalized path identifies a challenge or internal error page.
// Server-level rules never touch certificate challenges. Denied paths match
// $uri, which an error page changes, so they leave the error pages alone too.
const (
	redirectGuard = `(?!/\.well-known/acme-challenge/|\z)`
	denyGuard     = `(?!/\.well-known/acme-challenge/|/__phpanel_errors/)`
)

type frontControllerData struct {
	PrefixPath string
	Script     string
}

// isRuleRedirect reports whether a redirect needs a server-level rule: a
// folder with everything under it, or a target on the same domain.
func isRuleRedirect(r provisioner.HTTPRedirectInfo) bool {
	source := strings.TrimSpace(r.SourcePath)
	target := strings.TrimSpace(r.TargetURL)
	return strings.HasSuffix(source, "/*") || strings.HasPrefix(target, "/") || strings.Contains(target, ":splat")
}

// prepareRuleRedirects checks the redirects that render as server-level
// rules.
func prepareRuleRedirects(in []provisioner.HTTPRedirectInfo) ([]siteconfig.Redirect, error) {
	if len(in) > maxSiteRedirectRules {
		return nil, fmt.Errorf("a domain may have at most %d redirects with a wildcard or a path target", maxSiteRedirectRules)
	}
	out := make([]siteconfig.Redirect, 0, len(in))
	for _, r := range in {
		source := strings.TrimSpace(r.SourcePath)
		if r.PreservePath {
			return nil, fmt.Errorf("redirect %s: preserve_path does not go with a wildcard or a path target", source)
		}
		if err := checkSitePath(source); err != nil {
			return nil, fmt.Errorf("redirect %w", err)
		}
		rule, msg := siteconfig.CheckRedirect(source, strings.TrimSpace(r.TargetURL), int(r.StatusCode))
		if msg != "" {
			return nil, fmt.Errorf("redirect %s: %s", source, msg)
		}
		out = append(out, rule)
	}
	// The panel keeps no order, and the first matching rule wins: an exact
	// path goes before a folder, a deeper folder before its parent.
	sort.SliceStable(out, func(i, j int) bool {
		wi, wj := strings.HasSuffix(out[i].From, "/*"), strings.HasSuffix(out[j].From, "/*")
		if wi != wj {
			return !wi
		}
		return len(out[i].From) > len(out[j].From)
	})
	return out, nil
}

// checkSitePath refuses a rule path that is not a pidgin.toml path or that
// reaches a path the agent serves itself.
func checkSitePath(p string) error {
	if len(p) > maxSitePathLen {
		return fmt.Errorf("path is longer than %d characters", maxSitePathLen)
	}
	if msg := siteconfig.CheckRulePath("path", p); msg != "" {
		return fmt.Errorf("%s: %s", p, msg)
	}
	if reservedLocationPath(strings.TrimSuffix(p, "/*")) {
		return fmt.Errorf("%s is reserved for the agent", p)
	}
	return nil
}

// renderSiteRules assigns headers before any return, including a denial or
// redirect. A static site takes only the redirects. Its pidgin.toml has the
// rest. The text starts on a new line and is indented for the server block.
func renderSiteRules(redirects []siteconfig.Redirect, locations []redirectData, rules provisioner.SiteRulesInfo, staticSite bool, hotlink *hotlinkData) (string, error) {
	var b strings.Builder
	if !staticSite {
		if err := writeSiteHeaders(&b, rules, hotlink); err != nil {
			return "", err
		}
		if err := writeSiteDeny(&b, rules.DenyPaths); err != nil {
			return "", err
		}
	}
	if len(redirects) > 0 {
		// These directives run again for an error page, with the same
		// $request_uri: a denied path would redirect instead of showing
		// its 403 page. $ph_ru is set on every pass.
		b.WriteString("set $ph_ru $request_uri;\nif ($uri ~ \"^/(?:__phpanel_errors|\\.well-known/acme-challenge)/\") {\n    set $ph_ru \"\";\n}\n")
		if err := writePanelRedirects(&b, redirects, locations); err != nil {
			return "", siteRuleError(err)
		}
	}
	if b.Len() == 0 {
		return "", nil
	}
	var out strings.Builder
	out.WriteString("\n\n    # The domain's own rules.")
	for line := range strings.SplitSeq(strings.TrimSuffix(b.String(), "\n"), "\n") {
		out.WriteString("\n    ")
		out.WriteString(line)
	}
	return out.String(), nil
}

// writePanelRedirects lets nginx handle more specific location redirects.
// Check exact locations before all wildcards, then interleave prefix
// locations by length. A raw request can normalize into a different folder,
// so the two configured paths need not share a prefix. Blanking $ph_ru
// skips the remaining wildcards but keeps a static site's own directives.
func writePanelRedirects(b *strings.Builder, rules []siteconfig.Redirect, locations []redirectData) error {
	seen := make(map[string]bool, len(rules))
	for _, rule := range rules {
		if seen[rule.From] {
			return fmt.Errorf("duplicate redirect source %s", rule.From)
		}
		seen[rule.From] = true
	}
	before := make([][]redirectData, len(rules))
	for _, loc := range locations {
		if !loc.PreservePath && seen[loc.SourcePath] {
			return fmt.Errorf("duplicate redirect source %s", loc.SourcePath)
		}
		if loc.PreservePath && loc.SourcePath == "/" {
			continue // The whole-site redirect is the fallback.
		}
		i := sort.Search(len(rules), func(i int) bool {
			folder, wild := strings.CutSuffix(rules[i].From, "*")
			return wild && (!loc.PreservePath || len(folder) <= len(loc.SourcePath))
		})
		if i < len(rules) {
			before[i] = append(before[i], loc)
		}
	}
	for i := range rules {
		for _, loc := range before[i] {
			pattern := headerPattern(loc.SourcePath)
			if loc.PreservePath {
				pattern = strings.TrimSuffix(pattern, `\z`)
			}
			if len(pattern)+2 > maxStaticToken {
				return errors.New("redirect source is too long for the web server once escaped")
			}
			fmt.Fprintf(b, "if ($uri ~ \"%s\") {\n    set $ph_ru \"\";\n}\n", pattern)
		}
		if err := writeRedirects(b, rules[i:i+1], "$ph_ru", redirectGuard); err != nil {
			return err
		}
	}
	return nil
}

func writeSiteDeny(b *strings.Builder, paths []string) error {
	if len(paths) > maxSiteDenyPaths {
		return fmt.Errorf("a domain may deny at most %d paths", maxSiteDenyPaths)
	}
	for _, p := range paths {
		if err := checkSitePath(p); err != nil {
			return fmt.Errorf("denied path %w", err)
		}
		if p == "/*" {
			return errors.New("denied path /*: to close the whole site, protect it with a password or limit it to some addresses")
		}
		deny := headerPattern(p)
		if strings.HasSuffix(p, ".php") {
			// PHP runs the script for a path below it too.
			deny = headerPattern(p + "/*")
		}
		pattern := `"^` + denyGuard + deny[1:] + `"`
		if len(pattern) > maxStaticToken {
			return fmt.Errorf("denied path %s is too long for the web server once escaped", p)
		}
		fmt.Fprintf(b, "if ($uri ~ %s) {\n    return 403;\n}\n", pattern)
	}
	return nil
}

// writeSiteHeaders sets each header in a $ph_hN variable from the rules that
// match $ph_uri, the decoded path of the original request, so an error page
// gets the headers of the address asked for. Cache-Control has its own
// variable, sent only with successful and redirect answers, so an error is
// not kept for a month.
func writeSiteHeaders(b *strings.Builder, rules provisioner.SiteRulesInfo, hotlink *hotlinkData) error {
	if len(rules.Headers) > maxSiteHeaderRules {
		return fmt.Errorf("a domain may have at most %d header rules", maxSiteHeaderRules)
	}
	checked := make([]siteconfig.HeaderRule, 0, len(rules.Headers))
	cacheControl := rules.AssetCache
	for _, h := range rules.Headers {
		values := make([]siteconfig.Header, 0, len(h.Values))
		for _, v := range h.Values {
			values = append(values, siteconfig.Header{Name: v.Name, Value: v.Value})
			cacheControl = cacheControl || strings.EqualFold(v.Name, "cache-control")
		}
		if err := checkSitePath(h.Path); err != nil {
			return fmt.Errorf("header rule %w", err)
		}
		rule, msg := siteconfig.CheckHeaderRule(h.Path, values)
		if msg != "" {
			return fmt.Errorf("header rule %s: %s", h.Path, msg)
		}
		checked = append(checked, rule)
	}
	names, slots, err := headerSlots(checked, "a domain")
	if err != nil {
		return siteRuleError(err)
	}
	if len(names) == 0 && !cacheControl {
		return nil
	}
	b.WriteString("if ($ph_uri = \"\") {\n    set $ph_uri $uri;\n}\n")
	for i := range names {
		fmt.Fprintf(b, "set $ph_h%d \"\";\n", i+1)
	}
	// The shared map supplies the asset default at response time. A
	// matching explicit header overrides it, even with an empty value.
	if cacheControl && !rules.AssetCache {
		b.WriteString("set $ph_site_cc \"\";\n")
	}
	b.WriteString("if ($ph_uri ~ \"^/\\.well-known/acme-challenge/\") {\n")
	if rules.AssetCache {
		b.WriteString("    set $ph_site_cc \"\";\n")
	}
	b.WriteString("    break;\n}\n")
	if rules.AssetCache && hotlink != nil {
		// Shared caches cannot repeat the location's referer check.
		fmt.Fprintf(b, "if ($uri ~* \"\\.(%s)$\") {\n    set $ph_site_cc \"\";\n}\n", hotlink.ExtAlternation)
	}
	if err := writeHeaderRules(b, checked, slots, "$ph_site_cc"); err != nil {
		return siteRuleError(err)
	}
	for i, name := range names {
		fmt.Fprintf(b, "add_header %s $ph_h%d always;\n", name, i+1)
	}
	if cacheControl {
		b.WriteString("add_header Cache-Control $ph_site_cc;\n")
	}
	return nil
}

// siteRuleError drops the pidgin.toml line number, which a domain's rules
// do not have.
func siteRuleError(err error) error {
	var e *siteconfig.Error
	if errors.As(err, &e) {
		return errors.New(e.Message)
	}
	return err
}

// prepareFrontControllers checks a PHP site's front controllers. It returns
// the script for the whole site and the folders with their own.
func prepareFrontControllers(in []provisioner.FrontControllerInfo, protected []protectedDirectoryData) (string, []frontControllerData, error) {
	if len(in) > maxFrontControllers {
		return "", nil, fmt.Errorf("a domain may have at most %d front controllers", maxFrontControllers)
	}
	root := ""
	out := make([]frontControllerData, 0, len(in))
	for _, fc := range in {
		if err := checkFrontControllerPath(fc.Path, false); err != nil {
			return "", nil, fmt.Errorf("front controller folder %w", err)
		}
		if err := checkFrontControllerPath(fc.Script, true); err != nil {
			return "", nil, fmt.Errorf("front controller script %w", err)
		}
		if fc.Path == "/" {
			if root != "" {
				return "", nil, errors.New("the site has two front controllers for /")
			}
			root = fc.Script
			continue
		}
		prefix := strings.TrimSuffix(fc.Path, "/") + "/"
		// A plain prefix longer than a protected folder's ^~ prefix wins
		// nginx's match and would serve the folder without a password.
		for _, dir := range protected {
			if strings.HasPrefix(prefix, dir.PrefixPath) {
				return "", nil, fmt.Errorf("front controller %s is inside protected folder %s", fc.Path, dir.LocationPath)
			}
		}
		out = append(out, frontControllerData{PrefixPath: prefix, Script: fc.Script})
	}
	if root == "" {
		root = "/index.php"
	}
	// Hotlink checks run in a regex location. Its last matching prefix
	// must select the deepest controller regardless of panel order.
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].PrefixPath) < len(out[j].PrefixPath) })
	return root, out, nil
}

// checkFrontControllerPath allows letters, digits and - . _ ~ / in a folder
// or script path: no dot segment, dot folder, or character nginx reads.
func checkFrontControllerPath(p string, script bool) error {
	if p == "" || p[0] != '/' || len(p) > maxSitePathLen {
		return fmt.Errorf("%q must start with / and be at most %d characters", p, maxSitePathLen)
	}
	for i := 0; i < len(p); i++ {
		if !patternLiteral(p[i]) && p[i] != '.' {
			return fmt.Errorf("%q may contain only letters, digits and - . _ ~ /", p)
		}
	}
	if strings.Contains(p, "//") || strings.Contains(p, "/.") {
		return fmt.Errorf("%q has an empty, dot or hidden part", p)
	}
	if script && (strings.HasSuffix(p, "/") || !strings.HasSuffix(p, ".php")) {
		return fmt.Errorf("%q must be a .php file", p)
	}
	if reservedLocationPath(p) {
		return fmt.Errorf("%q is reserved for the agent", p)
	}
	return nil
}

// PHPFallback is the try_files fallback of a PHP location for path: the
// script of the deepest front controller holding it, else the site's.
func (d vhostData) PHPFallback(path string) string {
	script, depth := d.RootScript, 0
	for _, fc := range d.FrontControllers {
		if (strings.HasPrefix(path, fc.PrefixPath) || path+"/" == fc.PrefixPath) && len(fc.PrefixPath) > depth {
			script, depth = fc.Script, len(fc.PrefixPath)
		}
	}
	return script + "?$args"
}
